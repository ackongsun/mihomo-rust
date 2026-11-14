//! Bounded controller REST API sharing the existing Tokio/core runtime.
//! Unsupported control surfaces remain explicit; credentials and raw configs
//! never enter public views, access logs or error responses.

use std::io;
use std::sync::{Arc, Mutex};

use mihomo_config::{Config, ControllerCors, General, LogConfig, RuntimeOptions};
use mihomo_core::{RuntimeGeneration, RuntimeGenerations, RuntimeSnapshot};
use tokio::sync::Semaphore;

mod auth;
pub mod config_reload;
mod connections;
mod health;
mod log_clock;
mod logs;
mod router;
mod server;
mod statistics;
mod streaming;
mod ui;
mod views;
mod write_timeout;

pub use config_reload::{
    ConfigPatchRequest, ConfigReloadError, ConfigReloadReceipt, ConfigReloadRequest, ConfigReloader,
};
pub use health::{HealthProbe, HealthProbeUrl};
pub use server::ApiServer;
pub use ui::PreparedUi;

const BODY_LIMIT: usize = 64 * 1024;
const RESPONSE_LIMIT: usize = 1024 * 1024;
const RULES_RESPONSE_LIMIT: usize = 4 * RESPONSE_LIMIT;
const OUTPUT_BUDGET: usize = 8 * RESPONSE_LIMIT;
const HEALTH_GENERATIONS: usize = 5;

#[derive(Clone)]
pub(crate) struct ApiState {
    pub(crate) snapshot: Arc<RuntimeSnapshot>,
    _generation: Option<Arc<RuntimeGeneration>>,
    pub(crate) health: Arc<health::HealthState>,
    pub(crate) statistics: Arc<statistics::Statistics>,
    pub(crate) logs: mihomo_log::LogBus,
    config: Arc<ConfigView>,
    secret: Arc<[u8]>,
    cors: ControllerCors,
    output_budget: Arc<Semaphore>,
    pub(crate) ui: PreparedUi,
    config_reloader: Option<Arc<dyn ConfigReloader>>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "kebab-case")]
struct ConfigView {
    port: u16,
    socks_port: u16,
    mixed_port: u16,
    redir_port: u16,
    tproxy_port: u16,
    allow_lan: bool,
    bind_address: String,
    log_level: String,
    runtime: mihomo_config::RuntimeOptions,
}

impl ApiState {
    fn new(snapshot: Arc<RuntimeSnapshot>, config: &Config, ui: PreparedUi) -> io::Result<Self> {
        config.controller.cors.validate().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid controller CORS configuration",
            )
        })?;
        let health = Arc::new(health::HealthState::new(snapshot.clone())?);
        let statistics = Arc::new(statistics::Statistics::new(snapshot.connections().clone())?);
        Ok(Self {
            snapshot,
            _generation: None,
            health,
            statistics,
            logs: mihomo_log::LogBus::global(),
            config: Arc::new(ConfigView::new(
                &config.general,
                &config.runtime,
                &config.log,
            )),
            secret: Arc::from(config.controller.secret.as_bytes()),
            cors: config.controller.cors.clone(),
            output_budget: Arc::new(Semaphore::new(OUTPUT_BUDGET)),
            ui,
            config_reloader: None,
        })
    }
}

impl ConfigView {
    fn new(general: &General, runtime: &RuntimeOptions, log: &LogConfig) -> Self {
        Self {
            runtime: runtime.clone(),
            port: general.port.unwrap_or(0),
            socks_port: general.socks_port.unwrap_or(0),
            mixed_port: general.mixed_port.unwrap_or(0),
            redir_port: general.redir_port.unwrap_or(0),
            tproxy_port: general.tproxy_port.unwrap_or(0),
            allow_lan: general.allow_lan,
            bind_address: general.bind_address.clone(),
            log_level: log.log_level.clone().unwrap_or_else(|| "info".into()),
        }
    }
}

/// Listener-lifetime settings do not own a runtime snapshot. Only request
/// states hold generation leases; telemetry and capacity remain process-wide.
pub(crate) struct GenerationApi {
    generations: RuntimeGenerations,
    statistics: Arc<statistics::Statistics>,
    logs: mihomo_log::LogBus,
    secret: Arc<[u8]>,
    cors: ControllerCors,
    output_budget: Arc<Semaphore>,
    ui: PreparedUi,
    tls: mihomo_transport::TlsClient,
    health_pending: Arc<Semaphore>,
    health: Mutex<Vec<health::CachedHealth>>,
    config_reloader: Option<Arc<dyn ConfigReloader>>,
}

#[derive(Clone)]
pub(crate) enum ApiSource {
    Static(ApiState),
    Generations(Arc<GenerationApi>),
}

impl ApiSource {
    fn with_generations(
        generations: RuntimeGenerations,
        config: &Config,
        ui: PreparedUi,
    ) -> io::Result<Self> {
        let initial = generations.pin()?;
        let state = ApiState::new(initial.snapshot().clone(), config, ui)?;
        let cached = state.health.cached();
        Ok(Self::Generations(Arc::new(GenerationApi {
            generations,
            tls: state.health.tls_client(),
            health_pending: state.health.pending_budget(),
            health: Mutex::new(vec![cached]),
            statistics: state.statistics,
            logs: state.logs,
            secret: state.secret,
            cors: state.cors,
            output_budget: state.output_budget,
            ui: state.ui,
            config_reloader: state.config_reloader,
        })))
    }

    fn with_config_reloader(mut self, reloader: Arc<dyn ConfigReloader>) -> Self {
        match &mut self {
            Self::Static(state) => state.config_reloader = Some(reloader),
            Self::Generations(shared) => {
                // The consuming ApiServer builder runs before serve can clone
                // its source into request handlers; no other Arc exists yet.
                Arc::get_mut(shared)
                    .expect("config reloader is installed before serving")
                    .config_reloader = Some(reloader);
            }
        }
        self
    }

    fn request_state(&self) -> io::Result<ApiState> {
        match self {
            Self::Static(state) => Ok(state.clone()),
            Self::Generations(shared) => {
                let generation = shared.generations.pin()?;
                let snapshot = generation.snapshot().clone();
                let health = {
                    let mut cache = shared
                        .health
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    cache.retain(health::CachedHealth::is_live);
                    if let Some(cached) = cache.iter().find(|cached| cached.matches(&snapshot)) {
                        Arc::new(cached.restore(snapshot.clone()))
                    } else {
                        let health = health::HealthState::for_generation(
                            snapshot.clone(),
                            shared.tls.clone(),
                            shared.health_pending.clone(),
                        );
                        // Core permits four retained generations plus current.
                        // Eviction drops history only; in-flight requests keep
                        // their own data, probe budgets and generation leases.
                        if cache.len() == HEALTH_GENERATIONS {
                            cache.remove(0);
                        }
                        cache.push(health.cached());
                        Arc::new(health)
                    }
                };
                Ok(ApiState {
                    config: Arc::new(ConfigView::new(
                        generation.general(),
                        generation.runtime_options(),
                        generation.log_config(),
                    )),
                    snapshot,
                    _generation: Some(generation),
                    health,
                    statistics: shared.statistics.clone(),
                    logs: shared.logs.clone(),
                    secret: shared.secret.clone(),
                    cors: shared.cors.clone(),
                    output_budget: shared.output_budget.clone(),
                    ui: shared.ui.clone(),
                    config_reloader: shared.config_reloader.clone(),
                })
            }
        }
    }

    fn ui(&self) -> PreparedUi {
        match self {
            Self::Static(state) => state.ui.clone(),
            Self::Generations(state) => state.ui.clone(),
        }
    }

    fn cors(&self) -> &ControllerCors {
        match self {
            Self::Static(state) => &state.cors,
            Self::Generations(state) => &state.cors,
        }
    }

    fn statistics(&self) -> Arc<statistics::Statistics> {
        match self {
            Self::Static(state) => state.statistics.clone(),
            Self::Generations(state) => state.statistics.clone(),
        }
    }

    #[cfg(test)]
    fn output_budget(&self) -> Arc<Semaphore> {
        match self {
            Self::Static(state) => state.output_budget.clone(),
            Self::Generations(state) => state.output_budget.clone(),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod connection_tests;

#[cfg(test)]
mod config_reload_tests;

#[cfg(test)]
mod config_patch_tests;

#[cfg(test)]
mod automatic_selection_tests;
