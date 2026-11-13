//! Bounded controller REST API sharing the existing Tokio/core runtime.
//! Unsupported control surfaces remain explicit; credentials and raw configs
//! never enter public views, access logs or error responses.

use std::io;
use std::sync::Arc;

use mihomo_config::{Config, ControllerCors};
use mihomo_core::RuntimeSnapshot;
use tokio::sync::Semaphore;

mod auth;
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

pub use health::{HealthProbe, HealthProbeUrl};
pub use server::ApiServer;
pub use ui::PreparedUi;

const BODY_LIMIT: usize = 64 * 1024;
const RESPONSE_LIMIT: usize = 1024 * 1024;
const RULES_RESPONSE_LIMIT: usize = 4 * RESPONSE_LIMIT;
const OUTPUT_BUDGET: usize = 8 * RESPONSE_LIMIT;

#[derive(Clone)]
pub(crate) struct ApiState {
    pub(crate) snapshot: Arc<RuntimeSnapshot>,
    pub(crate) health: Arc<health::HealthState>,
    pub(crate) statistics: Arc<statistics::Statistics>,
    pub(crate) logs: mihomo_log::LogBus,
    config: Arc<ConfigView>,
    secret: Arc<[u8]>,
    cors: ControllerCors,
    output_budget: Arc<Semaphore>,
    pub(crate) ui: PreparedUi,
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
            health,
            statistics,
            logs: mihomo_log::LogBus::global(),
            config: Arc::new(ConfigView {
                runtime: config.runtime.clone(),
                port: config.general.port.unwrap_or(0),
                socks_port: config.general.socks_port.unwrap_or(0),
                mixed_port: config.general.mixed_port.unwrap_or(0),
                redir_port: config.general.redir_port.unwrap_or(0),
                tproxy_port: config.general.tproxy_port.unwrap_or(0),
                allow_lan: config.general.allow_lan,
                bind_address: config.general.bind_address.clone(),
                log_level: config
                    .log
                    .log_level
                    .clone()
                    .unwrap_or_else(|| "info".into()),
            }),
            secret: Arc::from(config.controller.secret.as_bytes()),
            cors: config.controller.cors.clone(),
            output_budget: Arc::new(Semaphore::new(OUTPUT_BUDGET)),
            ui,
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod connection_tests;
