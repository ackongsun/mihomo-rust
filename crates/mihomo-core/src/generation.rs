//! Pinned configuration generations. Resource preparation and task ownership
//! belong to the app; this store alone does not implement configuration reload.
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use mihomo_auth::Authenticator;
use mihomo_common::ResourceEpoch;
use mihomo_config::{Config, ConfigError, General, LogConfig, RuntimeOptions};

use crate::selected::{SelectedHandoff, SelectedPersistence};
use crate::{ConnectionRegistry, CoreError, RuntimeSnapshot};

// Keep old connections alive without allowing repeated changes to retain an
// unbounded number of complete DNS/routing/authentication configurations.
const MAX_RETIRED_GENERATIONS: usize = 4;

pub struct RuntimeGeneration {
    snapshot: Arc<RuntimeSnapshot>,
    authenticator: Arc<Authenticator>,
    general: General,
    runtime: RuntimeOptions,
    log: LogConfig,
    ever_published: AtomicBool,
}

impl RuntimeGeneration {
    fn compile(
        config: &Config,
        connections: Arc<ConnectionRegistry>,
        resource_epoch: ResourceEpoch,
        health_probe_budget: Arc<mihomo_budget::Budget>,
    ) -> Result<Arc<Self>, CoreError> {
        let snapshot = Arc::new(RuntimeSnapshot::from_config_with_context(
            config,
            connections,
            resource_epoch,
            health_probe_budget,
        )?);
        let authenticator = Arc::new(
            Authenticator::from_credentials(&config.authentication).map_err(|_| {
                CoreError::Config(ConfigError::Unsupported(
                    "invalid inbound authentication entry".into(),
                ))
            })?,
        );
        Ok(Arc::new(Self {
            snapshot,
            authenticator,
            general: config.general.clone(),
            runtime: config.runtime.clone(),
            log: config.log.clone(),
            ever_published: AtomicBool::new(false),
        }))
    }

    pub fn snapshot(&self) -> &Arc<RuntimeSnapshot> {
        &self.snapshot
    }
    pub fn authenticator(&self) -> &Arc<Authenticator> {
        &self.authenticator
    }
    pub fn general(&self) -> &General {
        &self.general
    }
    pub fn runtime_options(&self) -> &RuntimeOptions {
        &self.runtime
    }
    pub fn log_config(&self) -> &LogConfig {
        &self.log
    }
}

impl fmt::Debug for RuntimeGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeGeneration")
            .field("rule_count", &self.snapshot.rule_count())
            .field("authentication_count", &self.authenticator.user_count())
            .finish_non_exhaustive()
    }
}

struct Published {
    current: Arc<RuntimeGeneration>,
    retired: Vec<Retired>,
}

struct Retired {
    snapshot: Weak<RuntimeSnapshot>,
    authenticator: Weak<Authenticator>,
}

struct Shared {
    connections: Arc<ConnectionRegistry>,
    health_probe_budget: Arc<mihomo_budget::Budget>,
    resource_epoch: ResourceEpoch,
    published: Mutex<Published>,
}

/// Cheap shared reads pin one coherent generation. No task, runtime, queue or
/// per-reader copy is created; existing pins remain valid after publication.
#[derive(Clone)]
pub struct RuntimeGenerations {
    shared: Arc<Shared>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GenerationCommitError {
    #[error("runtime generation changed while preparing the candidate")]
    Stale,
    #[error("retired runtime generation capacity exceeded")]
    RetainedLimit,
    #[error("candidate uses a different connection registry")]
    ForeignConnections,
    #[error("cannot republish the same runtime generation")]
    SameGeneration,
    #[error("cannot republish a previously published runtime generation")]
    AlreadyPublished,
    #[error("runtime generation publication is unavailable")]
    Unavailable,
    #[error("runtime resource activation failed")]
    ActivationFailed,
    #[error("runtime resource recovery is required before further writes")]
    RecoveryRequired,
}

impl RuntimeGenerations {
    /// Pure compilation, matching the CLI's validation path. Required runtime
    /// resources must still be initialized by their owner before serving.
    pub fn from_config(config: &Config) -> Result<Self, CoreError> {
        config.validate()?;
        let health_probe_budget = Arc::new(mihomo_budget::Budget::new(
            config.runtime.health_check_concurrency,
        ));
        let connections = Arc::new(ConnectionRegistry::new());
        let resource_epoch = ResourceEpoch::active();
        let current = RuntimeGeneration::compile(
            config,
            connections.clone(),
            resource_epoch.clone(),
            health_probe_budget.clone(),
        )?;
        current.ever_published.store(true, Ordering::Relaxed);
        Ok(Self {
            shared: Arc::new(Shared {
                connections,
                health_probe_budget,
                resource_epoch,
                published: Mutex::new(Published {
                    current,
                    retired: Vec::with_capacity(MAX_RETIRED_GENERATIONS),
                }),
            }),
        })
    }

    pub fn pin(&self) -> io::Result<Arc<RuntimeGeneration>> {
        self.shared
            .published
            .lock()
            .map(|state| state.current.clone())
            .map_err(|_| io::Error::other("runtime generation publication is unavailable"))
    }

    pub fn connections(&self) -> &Arc<ConnectionRegistry> {
        &self.shared.connections
    }

    /// Build an unpublished candidate without reading files or binding ports.
    pub fn compile_candidate(&self, config: &Config) -> Result<Arc<RuntimeGeneration>, CoreError> {
        RuntimeGeneration::compile(
            config,
            self.shared.connections.clone(),
            self.shared.resource_epoch.candidate(),
            self.shared.health_probe_budget.clone(),
        )
    }

    /// The caller must finish resource preparation before committing. Stale or
    /// over-capacity changes leave the current value and existing pins intact.
    /// The returned old value lets the owner retire its background resources;
    /// this method neither shuts down old DNS work nor cancels connections.
    /// This may wait for earlier persistent IO; a serving app must invoke it
    /// on an owned blocking worker rather than blocking a Tokio worker.
    pub fn try_commit(
        &self,
        expected: &Arc<RuntimeGeneration>,
        candidate: Arc<RuntimeGeneration>,
    ) -> Result<Arc<RuntimeGeneration>, GenerationCommitError> {
        self.try_commit_with(expected, candidate, |selected| {
            if let Some(selected) = selected {
                selected.persist().map_err(|error| {
                    if crate::selected::recovery_required(&error) {
                        GenerationCommitError::RecoveryRequired
                    } else {
                        GenerationCommitError::ActivationFailed
                    }
                })?;
            }
            Ok(())
        })
    }

    /// Activate prepared files and the latest bounded selected image before
    /// publishing either the generation or its resource epoch. On error, the
    /// callback must restore every live file before returning. Report failed
    /// restoration as RecoveryRequired to block subsequent resource writers.
    /// Callback success is followed only by infallible in-memory publication;
    /// post-commit backup cleanup belongs to the caller after this returns.
    pub fn try_commit_with(
        &self,
        expected: &Arc<RuntimeGeneration>,
        candidate: Arc<RuntimeGeneration>,
        activate: impl FnOnce(Option<&SelectedPersistence>) -> Result<(), GenerationCommitError>,
    ) -> Result<Arc<RuntimeGeneration>, GenerationCommitError> {
        if !Arc::ptr_eq(candidate.snapshot.connections(), &self.shared.connections) {
            return Err(GenerationCommitError::ForeignConnections);
        }
        {
            let mut state = self
                .shared
                .published
                .lock()
                .map_err(|_| GenerationCommitError::Unavailable)?;
            Self::validate(&mut state, expected, &candidate)?;
        }
        let epoch = candidate.snapshot.resource_epoch().clone();
        match epoch.publish_after(|| {
            {
                let mut state = self
                    .shared
                    .published
                    .lock()
                    .map_err(|_| GenerationCommitError::Unavailable)?;
                Self::validate(&mut state, expected, &candidate)?;
            }
            let handoff =
                SelectedHandoff::begin(expected.snapshot.clone(), candidate.snapshot.clone())
                    .map_err(|_| GenerationCommitError::ActivationFailed)?;
            if let Err(error) = activate(handoff.persistence()) {
                if error == GenerationCommitError::RecoveryRequired {
                    epoch.block_writes();
                }
                return Err(error);
            }
            let previous = self.commit_validated(candidate);
            handoff.commit();
            Ok(previous)
        }) {
            Ok(result) => result,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let state = self
                    .shared
                    .published
                    .lock()
                    .map_err(|_| GenerationCommitError::Unavailable)?;
                Err(if !Arc::ptr_eq(&state.current, expected) {
                    GenerationCommitError::Stale
                } else {
                    GenerationCommitError::AlreadyPublished
                })
            }
            Err(_) => Err(GenerationCommitError::Unavailable),
        }
    }

    fn validate(
        state: &mut Published,
        expected: &Arc<RuntimeGeneration>,
        candidate: &Arc<RuntimeGeneration>,
    ) -> Result<(), GenerationCommitError> {
        if !Arc::ptr_eq(&state.current, expected) {
            return Err(GenerationCommitError::Stale);
        }
        if Arc::ptr_eq(&state.current, candidate) {
            return Err(GenerationCommitError::SameGeneration);
        }
        if candidate.ever_published.load(Ordering::Relaxed) {
            return Err(GenerationCommitError::AlreadyPublished);
        }
        state.retired.retain(|generation| {
            generation.snapshot.strong_count() != 0 || generation.authenticator.strong_count() != 0
        });
        if state.retired.len() >= MAX_RETIRED_GENERATIONS {
            return Err(GenerationCommitError::RetainedLimit);
        }
        Ok(())
    }

    fn commit_validated(&self, candidate: Arc<RuntimeGeneration>) -> Arc<RuntimeGeneration> {
        // Validation and callback ran under the shared epoch fence. No other
        // publisher can change current or consume retired capacity here. Keep
        // the pin lock short, and never report a new fallible step after file
        // activation succeeded. Ordinary pinning executes no user callbacks.
        // Expansion wakes admission waiters. Keep the pin lock free while
        // waking them; a synchronous waker may inspect the current generation.
        // The epoch fence still excludes other publishers. Until publication,
        // an old pin may briefly observe the new process-wide admission limit.
        self.shared
            .health_probe_budget
            .set_limit(candidate.runtime.health_check_concurrency);
        let mut state = self
            .shared
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Publication is serialized by this store. A generation can never be
        // published twice, preventing A -> B -> A from accepting a stale pin.
        // Cloning a component Arc must not bypass the capacity bound, even
        // after the caller releases its encompassing generation pin.
        let retired = Retired {
            snapshot: Arc::downgrade(&state.current.snapshot),
            authenticator: Arc::downgrade(&state.current.authenticator),
        };
        state.retired.push(retired);
        candidate.ever_published.store(true, Ordering::Relaxed);
        std::mem::replace(&mut state.current, candidate)
    }
}

#[cfg(test)]
#[path = "generation_tests.rs"]
mod tests;
