//! Runtime-generation background owners, separate from listeners and flows.
//!
//! Stopping background work does not close the resolvers used by existing
//! flows. The serving lifecycle calls finish only after those flows stop.

use std::io;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use mihomo_config::Config;
use mihomo_core::RuntimeSnapshot;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::preparation::check_stopped;

pub(crate) struct GenerationResources {
    snapshot: Arc<RuntimeSnapshot>,
    providers: Option<crate::rule_providers::Prepared>,
    health: Option<crate::group_health::Prepared>,
    persistence: Option<Arc<mihomo_dns::DnsRuntime>>,
    selected: bool,
}

pub(crate) struct RunningGenerationResources {
    snapshot: Arc<RuntimeSnapshot>,
    selected: bool,
    stop: watch::Sender<bool>,
    tasks: JoinSet<io::Result<()>>,
}

impl GenerationResources {
    /// Prepare without cancellation. The sender stays alive until every
    /// required preparation phase and its blocking work have completed.
    pub(crate) async fn prepare(
        config: &Config,
        directory: &Path,
        snapshot: Arc<RuntimeSnapshot>,
        previous: Option<&Arc<RuntimeSnapshot>>,
    ) -> anyhow::Result<Self> {
        let (stop, stopped) = watch::channel(false);
        let result = Self::prepare_until(config, directory, snapshot, previous, stopped).await;
        drop(stop);
        result
    }

    /// Cooperatively cancel network preparation and await already-started
    /// blocking work before closing initialized resolvers. The caller must
    /// retain this future until completion; dropping it does not drain work.
    pub(crate) async fn prepare_until(
        config: &Config,
        directory: &Path,
        snapshot: Arc<RuntimeSnapshot>,
        previous: Option<&Arc<RuntimeSnapshot>>,
        stopped: watch::Receiver<bool>,
    ) -> anyhow::Result<Self> {
        #[cfg(test)]
        {
            Self::prepare_until_impl(config, directory, snapshot, previous, stopped, None).await
        }
        #[cfg(not(test))]
        {
            Self::prepare_until_impl(config, directory, snapshot, previous, stopped).await
        }
    }

    async fn prepare_until_impl(
        config: &Config,
        directory: &Path,
        snapshot: Arc<RuntimeSnapshot>,
        previous: Option<&Arc<RuntimeSnapshot>>,
        stopped: watch::Receiver<bool>,
        #[cfg(test)] initialized_hook: Option<Box<dyn FnOnce() -> io::Result<()> + Send>>,
    ) -> anyhow::Result<Self> {
        // Validate before entering the error-cleanup path: a caller must not
        // be able to pass the current owner as a candidate and close it.
        if let Some(previous) = previous {
            if !snapshot.resource_epoch().is_unpublished()
                || !snapshot
                    .resource_epoch()
                    .shares_fence(previous.resource_epoch())
                || !Arc::ptr_eq(snapshot.connections(), previous.connections())
                || !previous.resource_epoch().is_current()?
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "resource inheritance requires an unpublished related generation",
                ))
                .context("preparing runtime generation resources");
            }
        }
        // Pre-cancellation does not adopt or close resources that the caller
        // might already have initialized on this snapshot.
        check_stopped(&stopped)?;
        #[cfg(test)]
        let result = Self::prepare_inner(
            config,
            directory,
            snapshot.clone(),
            previous,
            stopped,
            initialized_hook,
        )
        .await;
        #[cfg(not(test))]
        let result =
            Self::prepare_inner(config, directory, snapshot.clone(), previous, stopped).await;
        if result.is_err() {
            snapshot.shutdown_resolver().await;
        }
        result
    }

    async fn prepare_inner(
        config: &Config,
        directory: &Path,
        snapshot: Arc<RuntimeSnapshot>,
        previous: Option<&Arc<RuntimeSnapshot>>,
        stopped: watch::Receiver<bool>,
        #[cfg(test)] initialized_hook: Option<Box<dyn FnOnce() -> io::Result<()> + Send>>,
    ) -> anyhow::Result<Self> {
        let selected = config.controller.address.is_some() && config.profile.store_selected;
        let initializing = snapshot.clone();
        let previous = previous.cloned();
        let path = directory.to_path_buf();
        let initializing_stop = stopped.clone();
        // Never select cancellation against this handle: even after the
        // caller requests stop, the worker retains its resources until its
        // current IO completes and the next checkpoint can observe stop.
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            check_stopped(&initializing_stop)?;
            initializing
                .initialize_geoip(&path)
                .context("initializing GEOIP resources")?;
            check_stopped(&initializing_stop)?;
            match previous {
                Some(previous) => initializing.initialize_dns_with_router_from(&previous, &path),
                None => initializing.initialize_dns_with_router(&path),
            }
            .context("initializing DNS resources")?;
            check_stopped(&initializing_stop)?;
            initializing
                .initialize_tls()
                .context("initializing TLS trust resources")?;
            check_stopped(&initializing_stop)?;
            initializing
                .initialize_resolver()
                .context("initializing the system address resolver")?;
            #[cfg(test)]
            if let Some(hook) = initialized_hook {
                hook()?;
            }
            check_stopped(&initializing_stop)?;
            if selected && !initializing.rule_provider_plans().is_empty() {
                initializing
                    .restore_selected_for_resources(&path)
                    .context("restoring selected routes for rule-provider initialization")?;
            }
            check_stopped(&initializing_stop)?;
            Ok(())
        })
        .await
        .map_err(|_| io::Error::other("runtime generation preparation worker failed"))??;
        check_stopped(&stopped)?;
        let providers = crate::rule_providers::Prepared::prepare_until(
            snapshot.clone(),
            directory,
            &config.resolved_log_file(directory),
            stopped.clone(),
        )
        .await
        .context("initializing required rule providers")?;
        check_stopped(&stopped)?;
        let health = if snapshot.automatic_group_plans().is_empty() {
            None
        } else {
            let initializing = snapshot.clone();
            let stopped = stopped.clone();
            Some(
                tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                    check_stopped(&stopped)?;
                    // HTTPS probes may load system trust during construction.
                    let health = crate::group_health::Prepared::new(initializing)
                        .context("initializing automatic group health checks")?;
                    check_stopped(&stopped)?;
                    Ok(health)
                })
                .await
                .map_err(|_| io::Error::other("runtime generation preparation worker failed"))??,
            )
        };
        let persistence = snapshot
            .dns_runtime()?
            .filter(|runtime| runtime.has_persistence())
            .cloned();
        check_stopped(&stopped)?;
        Ok(Self {
            snapshot,
            providers,
            health,
            persistence,
            selected,
        })
    }

    /// Startup calls this only after every required listener has bound.
    pub(crate) fn initialize_selected(&self, directory: &Path) -> anyhow::Result<()> {
        if self.selected {
            self.snapshot
                .initialize_selected(directory)
                .context("initializing selected-group persistence")?;
        }
        Ok(())
    }

    pub(crate) async fn start(mut self) -> io::Result<RunningGenerationResources> {
        self.snapshot.resource_epoch().with_current(|| Ok(()))?;
        // Candidate preparation leaves provider downloads in private staging.
        // Complete its fallible activation before spawning any periodic task.
        // This is still per-file activation, not a reload commit transaction.
        if let Some(providers) = &mut self.providers {
            providers.activate_staged().await?;
        }
        self.snapshot.resource_epoch().with_current(|| Ok(()))?;
        let (stop, stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();
        if let Some(providers) = self.providers {
            tasks.spawn(providers.serve(stopped.clone()));
        }
        if let Some(health) = self.health {
            tasks.spawn(health.serve(stopped.clone()));
        }
        if self.selected {
            tasks.spawn(crate::selected_persistence::serve(
                self.snapshot.clone(),
                stopped.clone(),
            ));
        }
        if let Some(runtime) = self.persistence {
            tasks.spawn(runtime.serve_persistence(stopped));
        }
        Ok(RunningGenerationResources {
            snapshot: self.snapshot,
            selected: self.selected,
            stop,
            tasks,
        })
    }
}

impl RunningGenerationResources {
    pub(crate) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(crate) async fn join_next(&mut self) -> Option<io::Result<()>> {
        self.tasks.join_next().await.map(|result| {
            result.unwrap_or_else(|_| Err(io::Error::other("runtime generation task failed")))
        })
    }

    /// Signal cancellation without waiting for listener or flow shutdown.
    pub(crate) fn request_stop(&self) {
        let _ = self.stop.send(true);
    }

    /// Retire periodic/network work and await started blocking commits. The
    /// caller retains this owner until old flows no longer need its resolver.
    pub(crate) async fn stop(&mut self) -> io::Result<()> {
        self.request_stop();
        let mut result = Ok(());
        while let Some(stopped) = self.join_next().await {
            if result.is_ok() {
                result = self.retirement_result(stopped);
            }
        }
        result
    }

    fn retirement_result(&self, result: io::Result<()>) -> io::Result<()> {
        match result {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                if self.snapshot.resource_epoch().is_current()? {
                    Err(error)
                } else {
                    Ok(())
                }
            }
            other => other,
        }
    }

    /// Complete shutdown after listener/flow tasks have drained. Continue all
    /// cleanup steps even when one fails, returning the first failure once.
    pub(crate) async fn finish(mut self) -> io::Result<()> {
        let mut result = self.stop().await;
        match self.snapshot.resource_epoch().is_current() {
            Ok(true) => {
                let saved = match self.snapshot.dns_runtime() {
                    Ok(Some(runtime)) => runtime.flush_final().await,
                    Ok(None) => Ok(()),
                    Err(error) => Err(error),
                };
                if result.is_ok() {
                    result = self.retirement_result(saved);
                }
                if self.selected {
                    let saved = crate::selected_persistence::flush(self.snapshot.clone()).await;
                    if result.is_ok() {
                        result = self.retirement_result(saved);
                    }
                }
            }
            Ok(false) => {}
            Err(error) if result.is_ok() => result = Err(error),
            Err(_) => {}
        }
        self.snapshot.shutdown_resolver().await;
        result
    }
}

#[cfg(test)]
#[path = "generation_resources_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "generation_prepare_cancel_tests.rs"]
mod prepare_cancel_tests;
