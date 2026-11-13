//! Runtime-generation background owners, separate from listeners and flows.
//!
//! Stopping background work does not close the resolvers used by existing
//! flows. The serving lifecycle calls finish only after those flows stop.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use mihomo_config::Config;
use mihomo_core::{GenerationCommitError, RuntimeGeneration, RuntimeGenerations, RuntimeSnapshot};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::preparation::check_stopped;

#[derive(Debug)]
struct ActivationWorkerFailed;

impl std::fmt::Display for ActivationWorkerFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("runtime activation worker failed")
    }
}

impl std::error::Error for ActivationWorkerFailed {}

pub(crate) fn activation_worker_failed(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<ActivationWorkerFailed>())
}

pub(crate) struct GenerationResources {
    snapshot: Arc<RuntimeSnapshot>,
    directory: PathBuf,
    providers: Option<crate::rule_providers::Prepared>,
    health: Option<crate::group_health::Prepared>,
    persistence: Option<Arc<mihomo_dns::DnsRuntime>>,
    selected: bool,
    background_stop: Option<watch::Receiver<bool>>,
    logging: Option<crate::logging::Prepared>,
}

/// Internal publication request. The serving coordinator must retain and
/// await start through completion; dropping it is not a cancellation barrier.
pub(crate) struct GenerationCommit {
    pub(crate) generations: RuntimeGenerations,
    pub(crate) previous: Arc<RuntimeGeneration>,
    pub(crate) candidate: Arc<RuntimeGeneration>,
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
        let log_path = config.resolved_log_file(directory);
        let initializing_stop = stopped.clone();
        // Never select cancellation against this handle: even after the
        // caller requests stop, the worker retains its resources until its
        // current IO completes and the next checkpoint can observe stop.
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            check_stopped(&initializing_stop)?;
            crate::log_resources::validate(&path, &[log_path], &[initializing.as_ref()])
                .context("validating log and runtime resource paths")?;
            initializing
                .initialize_geoip(&path)
                .context("initializing GEOIP resources")?;
            check_stopped(&initializing_stop)?;
            match previous.as_ref() {
                Some(previous) => initializing.initialize_dns_with_router_from(previous, &path),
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
            if selected {
                if let Some(previous) = previous.as_ref() {
                    initializing
                        .initialize_selected_from(previous, &path)
                        .context("inheriting selected routes for rule-provider initialization")?;
                } else if !initializing.rule_provider_plans().is_empty() {
                    initializing
                        .restore_selected_for_resources(&path)
                        .context("restoring selected routes for rule-provider initialization")?;
                }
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
            directory: directory.to_path_buf(),
            providers,
            health,
            persistence,
            selected,
            background_stop: None,
            logging: None,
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

    /// Dispose a fully prepared candidate whose submission was cancelled.
    /// The supervisor must keep awaiting this cleanup; dropping its future is
    /// not a resolver-drain barrier. A published owner belongs to finish instead.
    pub(crate) async fn discard(self) -> io::Result<()> {
        if !self.snapshot.resource_epoch().is_unpublished() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "only an unpublished runtime candidate can be discarded",
            ));
        }
        self.snapshot.shutdown_resolver().await;
        // Prepared provider owners retain private staging until all admitted
        // preparation work finishes; dropping them now removes those sources.
        drop(self);
        Ok(())
    }

    pub(crate) async fn start(
        self,
        commit: Option<GenerationCommit>,
    ) -> io::Result<RunningGenerationResources> {
        #[cfg(test)]
        {
            self.start_impl(commit, None).await
        }
        #[cfg(not(test))]
        {
            self.start_impl(commit).await
        }
    }

    pub(crate) fn with_background_stop(mut self, stopped: watch::Receiver<bool>) -> Self {
        self.background_stop = Some(stopped);
        self
    }

    pub(crate) fn with_logging(mut self, logging: Option<crate::logging::Prepared>) -> Self {
        self.logging = logging;
        self
    }

    #[cfg(test)]
    pub(crate) async fn start_with_hook(
        self,
        commit: Option<GenerationCommit>,
        hook: Option<Box<dyn FnOnce() + Send>>,
    ) -> io::Result<RunningGenerationResources> {
        self.start_impl(commit, hook).await
    }

    async fn start_impl(
        self,
        commit: Option<GenerationCommit>,
        #[cfg(test)] hook: Option<Box<dyn FnOnce() + Send>>,
    ) -> io::Result<RunningGenerationResources> {
        let snapshot = self.snapshot.clone();
        let reloading = commit.is_some();
        // The blocking owner covers the complete cache transaction, runtime
        // publication, bookkeeping and cleanup. Never cancel this admitted job.
        let job = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            if let Some(hook) = hook {
                hook();
            }
            let mut resources = self;
            let result = resources.activate(commit);
            (resources, result)
        });
        let (resources, result) = match job.await {
            Ok(result) => result,
            Err(_) => {
                // Startup has no serving observers. A reload may already have
                // published before an unknown worker failure; that resolver
                // must survive until the supervisor joins all serving flows.
                if !reloading || snapshot.resource_epoch().is_unpublished() {
                    snapshot.shutdown_resolver().await;
                }
                return Err(io::Error::other(ActivationWorkerFailed));
            }
        };
        if let Err(error) = result {
            // A rejected stale/foreign request must not close the serving
            // resolver. Only dispose an unpublished candidate we still own.
            if snapshot.resource_epoch().is_unpublished() {
                snapshot.shutdown_resolver().await;
            }
            return Err(error);
        }
        let stopped = resources
            .background_stop
            .as_ref()
            .is_some_and(|stopped| *stopped.borrow() || stopped.has_changed().is_err());
        Ok(resources.start_tasks(stopped))
    }

    fn activate(&mut self, commit: Option<GenerationCommit>) -> io::Result<()> {
        if commit
            .as_ref()
            .is_some_and(|commit| !Arc::ptr_eq(&self.snapshot, commit.candidate.snapshot()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "runtime activation candidate does not own these resources",
            ));
        }
        let plan = match &self.providers {
            Some(providers) => providers.activation_plan()?,
            None => crate::rule_providers::ActivationPlan::empty(&self.directory),
        };
        let epoch = self.snapshot.resource_epoch().clone();
        let mut activation = None;
        let mut logging = self.logging.take();
        let mut activate = |selected: Option<&mihomo_core::SelectedPersistence>| {
            let mut batch = if plan.is_empty() && selected.is_none() {
                None
            } else {
                Some(plan.prepare(selected.map(|value| (value.path(), value.bytes())))?)
            };
            if let Some(batch) = &mut batch {
                batch.apply()?;
            }
            if let Some(providers) = &mut self.providers {
                let stamps = batch.as_ref().map(|batch| batch.stamps()).unwrap_or(&[]);
                if let Err(error) = providers.mark_activated(stamps) {
                    if let Some(batch) = &mut batch {
                        batch.rollback()?;
                    }
                    return Err(error);
                }
            }
            // The logger update is the final fallible activation step, under
            // the same epoch fence as the provider/selected cache batch. Core
            // publication after callback success is infallible; a dead logger
            // must instead restore those files and retain the old generation.
            if let Some(logging) = logging.take() {
                if let Err(error) = logging.commit() {
                    if let Some(batch) = &mut batch {
                        batch.rollback()?;
                    }
                    return Err(error);
                }
            }
            activation = batch;
            Ok(())
        };
        if let Some(commit) = commit {
            let mut activation_error = None;
            let result = commit.generations.try_commit_with(
                &commit.previous,
                commit.candidate,
                |selected| {
                    activate(selected).map_err(|error| {
                        let kind = if crate::provider_store::is_recovery_required(&error) {
                            GenerationCommitError::RecoveryRequired
                        } else {
                            GenerationCommitError::ActivationFailed
                        };
                        activation_error = Some(error);
                        kind
                    })
                },
            );
            if let Err(error) = result {
                return Err(activation_error.unwrap_or_else(|| io::Error::other(error)));
            }
        } else {
            epoch.with_current(|| {
                let result = activate(None);
                if result
                    .as_ref()
                    .is_err_and(crate::provider_store::is_recovery_required)
                {
                    epoch.block_writes();
                }
                result
            })?;
        }
        if let Some(activation) = activation {
            // Once publication succeeds, backup cleanup cannot revoke it.
            if let Err(error) = activation.finish() {
                tracing::warn!(kind = ?error.kind(), "runtime cache activation committed with pending backup cleanup");
            }
        }
        Ok(())
    }

    fn start_tasks(self, stopping: bool) -> RunningGenerationResources {
        let (stop, stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();
        if stopping {
            stop.send_replace(true);
            return RunningGenerationResources {
                snapshot: self.snapshot,
                selected: self.selected,
                stop,
                tasks,
            };
        }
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
        RunningGenerationResources {
            snapshot: self.snapshot,
            selected: self.selected,
            stop,
            tasks,
        }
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
        // Retain the stop bit even when this owner had no background tasks
        // and therefore no watch receivers. Retirement still requires stop.
        self.stop.send_replace(true);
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

    /// Reclaim a stopped old owner only when its last business pin is gone.
    /// The atomic unwrap also prevents a concurrent Weak upgrade from racing
    /// resolver shutdown. Failure returns the same owner for a later attempt.
    pub(crate) async fn try_finish_retired(self) -> Result<io::Result<()>, Self> {
        let stopped = *self.stop.borrow();
        if !stopped
            || !self.tasks.is_empty()
            || !matches!(self.snapshot.resource_epoch().is_current(), Ok(false))
        {
            return Err(self);
        }
        let Self {
            snapshot,
            selected,
            stop,
            tasks,
        } = self;
        match Arc::try_unwrap(snapshot) {
            Ok(snapshot) => {
                // This is an already retired epoch: no final persistent write
                // is allowed. The owned snapshot can still drain its resolver.
                snapshot.shutdown_resolver().await;
                Ok(Ok(()))
            }
            Err(snapshot) => Err(Self {
                snapshot,
                selected,
                stop,
                tasks,
            }),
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

#[cfg(all(test, unix))]
#[path = "generation_commit_tests.rs"]
mod commit_tests;

#[cfg(test)]
#[path = "generation_retirement_tests.rs"]
mod retirement_tests;
