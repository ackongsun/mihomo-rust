//! A single service-owned reload pipeline. Request futures only observe it.
use std::fmt;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use mihomo_config::{load_config_file, Config};
use mihomo_core::{GenerationCommitError, RuntimeGenerations};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinError, JoinHandle};
use tokio::time::{Instant, MissedTickBehavior};

use crate::generation_resources::{
    GenerationCommit, GenerationResources, RunningGenerationResources,
};
use crate::reload_diagnostics::{PrepareFailure, Stage};

const PREPARING: u8 = 0;
const COMMITTING: u8 = 1;
const CANCELLED: u8 = 2;
const IDLE: u8 = 3;
const RETIRED_LIMIT: usize = 4;
const REAP_INTERVAL: Duration = Duration::from_millis(100);

/// Errors contain no submitted configuration, paths or credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadError {
    NotImplemented,
    Busy,
    Stopped,
    RequiresRestart,
    InvalidConfig,
    InvalidPath,
    PreparationFailed,
    CommitFailed,
    Stale,
    RetainedLimit,
    RecoveryRequired,
    Unavailable,
    CommittedButStopped,
}

impl fmt::Display for ReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotImplemented => "runtime configuration patch is not implemented",
            Self::Busy => "a runtime reload is already admitted",
            Self::Stopped => "runtime reload service stopped",
            Self::RequiresRestart => "runtime changes require restart",
            Self::InvalidConfig => "invalid runtime reload configuration",
            Self::InvalidPath => "invalid runtime reload configuration path",
            Self::PreparationFailed => "runtime reload resource preparation failed",
            Self::CommitFailed => "runtime reload activation failed; previous generation retained",
            Self::Stale => "runtime changed while preparing reload",
            Self::RetainedLimit => "retired runtime generation capacity exceeded",
            Self::RecoveryRequired => "runtime cache recovery is required",
            Self::Unavailable => "runtime reload service is unavailable",
            Self::CommittedButStopped => "runtime reload committed but service retirement failed",
        })
    }
}
impl std::error::Error for ReloadError {}

/// Clones share one admission permit across both queueing and active work.
#[derive(Clone)]
pub struct ReloadHandle {
    sender: mpsc::Sender<Request>,
    admission: Arc<Semaphore>,
    gate: Arc<AtomicU8>,
}

/// Dropping a receipt does not cancel an admitted service-owned reload.
pub struct ReloadReceipt(oneshot::Receiver<Result<(), ReloadError>>);
impl Future for ReloadReceipt {
    type Output = Result<(), ReloadError>;
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0)
            .poll(context)
            .map(|result| result.unwrap_or(Err(ReloadError::Stopped)))
    }
}

enum Input {
    Patch(mihomo_api::ConfigPatchRequest),
    Config(Box<Config>),
    File,
    Http(mihomo_api::ConfigReloadRequest),
}
struct Request {
    input: Input,
    response: oneshot::Sender<Result<(), ReloadError>>,
    permit: OwnedSemaphorePermit,
}

pub(crate) struct ReloadRequests {
    receiver: mpsc::Receiver<Request>,
    admission: Arc<Semaphore>,
    gate: Arc<AtomicU8>,
}

pub(crate) fn channel() -> (ReloadHandle, ReloadRequests) {
    let (sender, receiver) = mpsc::channel(1);
    let admission = Arc::new(Semaphore::new(1));
    let gate = Arc::new(AtomicU8::new(IDLE));
    (
        ReloadHandle {
            sender,
            admission: admission.clone(),
            gate: gate.clone(),
        },
        ReloadRequests {
            receiver,
            admission,
            gate,
        },
    )
}

impl ReloadHandle {
    pub(crate) fn patch_request(
        &self,
        request: mihomo_api::ConfigPatchRequest,
    ) -> Result<ReloadReceipt, ReloadError> {
        self.submit(Input::Patch(request))
    }

    pub(crate) fn http_request(
        &self,
        request: mihomo_api::ConfigReloadRequest,
    ) -> Result<ReloadReceipt, ReloadError> {
        self.submit(Input::Http(request))
    }
    pub(crate) fn close(&self) {
        self.admission.close();
        // Shutdown and commit share one CAS gate. Closing must not depend on
        // the supervisor first being polled to observe its watch notification.
        self.gate.store(CANCELLED, Ordering::Release);
    }

    /// Nonblocking admission. Await the receipt to observe completion; the
    /// service retains the operation even if the requester disconnects.
    pub fn reload(&self, config: Config) -> Result<ReloadReceipt, ReloadError> {
        self.submit(Input::Config(Box::new(config)))
    }

    /// Re-read only the bound server's run-directory config.yaml. Resource
    /// paths keep their original root; no caller-supplied path is accepted.
    pub fn reload_from_file(&self) -> Result<ReloadReceipt, ReloadError> {
        self.submit(Input::File)
    }

    fn submit(&self, input: Input) -> Result<ReloadReceipt, ReloadError> {
        if self.sender.is_closed() {
            return Err(ReloadError::Stopped);
        }
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|error| {
                if matches!(error, tokio::sync::TryAcquireError::Closed) {
                    ReloadError::Stopped
                } else {
                    ReloadError::Busy
                }
            })?;
        let (response, receipt) = oneshot::channel();
        self.sender
            .try_send(Request {
                input,
                response,
                permit,
            })
            .map_err(|error| {
                if matches!(error, mpsc::error::TrySendError::Closed(_)) {
                    ReloadError::Stopped
                } else {
                    ReloadError::Busy
                }
            })?;
        Ok(ReloadReceipt(receipt))
    }
}

impl ReloadRequests {
    fn close(&mut self) {
        self.admission.close();
        self.gate.store(CANCELLED, Ordering::Release);
        self.receiver.close();
        while let Ok(request) = self.receiver.try_recv() {
            let _ = request.response.send(Err(ReloadError::Stopped));
        }
    }
}

type ListenerUpdate = (
    crate::tcp_listeners::Control,
    crate::tcp_listeners::Prepared,
);
type DnsUpdate = (
    mihomo_dns::DnsListenerControl,
    mihomo_dns::PreparedDnsListeners,
);
#[derive(Clone, Default)]
struct ResourceControls {
    capacity: Option<crate::capacity::Control>,
    tcp: Option<crate::tcp_listeners::Control>,
    dns: Option<mihomo_dns::DnsListenerControl>,
    logging: Option<crate::logging::Control>,
}
#[derive(Default)]
struct ListenerUpdates {
    tcp: Option<ListenerUpdate>,
    dns: Option<DnsUpdate>,
}
impl ListenerUpdates {
    async fn install(self, stop: &watch::Sender<bool>) -> io::Result<()> {
        if !*stop.borrow() {
            if let Some((control, prepared)) = self.tcp {
                control.install(prepared)?.await?;
            }
        }
        if !*stop.borrow() {
            if let Some((control, prepared)) = self.dns {
                control.install(prepared)?.await?;
            }
        }
        Ok(())
    }
}
#[derive(Clone)]
struct CurrentConfig {
    config: Config,
    // An explicit HTTP source remains reserved while this configuration is
    // current. The fixed default config.yaml is always a protected resource.
    source: Option<PathBuf>,
}
type WorkResult =
    Result<(RunningGenerationResources, CurrentConfig, ListenerUpdates), PrepareFailure>;
struct Work {
    job: JoinHandle<WorkResult>,
    cancel: watch::Sender<bool>,
    gate: Arc<AtomicU8>,
    admitted: Arc<AtomicBool>,
    response: Option<oneshot::Sender<Result<(), ReloadError>>>,
    permit: Option<OwnedSemaphorePermit>,
    deferred: Option<io::Result<()>>,
}

impl Work {
    fn cancel(&self) {
        let _ =
            self.gate
                .compare_exchange(PREPARING, CANCELLED, Ordering::AcqRel, Ordering::Acquire);
        self.cancel.send_replace(true);
    }
    fn reply(mut self, result: Result<(), ReloadError>) {
        // Release admission before acknowledgement: an immediate next request
        // must not spuriously see Busy after this receipt resolves.
        let mut phase = self.gate.load(Ordering::Acquire);
        while matches!(phase, PREPARING | COMMITTING) {
            match self
                .gate
                .compare_exchange_weak(phase, IDLE, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(current) => phase = current,
            }
        }
        drop(self.permit.take());
        if let Some(response) = self.response.take() {
            let _ = response.send(result);
        }
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        self.cancel();
    }
}

async fn joined(work: &mut Option<Work>) -> Result<WorkResult, JoinError> {
    match work {
        Some(work) => (&mut work.job).await,
        None => std::future::pending().await,
    }
}

async fn wait_stopped(mut stopped: watch::Receiver<bool>) {
    while !*stopped.borrow() {
        if stopped.changed().await.is_err() {
            break;
        }
    }
}

struct Cancellation {
    local: watch::Receiver<bool>,
    process: watch::Receiver<bool>,
    gate: Arc<AtomicU8>,
    admitted: Arc<AtomicBool>,
}

pub(crate) struct Supervisor {
    current: RunningGenerationResources,
    retired: Vec<RunningGenerationResources>,
    generations: RuntimeGenerations,
    config: CurrentConfig,
    directory: PathBuf,
    controls: ResourceControls,
    #[cfg(test)]
    commit_hook: Option<Box<dyn FnOnce() + Send>>,
}

pub(crate) struct SupervisorExit {
    current: RunningGenerationResources,
    retired: Vec<RunningGenerationResources>,
    generations: RuntimeGenerations,
    result: io::Result<()>,
}

impl Supervisor {
    fn request_stop(&self) {
        self.current.request_stop();
        // Cancellation must reach every old probe before waiting for any
        // owner's non-interruptible file work or another retirement barrier.
        for retired in &self.retired {
            retired.request_stop();
        }
    }

    pub(crate) fn new(
        current: RunningGenerationResources,
        generations: RuntimeGenerations,
        config: Config,
        directory: PathBuf,
    ) -> Self {
        Self {
            current,
            retired: Vec::with_capacity(RETIRED_LIMIT),
            generations,
            config: CurrentConfig {
                config,
                source: None,
            },
            directory,
            controls: ResourceControls::default(),
            #[cfg(test)]
            commit_hook: None,
        }
    }

    pub(crate) fn with_listeners(mut self, listeners: crate::tcp_listeners::Control) -> Self {
        self.controls.tcp = Some(listeners);
        self
    }

    pub(crate) fn with_dns_listener(mut self, listener: mihomo_dns::DnsListenerControl) -> Self {
        self.controls.dns = Some(listener);
        self
    }

    pub(crate) fn with_capacity(mut self, capacity: crate::capacity::Control) -> Self {
        self.controls.capacity = Some(capacity);
        self
    }

    pub(crate) fn with_logging(mut self, logging: crate::logging::Control) -> Self {
        self.controls.logging = Some(logging);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_commit_hook(mut self, hook: impl FnOnce() + Send + 'static) -> Self {
        self.commit_hook = Some(Box::new(hook));
        self
    }

    /// The serving future retains this supervisor until it has returned every
    /// owner. Only SupervisorExit::finish may close resolvers after flows join.
    pub(crate) async fn run(
        mut self,
        mut requests: ReloadRequests,
        stop: watch::Sender<bool>,
    ) -> SupervisorExit {
        let mut stopped = stop.subscribe();
        let mut connected = true;
        let mut work: Option<Work> = None;
        let mut result = Ok(());
        let mut reaping = tokio::time::interval_at(Instant::now() + REAP_INTERVAL, REAP_INTERVAL);
        reaping.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            if *stopped.borrow() {
                break;
            }
            let has_work = work.is_some();
            let monitor = work
                .as_ref()
                .is_none_or(|work| !work.admitted.load(Ordering::Acquire));
            tokio::select! {
                biased;
                _ = stopped.changed() => {}
                completed = joined(&mut work), if has_work => {
                    let work = work.take().expect("completed admitted work");
                    if let Err(error) = self.complete(work, completed, &stop).await { result = Err(error); break; }
                }
                background = self.current.join_next(), if monitor && !self.current.is_empty() => {
                    let background = background.unwrap_or_else(|| Err(io::Error::other("runtime background owner disappeared")));
                    // The worker can publish after select's guard was sampled.
                    // Defer a racing old-epoch completion until its result is known.
                    if let Some(work) = work.as_mut().filter(|work| work.admitted.load(Ordering::Acquire)) {
                        work.deferred = Some(background);
                    } else {
                        result = Err(background.err().unwrap_or_else(|| io::Error::other("runtime background task stopped unexpectedly")));
                        break;
                    }
                }
                request = requests.receiver.recv(), if connected && !has_work => {
                    let Some(request) = request else { connected = false; continue; };
                    // Small control changes use the same admission and stop
                    // gate, but do not prepare or retire a runtime generation.
                    if let Input::Patch(patch) = request.input {
                        let outcome = if requests.gate.compare_exchange(IDLE, COMMITTING, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                            let outcome = self.patch(patch);
                            let _ = requests.gate.compare_exchange(COMMITTING, IDLE, Ordering::AcqRel, Ordering::Acquire);
                            outcome
                        } else {
                            Err(ReloadError::Stopped)
                        };
                        drop(request.permit);
                        let fatal = outcome == Err(ReloadError::Unavailable);
                        if let Some(error) = outcome.err().filter(|_| !fatal) {
                            PrepareFailure::from(error).emit();
                        }
                        let _ = request.response.send(outcome);
                        if fatal { result = Err(io::Error::other(ReloadError::Unavailable)); break; }
                        continue;
                    }
                    if let Err(error) = self.reap().await {
                        let _ = request.response.send(Err(ReloadError::Unavailable));
                        result = Err(error); break;
                    }
                    if *stopped.borrow() {
                        let _ = request.response.send(Err(ReloadError::Stopped));
                        break;
                    }
                    if self.retired.len() >= RETIRED_LIMIT {
                        let Request { response, permit, .. } = request;
                        drop(permit);
                        PrepareFailure::from(ReloadError::RetainedLimit).emit();
                        let _ = response.send(Err(ReloadError::RetainedLimit));
                        continue;
                    }
                    let (cancel, cancellation) = watch::channel(false);
                    if requests.gate.compare_exchange(IDLE, PREPARING, Ordering::AcqRel, Ordering::Acquire).is_err() {
                        let _ = request.response.send(Err(ReloadError::Stopped));
                        continue;
                    }
                    let gate = requests.gate.clone();
                    let admitted = Arc::new(AtomicBool::new(false));
                    let signals = Cancellation { local: cancellation, process: stop.subscribe(), gate: gate.clone(), admitted: admitted.clone() };
                    let job = tokio::spawn(prepare_reload(
                        request.input, self.config.clone(), self.generations.clone(), self.directory.clone(), self.controls.clone(), signals,
                        #[cfg(test)] self.commit_hook.take(),
                    ));
                    work = Some(Work { job, cancel, gate, admitted, response: Some(request.response), permit: Some(request.permit), deferred: None });
                }
                _ = reaping.tick(), if !has_work && !self.retired.is_empty() => {
                    if let Err(error) = self.reap().await { result = Err(error); break; }
                }
            }
        }
        // Also wake listeners immediately on a subsystem failure. They can
        // drain while we finish an already-admitted blocking transaction.
        stop.send_replace(true);
        requests.close();
        self.request_stop();
        if let Some(mut work) = work {
            work.cancel();
            let completed = (&mut work.job).await;
            if let Err(error) = self.complete(work, completed, &stop).await {
                if result.is_ok() {
                    result = Err(error);
                }
            }
        }
        let drained = self.current.stop().await;
        if result.is_ok() {
            result = drained;
        }
        for retired in &mut self.retired {
            let drained = retired.stop().await;
            if result.is_ok() {
                result = drained;
            }
        }
        SupervisorExit {
            current: self.current,
            retired: self.retired,
            generations: self.generations,
            result,
        }
    }

    fn patch(&mut self, request: mihomo_api::ConfigPatchRequest) -> Result<(), ReloadError> {
        let current = self
            .generations
            .pin()
            .map_err(|_| ReloadError::Unavailable)?;
        let snapshot = current.snapshot();
        let before = snapshot.control_state();
        if let Some(level) = request.log_level {
            let logging = self
                .controls
                .logging
                .as_ref()
                .ok_or(ReloadError::NotImplemented)?;
            // This is the only fallible mutation. Do not publish either
            // metadata field until the real file filter accepted the update.
            if level != before.log_level {
                logging
                    .set_level(Some(level.as_str()))
                    .map_err(|_| ReloadError::CommitFailed)?;
            }
        }
        snapshot.patch_control(request.mode, request.log_level);
        if let Some(mode) = request.mode {
            self.config.config.general.mode = mode.as_str().into();
            if mode != before.mode {
                tracing::debug!(mode = mode.as_str(), "controller routing mode updated");
            }
        }
        if let Some(level) = request.log_level {
            self.config.config.log.log_level = Some(level.as_str().into());
        }
        Ok(())
    }

    async fn complete(
        &mut self,
        mut work: Work,
        completed: Result<WorkResult, JoinError>,
        stop: &watch::Sender<bool>,
    ) -> io::Result<()> {
        match completed {
            Ok(Ok((current, config, listeners))) => {
                let mut previous = std::mem::replace(&mut self.current, current);
                self.config = config;
                // Sockets were prepared before publication. Installing only
                // replaces the manager's accept plan; old handlers stay owned.
                // Retain both resource owners even if shutdown wins this ACK.
                let previous_stop = previous.stop_handle();
                let installed = {
                    let installing = listeners.install(stop);
                    let stopping = wait_stopped(stop.subscribe());
                    tokio::pin!(installing, stopping);
                    tokio::select! {
                        biased;
                        _ = &mut stopping => {
                            self.request_stop();
                            previous_stop();
                            installing.await
                        }
                        result = &mut installing => result,
                    }
                };
                let mut retired = {
                    let stopping = wait_stopped(stop.subscribe());
                    let draining = previous.retire();
                    tokio::pin!(stopping, draining);
                    tokio::select! {
                        biased;
                        _ = &mut stopping => {
                            self.request_stop();
                            previous_stop();
                            draining.await
                        }
                        result = &mut draining => result,
                    }
                };
                if let Some(Err(error)) = work.deferred.take() {
                    if error.kind() != io::ErrorKind::Interrupted && retired.is_ok() {
                        retired = Err(error);
                    }
                }
                self.retired.push(previous);
                // A normal global stop may close the manager between the
                // check and its ACK. No new accepts are needed after stop;
                // the admitted generation still belongs to final cleanup.
                // Actual manager failures also propagate via its serving task.
                if let Err(error) = installed {
                    if !*stop.borrow() {
                        work.reply(Err(ReloadError::CommittedButStopped));
                        return Err(error);
                    }
                }
                if let Err(error) = retired {
                    work.reply(Err(ReloadError::CommittedButStopped));
                    return Err(error);
                }
                work.reply(Ok(()));
                Ok(())
            }
            Ok(Err(error)) => {
                error.emit();
                let error = error.public;
                let fatal = matches!(
                    error,
                    ReloadError::RecoveryRequired | ReloadError::Unavailable
                );
                let background = work.deferred.take();
                let reply = if background.is_some() {
                    ReloadError::Unavailable
                } else {
                    error
                };
                work.reply(Err(reply));
                if let Some(background) = background {
                    return Err(background.err().unwrap_or_else(|| {
                        io::Error::other("runtime background task stopped during reload")
                    }));
                }
                if fatal {
                    Err(io::Error::other(error))
                } else {
                    Ok(())
                }
            }
            Err(_) => {
                PrepareFailure::at(ReloadError::Unavailable, Stage::Worker).emit();
                work.reply(Err(ReloadError::Unavailable));
                Err(io::Error::other("runtime reload worker failed"))
            }
        }
    }

    async fn reap(&mut self) -> io::Result<()> {
        let mut index = 0;
        while index < self.retired.len() {
            self.retired[index].reap_background()?;
            let owner = self.retired.remove(index);
            match owner.try_finish_retired().await {
                Ok(result) => result?,
                Err(owner) => {
                    self.retired.insert(index, owner);
                    index += 1;
                }
            }
        }
        Ok(())
    }
}

impl SupervisorExit {
    /// Transfer an already observed failure without closing any resources.
    /// The caller still owns this exit and must finish it after flows drain.
    pub(crate) fn take_result(&mut self) -> io::Result<()> {
        std::mem::replace(&mut self.result, Ok(()))
    }

    /// The caller must first stop and join every listener and connection.
    pub(crate) async fn finish(self) -> io::Result<()> {
        let mut result = self.result;
        let finished = self.current.finish().await;
        if result.is_ok() {
            result = finished;
        }
        for retired in self.retired {
            let finished = retired.finish().await;
            if result.is_ok() {
                result = finished;
            }
        }
        // An activation worker failure is fatal and may leave a published
        // snapshot without a returned background owner. Close the actual
        // publication only here, after the caller has joined serving flows.
        match self.generations.pin() {
            Ok(current) => current.snapshot().shutdown_resolver().await,
            Err(error) if result.is_ok() => result = Err(error),
            Err(_) => {}
        }
        result
    }
}

async fn prepare_reload(
    input: Input,
    current: CurrentConfig,
    generations: RuntimeGenerations,
    directory: PathBuf,
    controls: ResourceControls,
    signals: Cancellation,
    #[cfg(test)] hook: Option<Box<dyn FnOnce() + Send>>,
) -> WorkResult {
    let Cancellation {
        local: stopped,
        process,
        gate,
        admitted,
    } = signals;
    let previous = generations.pin().map_err(|error| {
        PrepareFailure::from_io(ReloadError::Unavailable, Stage::Resources, &error)
    })?;
    let compile_stop = stopped.clone();
    let compiling = generations.clone();
    let path = directory.clone();
    let can_rebind = controls.tcp.is_some();
    let can_rebind_dns = controls.dns.is_some();
    let logging_control = controls.logging.clone();
    let can_resize = controls.capacity.is_some();
    let old_snapshot = previous.snapshot().clone();
    let (config, candidate, rebind, dns_changed, logging, source) =
        tokio::task::spawn_blocking(move || {
            crate::preparation::check_stopped(&compile_stop).map_err(|_| ReloadError::Stopped)?;
            let CurrentConfig {
                config: current,
                source: old_source,
            } = current;
            let (config, rebind, source) = match input {
                Input::Patch(_) => return Err(ReloadError::Unavailable.into()),
                Input::Config(config) => (*config, false, None),
                Input::File => (
                    load_config_file(&path.join("config.yaml"))
                        .map_err(|error| PrepareFailure::from_config(&error))?,
                    false,
                    None,
                ),
                Input::Http(request) => {
                    let source = (request.payload.is_empty() && !request.path.is_empty())
                        .then(|| PathBuf::from(&request.path));
                    let (config, rebind) =
                        crate::http_reload::prepare_config(&current, &path, request)?;
                    let source = source
                        .map(|source| {
                            source.canonicalize().map_err(|error| {
                                PrepareFailure::from_io(
                                    ReloadError::InvalidPath,
                                    Stage::ConfigRead,
                                    &error,
                                )
                            })
                        })
                        .transpose()?;
                    (config, rebind, source)
                }
            };
            crate::preparation::check_stopped(&compile_stop).map_err(|_| ReloadError::Stopped)?;
            let candidate = compiling
                .compile_candidate(&config)
                .map_err(|error| PrepareFailure::from_compile(&error))?;
            crate::http_reload::validate(
                &current,
                &config,
                &path,
                rebind && can_rebind,
                can_rebind_dns,
                logging_control.as_ref(),
                can_resize,
            )?;
            // A library logger may have been attached at another path, and a
            // parent alias may since have moved. Protect the actual live sink.
            let live_log = logging_control
                .as_ref()
                .map(crate::logging::Control::bound_path)
                .transpose()
                .map_err(|error| {
                    PrepareFailure::from_io(ReloadError::PreparationFailed, Stage::LogPaths, &error)
                })?
                .flatten()
                .unwrap_or_else(|| current.resolved_log_file(&path));
            let log_paths = [live_log, config.resolved_log_file(&path)];
            crate::log_resources::validate(
                &path,
                &log_paths,
                &[old_snapshot.as_ref(), candidate.snapshot().as_ref()],
            )
            .map_err(|error| {
                PrepareFailure::from_io(ReloadError::PreparationFailed, Stage::LogPaths, &error)
            })?;
            let sources = old_source
                .iter()
                .chain(source.iter())
                .cloned()
                .collect::<Vec<_>>();
            crate::log_resources::validate_sources(&log_paths, &sources).map_err(|error| {
                PrepareFailure::from_io(ReloadError::PreparationFailed, Stage::LogPaths, &error)
            })?;
            let logging = match logging_control {
                Some(control) => control.prepare(&current, &config, &path).map_err(|error| {
                    PrepareFailure::from_io(ReloadError::PreparationFailed, Stage::Logging, &error)
                })?,
                None => None,
            };
            let dns_changed = crate::reload_policy::dns_address(&current)?
                != crate::reload_policy::dns_address(&config)?;
            crate::preparation::check_stopped(&compile_stop).map_err(|_| ReloadError::Stopped)?;
            Ok::<_, PrepareFailure>((config, candidate, rebind, dns_changed, logging, source))
        })
        .await
        .map_err(|_| PrepareFailure::at(ReloadError::Unavailable, Stage::Worker))??;
    if !Arc::ptr_eq(
        &generations.pin().map_err(|error| {
            PrepareFailure::from_io(ReloadError::Unavailable, Stage::Resources, &error)
        })?,
        &previous,
    ) {
        return Err(ReloadError::Stale.into());
    }
    if gate.load(Ordering::Acquire) == CANCELLED {
        return Err(ReloadError::Stopped.into());
    }
    let tcp = match controls.tcp.filter(|_| rebind) {
        Some(control) => {
            let prepared = control.prepare(&config.general).await.map_err(|error| {
                PrepareFailure::from_io(ReloadError::PreparationFailed, Stage::TcpListeners, &error)
            })?;
            Some((control, prepared))
        }
        None => None,
    };
    let dns = match controls.dns.filter(|_| dns_changed) {
        Some(control) => {
            let prepared = control
                .prepare(crate::reload_policy::dns_address(&config)?)
                .await
                .map_err(|error| {
                    PrepareFailure::from_io(
                        ReloadError::PreparationFailed,
                        Stage::DnsListeners,
                        &error,
                    )
                })?;
            Some((control, prepared))
        }
        None => None,
    };
    let listeners = ListenerUpdates { tcp, dns };
    let resources = GenerationResources::prepare_until(
        &config,
        &directory,
        candidate.snapshot().clone(),
        Some(previous.snapshot()),
        stopped.clone(),
    )
    .await
    .map_err(PrepareFailure::from_resources)?;
    let resources = resources
        .with_logging(logging)
        .with_capacity(controls.capacity, config.runtime.clone());
    if crate::preparation::check_stopped(&stopped).is_err()
        || gate
            .compare_exchange(PREPARING, COMMITTING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        resources.discard().await.map_err(|error| {
            PrepareFailure::from_io(ReloadError::Unavailable, Stage::Cleanup, &error)
        })?;
        return Err(ReloadError::Stopped.into());
    }
    admitted.store(true, Ordering::Release);
    let resources = resources.with_background_stop(process);
    let commit = Some(GenerationCommit {
        generations,
        previous,
        candidate,
    });
    #[cfg(test)]
    let started = resources.start_with_hook(commit, hook).await;
    #[cfg(not(test))]
    let started = resources.start(commit).await;
    started
        .map(|running| (running, CurrentConfig { config, source }, listeners))
        .map_err(|error| {
            let public = if crate::generation_resources::activation_worker_failed(&error) {
                ReloadError::Unavailable
            } else if crate::provider_store::is_recovery_required(&error) {
                ReloadError::RecoveryRequired
            } else {
                match error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<GenerationCommitError>())
                {
                    Some(GenerationCommitError::Stale) => ReloadError::Stale,
                    Some(GenerationCommitError::RetainedLimit) => ReloadError::RetainedLimit,
                    Some(
                        GenerationCommitError::Unavailable
                        | GenerationCommitError::RecoveryRequired,
                    ) => ReloadError::Unavailable,
                    _ => ReloadError::CommitFailed,
                }
            };
            PrepareFailure::from_io(public, Stage::Commit, &error)
        })
}

#[cfg(test)]
#[path = "reload_tests.rs"]
mod tests;
