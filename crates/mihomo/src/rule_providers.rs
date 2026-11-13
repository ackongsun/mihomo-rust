//! One bounded resource owner serializes decode, cache commit and publication.
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use mihomo_config::{RuleProviderConfig, RuleProviderType};
use mihomo_core::{
    provider_behavior, provider_format, rule_provider_error, RuleProviderUpdateRequest,
    RuntimeSnapshot,
};
use mihomo_rule_provider::{Limits, RegistryWriter};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::provider_http::{FetchResult, Fetcher};
use crate::provider_store::{self, FileStamp};

const UPDATE_QUEUE: usize = 32;
const SOURCE_LIMIT: usize = 4 * 1024 * 1024;

struct SourceState {
    path: Option<PathBuf>,
    stamp: Option<FileStamp>,
    observed_stamp: Option<FileStamp>,
    hash: Option<[u8; 32]>,
    etag: Option<String>,
    due: Option<Instant>,
    failed: bool,
    staged: bool,
}

pub(crate) struct Prepared {
    snapshot: Arc<RuntimeSnapshot>,
    root: PathBuf,
    writer: Option<RegistryWriter>,
    states: Vec<SourceState>,
    fetcher: Fetcher,
    requests: mpsc::Receiver<RuleProviderUpdateRequest>,
    staging: Option<Arc<Staging>>,
}

// Reuse nix/mkdtemp's atomic 0700 creation rather than retaining downloaded
// raw sources in memory. Blocking jobs keep the private directory alive even
// if their awaiting preparation future is cancelled.
struct Staging {
    root: PathBuf,
}

impl Staging {
    #[cfg(unix)]
    fn new(root: &Path) -> io::Result<Self> {
        nix::unistd::mkdtemp(&root.join(".mihomo-provider-candidate-XXXXXX"))
            .map(|root| Self { root })
            .map_err(io::Error::from)
    }

    #[cfg(not(unix))]
    fn new(_root: &Path) -> io::Result<Self> {
        Err(failed(io::ErrorKind::Unsupported))
    }

    fn source_path(index: usize) -> PathBuf {
        PathBuf::from(format!("{index}.source"))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

enum Source {
    Inline,
    File { initial: bool },
    Download(Vec<u8>),
    NotModified([u8; 32]),
}

struct Published {
    stamp: Option<FileStamp>,
    hash: Option<[u8; 32]>,
    staged: bool,
}

#[derive(Default)]
struct Pending {
    scheduled: bool,
    replies: Vec<oneshot::Sender<io::Result<()>>>,
}

#[derive(Clone, Copy)]
struct Completed {
    start: Instant,
    finish: Instant,
    result: Result<(), io::ErrorKind>,
}

fn failed(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, "rule-provider update failed")
}
fn interrupted() -> io::Error {
    failed(io::ErrorKind::Interrupted)
}
fn source_limit(plan: &RuleProviderConfig) -> usize {
    if plan.size_limit == 0 {
        SOURCE_LIMIT
    } else {
        plan.size_limit as usize
    }
}
fn next_due(plan: &RuleProviderConfig, modified: Option<SystemTime>) -> Option<Instant> {
    if plan.kind != RuleProviderType::Http || plan.interval == 0 {
        return None;
    }
    let interval = Duration::from_secs(plan.interval);
    let remaining = modified
        .map(|time| {
            interval.saturating_sub(SystemTime::now().duration_since(time).unwrap_or_default())
        })
        .unwrap_or(interval);
    Instant::now().checked_add(remaining)
}

impl Prepared {
    #[cfg(test)]
    pub(crate) async fn prepare(
        snapshot: Arc<RuntimeSnapshot>,
        directory: &Path,
        log_path: &Path,
    ) -> io::Result<Option<Self>> {
        let (stop, stopped) = watch::channel(false);
        let result = Self::prepare_until(snapshot, directory, log_path, stopped).await;
        drop(stop);
        result
    }

    /// Cooperatively stop preparation without dropping admitted blocking work.
    /// The owner must keep polling this future until it returns after a stop.
    pub(crate) async fn prepare_until(
        snapshot: Arc<RuntimeSnapshot>,
        directory: &Path,
        log_path: &Path,
        mut stopped: watch::Receiver<bool>,
    ) -> io::Result<Option<Self>> {
        crate::preparation::check_stopped(&stopped)?;
        let candidate = !snapshot.resource_epoch().is_current()?;
        let mut prepared =
            Self::prepare_impl(snapshot, directory, log_path, candidate, &mut stopped).await?;
        if !candidate {
            if let Some(prepared) = &mut prepared {
                // Recheck after asynchronous preparation: a retired owner must
                // not be returned as the active startup resource.
                prepared.activate_staged().await?;
            }
        }
        crate::preparation::check_stopped(&stopped)?;
        Ok(prepared)
    }

    /// Initialize only the candidate catalog. Downloads go to an owned
    /// private directory; no live cache is created, replaced or touched.
    #[cfg(test)]
    pub(crate) async fn prepare_candidate(
        snapshot: Arc<RuntimeSnapshot>,
        directory: &Path,
        log_path: &Path,
    ) -> io::Result<Option<Self>> {
        let (stop, mut stopped) = watch::channel(false);
        let result = Self::prepare_impl(snapshot, directory, log_path, true, &mut stopped).await;
        drop(stop);
        result
    }

    // Filesystem admission, private staging and native TLS trust are one
    // synchronous phase. Its caller owns and awaits the blocking job even
    // after cancellation, so no setup work can outlive preparation's return.
    fn initialize(
        snapshot: Arc<RuntimeSnapshot>,
        directory: &Path,
        log_path: &Path,
        candidate: bool,
        stopped: &watch::Receiver<bool>,
    ) -> io::Result<(Self, mpsc::Sender<RuleProviderUpdateRequest>)> {
        crate::preparation::check_stopped(stopped)?;
        let root = std::fs::canonicalize(directory).map_err(|error| failed(error.kind()))?;
        let log_absolute = if log_path.is_absolute() {
            log_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|error| failed(error.kind()))?
                .join(log_path)
        };
        let log_absolute = log_absolute
            .parent()
            .and_then(|parent| parent.canonicalize().ok())
            .zip(log_absolute.file_name())
            .map(|(parent, name)| parent.join(name))
            .unwrap_or(log_absolute);
        let log_relative = normalize(&log_absolute)
            .strip_prefix(&root)
            .ok()
            .map(Path::to_path_buf);
        let mut paths = std::collections::BTreeMap::new();
        let mut states = Vec::new();
        for (_, plan) in snapshot.rule_provider_plans() {
            crate::preparation::check_stopped(stopped)?;
            let path = provider_store::relative_path(plan);
            if let Some(path) = &path {
                if candidate && plan.kind == RuleProviderType::Http {
                    // Staging must not hide a cache path that the eventual
                    // publication cannot safely open within the real root.
                    match provider_store::inspect(&root, path) {
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
                // Cache writes must not replace another provider's source or
                // the running configuration/selection/GeoIP resource.
                let normalized = path
                    .components()
                    .filter_map(|component| match component {
                        std::path::Component::Normal(value) => Some(value),
                        _ => None,
                    })
                    .collect::<PathBuf>();
                let name = normalized
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                let shared_writable = paths.get(&normalized).is_some_and(|kind| {
                    *kind != RuleProviderType::File || plan.kind != RuleProviderType::File
                });
                if [
                    "config.yaml",
                    "cache.db",
                    "selected-cache",
                    "fake-ip-cache",
                    "Country.mmdb",
                    "geoip.db",
                    "geoip.metadb",
                ]
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved))
                    || log_relative.as_ref() == Some(&normalized)
                    || shared_writable
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "rule-provider resource paths conflict",
                    ));
                }
                paths.insert(normalized, plan.kind);
            }
            states.push(SourceState {
                path,
                stamp: None,
                observed_stamp: None,
                hash: None,
                etag: None,
                due: None,
                failed: false,
                staged: false,
            });
        }
        let require_https = snapshot.rule_provider_plans().iter().any(|(_, plan)| {
            plan.kind == RuleProviderType::Http
                && plan
                    .url
                    .as_deref()
                    .and_then(|url| url::Url::parse(url).ok())
                    .is_some_and(|url| url.scheme() == "https")
        });
        let fetcher = Fetcher::new(require_https)?;
        crate::preparation::check_stopped(stopped)?;
        let writer = snapshot.take_rule_provider_writer()?;
        let (sender, requests) = mpsc::channel(UPDATE_QUEUE);
        let staging = candidate
            .then(|| Staging::new(&root).map(Arc::new))
            .transpose()?;
        let prepared = Self {
            snapshot,
            root,
            writer: Some(writer),
            states,
            fetcher,
            requests,
            staging,
        };
        Ok((prepared, sender))
    }

    async fn prepare_impl(
        snapshot: Arc<RuntimeSnapshot>,
        directory: &Path,
        log_path: &Path,
        candidate: bool,
        stopped: &mut watch::Receiver<bool>,
    ) -> io::Result<Option<Self>> {
        crate::preparation::check_stopped(stopped)?;
        if snapshot.rule_provider_plans().is_empty() {
            return Ok(None);
        }
        let directory = directory.to_path_buf();
        let log_path = log_path.to_path_buf();
        let initializing = stopped.clone();
        let (mut prepared, sender) = tokio::task::spawn_blocking(move || {
            Self::initialize(snapshot, &directory, &log_path, candidate, &initializing)
        })
        .await
        .map_err(|_| failed(io::ErrorKind::Other))??;
        crate::preparation::check_stopped(stopped)?;
        let mut missing_http = Vec::new();
        // Seed every valid file/cache before any network dependency is used.
        for index in 0..prepared.states.len() {
            crate::preparation::check_stopped(stopped)?;
            let kind = prepared.snapshot.rule_provider_plans()[index].1.kind;
            if kind == RuleProviderType::Inline {
                continue;
            }
            match prepared
                .publish(index, Source::File { initial: true })
                .await
            {
                Ok(()) => {
                    crate::preparation::check_stopped(stopped)?;
                    let plan = &prepared.snapshot.rule_provider_plans()[index].1;
                    prepared.states[index].due = next_due(
                        plan,
                        prepared.states[index]
                            .stamp
                            .as_ref()
                            .map(|stamp| stamp.modified),
                    );
                }
                Err(error)
                    if kind == RuleProviderType::Http
                        && error.kind() != io::ErrorKind::Interrupted =>
                {
                    // An absent/invalid HTTP cache is normally a soft miss.
                    // A stop at this boundary must not start its download.
                    crate::preparation::check_stopped(stopped)?;
                    missing_http.push(index);
                }
                Err(error) => {
                    if error.kind() == io::ErrorKind::Interrupted
                        || crate::preparation::check_stopped(stopped).is_err()
                    {
                        return Err(error);
                    }
                    if prepared
                        .snapshot
                        .rule_provider_reader()
                        .pin()
                        .version(index)
                        .is_none()
                    {
                        return Err(error);
                    }
                    prepared.preflight_retained(index).await?;
                    crate::preparation::check_stopped(stopped)?;
                    prepared.warn_once(index, &error);
                }
            }
        }
        for index in missing_http {
            crate::preparation::check_stopped(stopped)?;
            if let Err(error) = prepared.update(index, Some(&mut *stopped), true).await {
                if error.kind() == io::ErrorKind::Interrupted
                    || crate::preparation::check_stopped(stopped).is_err()
                {
                    return Err(error);
                }
                if prepared
                    .snapshot
                    .rule_provider_reader()
                    .pin()
                    .version(index)
                    .is_none()
                {
                    return Err(error);
                }
                prepared.preflight_retained(index).await?;
                crate::preparation::check_stopped(stopped)?;
                prepared.warn_once(index, &error);
            }
            crate::preparation::check_stopped(stopped)?;
        }
        crate::preparation::check_stopped(stopped)?;
        prepared
            .writer
            .as_mut()
            .expect("provider owner")
            .mark_ready()
            .map_err(rule_provider_error)?;
        prepared.snapshot.install_rule_provider_updates(sender)?;
        crate::preparation::check_stopped(stopped)?;
        Ok(Some(prepared))
    }

    /// Save staged sources only after the epoch is active. Each cache is
    /// guarded independently; this is not a multi-file reload transaction.
    pub(crate) async fn activate_staged(&mut self) -> io::Result<()> {
        self.snapshot.resource_epoch().with_current(|| Ok(()))?;
        let Some(staging) = self.staging.clone() else {
            return Ok(());
        };
        for index in 0..self.states.len() {
            if !self.states[index].staged {
                continue;
            }
            let snapshot = self.snapshot.clone();
            let root = self.root.clone();
            let staging = staging.clone();
            let path = self.states[index].path.clone().expect("HTTP cache");
            let expected = self.states[index].hash;
            let stamp = tokio::task::spawn_blocking(move || {
                let plan = &snapshot.rule_provider_plans()[index].1;
                let source = provider_store::read(
                    &staging.root,
                    &Staging::source_path(index),
                    source_limit(plan),
                )?;
                if Some(*blake3::hash(&source.bytes).as_bytes()) != expected {
                    return Err(failed(io::ErrorKind::InvalidData));
                }
                snapshot
                    .resource_epoch()
                    .with_current(|| provider_store::write(&root, &path, &source.bytes))
            })
            .await
            .map_err(|_| failed(io::ErrorKind::Other))??;
            self.states[index].stamp = Some(stamp);
            self.states[index].observed_stamp = Some(stamp);
            self.states[index].due = next_due(
                &self.snapshot.rule_provider_plans()[index].1,
                Some(stamp.modified),
            );
            self.states[index].staged = false;
        }
        self.staging = None;
        Ok(())
    }

    // Validate fallback resources only when fallback remains effective. A valid
    // file/cache/download may replace an obsolete GEOIP fallback completely.
    async fn preflight_retained(&self, index: usize) -> io::Result<()> {
        let snapshot = self.snapshot.clone();
        let catalog = snapshot.rule_provider_reader().pin();
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let version = catalog
                .version(index)
                .ok_or_else(|| failed(io::ErrorKind::NotConnected))?;
            snapshot.preflight_rule_provider(version.data(), &root)
        })
        .await
        .map_err(|_| failed(io::ErrorKind::Other))?
    }

    /// This blocking job owns the writer until cache rename AND publication
    /// finish. Cancelling the awaiting task cannot split those two steps.
    async fn publish(&mut self, index: usize, source: Source) -> io::Result<()> {
        let mut writer = self
            .writer
            .take()
            .ok_or_else(|| failed(io::ErrorKind::BrokenPipe))?;
        let snapshot = self.snapshot.clone();
        let root = self.root.clone();
        let path = self.states[index].path.clone();
        let staging = self.staging.clone();
        let job = tokio::task::spawn_blocking(move || {
            let result = (|| {
                if staging.is_none() {
                    snapshot.resource_epoch().with_current(|| Ok(()))?;
                }
                let plan = &snapshot.rule_provider_plans()[index].1;
                let mut stamp = None;
                let mut hash = None;
                let mut write = false;
                let mut updated = SystemTime::now();
                let data = match source {
                    Source::Inline => mihomo_rule_provider::compile_inline(
                        provider_behavior(plan.behavior),
                        &plan.payload,
                        &Limits::default(),
                    )
                    .map_err(rule_provider_error)?,
                    other => {
                        let bytes = match other {
                            Source::File { initial } => {
                                let file = provider_store::read(
                                    &root,
                                    path.as_ref().expect("external source"),
                                    source_limit(plan),
                                )?;
                                if initial {
                                    updated = file.modified;
                                }
                                stamp = Some(file.stamp);
                                file.bytes
                            }
                            Source::Download(bytes) => {
                                write = true;
                                bytes
                            }
                            Source::NotModified(expected) => {
                                let file = provider_store::read(
                                    &root,
                                    path.as_ref().expect("HTTP cache"),
                                    source_limit(plan),
                                )?;
                                let digest: [u8; 32] = *blake3::hash(&file.bytes).as_bytes();
                                if digest != expected {
                                    return Err(io::Error::new(io::ErrorKind::InvalidData, "conditional provider cache no longer matches its published version"));
                                }
                                write = true;
                                file.bytes
                            }
                            Source::Inline => unreachable!(),
                        };
                        hash = Some(*blake3::hash(&bytes).as_bytes());
                        let limits = Limits {
                            source_bytes: source_limit(plan),
                            ..Limits::default()
                        };
                        let data = mihomo_rule_provider::compile(
                            provider_behavior(plan.behavior),
                            provider_format(plan.format),
                            &bytes,
                            &limits,
                        )
                        .map_err(rule_provider_error)?;
                        snapshot.preflight_rule_provider(&data, &root)?;
                        let candidate = writer
                            .prepare_update(index, data, updated)
                            .map_err(rule_provider_error)?;
                        let commit = || {
                            if write {
                                if let Some(staging) = &staging {
                                    provider_store::write(
                                        &staging.root,
                                        &Staging::source_path(index),
                                        &bytes,
                                    )?;
                                    stamp = None;
                                } else {
                                    stamp = Some(provider_store::write(
                                        &root,
                                        path.as_ref().expect("HTTP cache"),
                                        &bytes,
                                    )?);
                                }
                            }
                            candidate.commit();
                            Ok(Published {
                                stamp,
                                hash,
                                staged: write && staging.is_some(),
                            })
                        };
                        return if staging.is_some() {
                            commit()
                        } else {
                            snapshot.resource_epoch().with_current(commit)
                        };
                    }
                };
                snapshot.preflight_rule_provider(&data, &root)?;
                let candidate = writer
                    .prepare_update(index, data, updated)
                    .map_err(rule_provider_error)?;
                let commit = || {
                    candidate.commit();
                    Ok(Published {
                        stamp,
                        hash,
                        staged: false,
                    })
                };
                if staging.is_some() {
                    commit()
                } else {
                    snapshot.resource_epoch().with_current(commit)
                }
            })();
            (writer, result)
        });
        let (writer, result) = job.await.map_err(|_| failed(io::ErrorKind::Other))?;
        self.writer = Some(writer);
        let published = result?;
        self.states[index].stamp = published.stamp;
        self.states[index].observed_stamp = published.stamp;
        self.states[index].hash = published.hash;
        self.states[index].failed = false;
        self.states[index].staged = published.staged;
        Ok(())
    }

    async fn update(
        &mut self,
        index: usize,
        stopped: Option<&mut watch::Receiver<bool>>,
        initial: bool,
    ) -> io::Result<()> {
        let kind = self.snapshot.rule_provider_plans()[index].1.kind;
        let result = match kind {
            RuleProviderType::Inline => self.publish(index, Source::Inline).await,
            RuleProviderType::File => self.publish(index, Source::File { initial: false }).await,
            RuleProviderType::Http => {
                let fetched = {
                    let plan = &self.snapshot.rule_provider_plans()[index].1;
                    let fetch = self.fetcher.fetch(
                        &self.snapshot,
                        plan,
                        self.states[index].etag.as_deref(),
                        initial,
                    );
                    match stopped {
                        Some(stopped) if initial => {
                            tokio::select! {
                                biased;
                                error = crate::preparation::cancelled(stopped) => return Err(error),
                                result = fetch => result,
                            }
                        }
                        Some(stopped) => {
                            if *stopped.borrow() {
                                return Err(interrupted());
                            }
                            tokio::select! {
                                biased;
                                _ = stopped.changed() => return Err(interrupted()),
                                result = fetch => result,
                            }
                        }
                        None => fetch.await,
                    }
                };
                match fetched {
                    Ok(FetchResult::Content { bytes, etag }) => {
                        let published = self.publish(index, Source::Download(bytes)).await;
                        if published.is_ok() {
                            self.states[index].etag = etag;
                        }
                        published
                    }
                    Ok(FetchResult::NotModified) => match self.states[index].hash {
                        Some(expected) => self.publish(index, Source::NotModified(expected)).await,
                        None => Err(failed(io::ErrorKind::InvalidData)),
                    },
                    Err(error) => Err(error),
                }
            }
        };
        self.states[index].due = next_due(&self.snapshot.rule_provider_plans()[index].1, None);
        result
    }

    fn warn_once(&mut self, index: usize, error: &io::Error) {
        if !self.states[index].failed {
            tracing::warn!(provider_index=index, error_kind=?error.kind(), "rule-provider update failed; retaining previous content");
            self.states[index].failed = true;
        }
    }

    async fn poll_sources(&mut self, pending: &mut [Pending], stopped: &watch::Receiver<bool>) {
        for (index, job) in pending.iter_mut().enumerate() {
            if *stopped.borrow() {
                break;
            }
            match self.snapshot.rule_provider_plans()[index].1.kind {
                RuleProviderType::Inline => {}
                RuleProviderType::Http => {
                    if self.states[index]
                        .due
                        .is_some_and(|due| due <= Instant::now())
                    {
                        job.scheduled = true;
                    }
                }
                RuleProviderType::File => {
                    let root = self.root.clone();
                    let path = self.states[index].path.clone().expect("file source");
                    let inspected =
                        tokio::task::spawn_blocking(move || provider_store::inspect(&root, &path))
                            .await;
                    match inspected {
                        Ok(Ok(stamp)) => {
                            if self.states[index].observed_stamp != Some(stamp) {
                                self.states[index].observed_stamp = Some(stamp);
                                job.scheduled = true;
                            }
                        }
                        Ok(Err(error)) => self.warn_once(index, &error),
                        Err(_) => self.warn_once(index, &failed(io::ErrorKind::Other)),
                    }
                }
            }
        }
    }

    fn enqueue(
        pending: &mut [Pending],
        completed: &[Option<Completed>],
        request: RuleProviderUpdateRequest,
    ) {
        if request.response.is_closed() {
            return;
        }
        if request.index >= pending.len() {
            let _ = request.response.send(Err(failed(io::ErrorKind::NotFound)));
            return;
        }
        if let Some(previous) = completed[request.index].filter(|previous| {
            previous.start <= request.requested_at && request.requested_at < previous.finish
        }) {
            let _ = request.response.send(previous.result.map_err(failed));
            return;
        }
        let mut waiting = 0;
        for job in pending.iter_mut() {
            job.replies.retain(|reply| !reply.is_closed());
            waiting += job.replies.len();
        }
        if waiting >= UPDATE_QUEUE {
            let _ = request
                .response
                .send(Err(failed(io::ErrorKind::WouldBlock)));
            return;
        }
        pending[request.index].scheduled = true;
        pending[request.index].replies.push(request.response);
    }

    pub(crate) async fn serve(mut self, mut stopped: watch::Receiver<bool>) -> io::Result<()> {
        if self.staging.is_some() {
            return Err(failed(io::ErrorKind::NotConnected));
        }
        let mut pending = (0..self.states.len())
            .map(|_| Pending::default())
            .collect::<Vec<_>>();
        let mut completed = vec![None; self.states.len()];
        let mut poll_due = Instant::now();
        let mut cursor = 0;
        loop {
            if *stopped.borrow() || stopped.has_changed().is_err() {
                break;
            }
            if Instant::now() >= poll_due {
                self.poll_sources(&mut pending, &stopped).await;
                poll_due = Instant::now() + Duration::from_secs(1);
            }
            // A bounded channel can be continuously refilled by other threads;
            // draining it without a batch limit would starve updates and stop.
            for _ in 0..UPDATE_QUEUE {
                if *stopped.borrow() {
                    break;
                }
                match self.requests.try_recv() {
                    Ok(request) => Self::enqueue(&mut pending, &completed, request),
                    Err(_) => break,
                }
            }
            if *stopped.borrow() || stopped.has_changed().is_err() {
                break;
            }
            if let Some(offset) = (0..pending.len())
                .find(|offset| pending[(cursor + offset) % pending.len()].scheduled)
            {
                let index = (cursor + offset) % pending.len();
                pending[index].scheduled = false;
                let start = Instant::now();
                let result = self.update(index, Some(&mut stopped), false).await;
                let summary = result.as_ref().map(|_| ()).map_err(io::Error::kind);
                completed[index] = Some(Completed {
                    start,
                    finish: Instant::now(),
                    result: summary,
                });
                if let Err(error) = &result {
                    if error.kind() != io::ErrorKind::Interrupted {
                        self.warn_once(index, error);
                    }
                }
                for reply in pending[index].replies.drain(..) {
                    let _ = reply.send(summary.map_err(failed));
                }
                if self.writer.is_none() {
                    return Err(failed(io::ErrorKind::BrokenPipe));
                }
                cursor = (index + 1) % pending.len();
                continue;
            }
            tokio::select! {
                biased;
                _ = stopped.changed() => break,
                _ = tokio::time::sleep_until(poll_due) => {},
                Some(request) = self.requests.recv() => Self::enqueue(&mut pending, &completed, request),
            }
        }
        // Any in-progress commit job was awaited above; queued acknowledgments
        // close here before the runtime tears down the shared resolver.
        Ok(())
    }
}

fn normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            component => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    include!("provider_scheduler_tests.rs");
}

#[cfg(test)]
#[path = "provider_epoch_tests.rs"]
mod epoch_tests;

#[cfg(test)]
#[path = "provider_prepare_cancel_tests.rs"]
mod prepare_cancel_tests;
