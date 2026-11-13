//! Library-owned size rotation and asynchronous tracing output.

use std::io;
use std::path::{Path, PathBuf};

use mihomo_config::Config;

use crate::logging_sink::{Prepared as PreparedSink, Settings, Writer};

use anyhow::{Context, Result};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{layer::SubscriberExt, reload, EnvFilter, Layer, Registry};

/// Process-owned file filter control; changing it leaves the writer and the
/// independently filtered controller event bus intact.
#[derive(Clone)]
pub struct Control {
    handle: reload::Handle<EnvFilter, Registry>,
    sink: Option<Writer>,
}

pub(crate) struct Prepared {
    control: Control,
    sink: Option<PreparedSink>,
    level: Option<String>,
}

impl Prepared {
    /// Caller holds the runtime epoch fence. The sink lock precedes filter
    /// reload; after filter success the destination swap cannot fail.
    pub(crate) fn commit(self) -> io::Result<()> {
        match self.sink {
            Some(sink) => self
                .control
                .sink
                .as_ref()
                .ok_or_else(|| io::Error::other("logging sink is unavailable"))?
                .commit(sink, || self.control.set_level(self.level.as_deref())),
            None => self.control.set_level(self.level.as_deref()),
        }
    }
}

impl Control {
    pub(crate) fn has_sink(&self) -> bool {
        self.sink.is_some()
    }

    pub(crate) fn bound_path(&self) -> io::Result<Option<PathBuf>> {
        self.sink.as_ref().map(Writer::path).transpose()
    }

    pub(crate) fn prepare(
        &self,
        current: &Config,
        candidate: &Config,
        directory: &Path,
    ) -> io::Result<Option<Prepared>> {
        let file_changed = current.resolved_log_file(directory)
            != candidate.resolved_log_file(directory)
            || current.log.log_max_size() != candidate.log.log_max_size()
            || current.log.log_max_backups() != candidate.log.log_max_backups();
        let level_changed = current.log.log_level.as_deref().unwrap_or("info")
            != candidate.log.log_level.as_deref().unwrap_or("info");
        if !file_changed && !level_changed {
            return Ok(None);
        }
        let sink = if file_changed {
            Some(
                self.sink
                    .as_ref()
                    .ok_or_else(|| io::Error::other("logging sink is unavailable"))?
                    .prepare(Settings {
                        path: candidate.resolved_log_file(directory),
                        max_size: candidate.log.log_max_size(),
                        backups: candidate.log.log_max_backups(),
                    })?,
            )
        } else {
            None
        };
        Ok(Some(Prepared {
            control: self.clone(),
            sink,
            level: candidate.log.log_level.clone(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn test_write(&self, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let mut writer = self
            .sink
            .clone()
            .ok_or_else(|| io::Error::other("logging sink is unavailable"))?;
        writer.write_all(bytes)?;
        writer.flush()
    }

    pub(crate) fn set_level(&self, level: Option<&str>) -> io::Result<()> {
        self.handle.reload(log_filter(level)).map_err(|_| {
            io::Error::new(io::ErrorKind::NotConnected, "logging filter is unavailable")
        })
    }

    #[cfg(test)]
    pub(crate) fn test_level(&self) -> tracing::level_filters::LevelFilter {
        self.handle
            .with_current(|filter| filter.max_level_hint().unwrap())
            .expect("live scoped logging subscriber")
    }
}

fn reloadable_filter(level: Option<&str>) -> (reload::Layer<EnvFilter, Registry>, Control) {
    let (filter, handle) = reload::Layer::new(log_filter(level));
    (filter, Control { handle, sink: None })
}

fn log_filter(level: Option<&str>) -> EnvFilter {
    let level = match level.unwrap_or("info") {
        "debug" => tracing::level_filters::LevelFilter::DEBUG,
        "warning" => tracing::level_filters::LevelFilter::WARN,
        "error" => tracing::level_filters::LevelFilter::ERROR,
        "silent" => tracing::level_filters::LevelFilter::OFF,
        _ => tracing::level_filters::LevelFilter::INFO,
    };
    // Vendor diagnostics can include malformed DNS packets or cipher salts.
    // Keep these directives on every replacement, independently of file level.
    EnvFilter::new(format!(
        "{level},hickory_proto=off,hickory_net=off,hickory_resolver=off,shadowsocks=off,shadowsocks_crypto=off,tungstenite=off,maxminddb=off,smoltcp=off,tun_rs=off,etherparse=off,hpack=off"
    ))
}

#[cfg(test)]
pub(crate) fn test_control(level: Option<&str>) -> (Control, tracing::Dispatch) {
    let (filter, control) = reloadable_filter(level);
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(io::sink)
            .with_filter(filter),
    );
    (control, tracing::Dispatch::new(subscriber))
}

#[cfg(test)]
pub(crate) fn test_disconnected_control() -> Control {
    let (filter, control) = reloadable_filter(None);
    drop(filter);
    control
}

pub fn init(
    path: PathBuf,
    max_size: u64,
    backups: usize,
    level: Option<&str>,
) -> Result<(WorkerGuard, Control)> {
    let file = open_writer(path, max_size, backups)?;
    let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(1024)
        .lossy(true)
        .finish(file.clone());
    let (filter, mut control) = reloadable_filter(level);
    control.sink = Some(file);
    let subscriber = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer)
                .with_ansi(false)
                .with_target(true)
                .with_filter(filter),
        )
        .with(mihomo_log::layer(mihomo_log::LogBus::global()));
    tracing::subscriber::set_global_default(subscriber).context("installing tracing subscriber")?;
    Ok((guard, control))
}

fn open_writer(path: PathBuf, max_size: u64, backups: usize) -> Result<Writer> {
    Ok(Writer::open(Settings {
        path,
        max_size,
        backups,
    })?)
}

#[cfg(test)]
pub(crate) fn test_file_control(
    path: PathBuf,
    max_size: u64,
    backups: usize,
    level: Option<&str>,
) -> io::Result<(Control, tracing::Dispatch, WorkerGuard)> {
    let sink = Writer::open(Settings {
        path,
        max_size,
        backups,
    })?;
    let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(1024)
        .lossy(true)
        .finish(sink.clone());
    let (filter, mut control) = reloadable_filter(level);
    control.sink = Some(sink);
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .with_filter(filter),
    );
    Ok((control, tracing::Dispatch::new(subscriber), guard))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn local_subscriber(
        level: Option<&str>,
        bus: mihomo_log::LogBus,
        output: Arc<Mutex<Vec<u8>>>,
    ) -> (impl tracing::Subscriber + Send + Sync, Control) {
        let (filter, control) = reloadable_filter(level);
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .without_time()
                    .with_ansi(false)
                    .with_writer(move || Capture(output.clone()))
                    .with_filter(filter),
            )
            .with(mihomo_log::layer(bus));
        (subscriber, control)
    }

    fn application_events() {
        tracing::debug!("application-debug");
        tracing::info!("application-info");
        tracing::warn!("application-warn");
        tracing::error!("application-error");
    }

    fn vendor_events() {
        tracing::warn!(target: "hickory_proto::udp::udp_client_stream", "dns-wire-packet");
        tracing::error!(target: "hickory_resolver::name_server", "dns-wire-packet");
        tracing::warn!(target: "hickory_net::udp::udp_client_stream", "dns-wire-packet");
        tracing::trace!(target: "shadowsocks::relay::tcprelay::aead", "ss-wire-packet");
        tracing::debug!(target: "shadowsocks::security::replay", "ss-wire-packet");
        tracing::warn!(target: "shadowsocks_crypto", "ss-wire-packet");
        tracing::warn!(target: "tungstenite::protocol::frame", "ws-wire-packet");
        tracing::debug!(target: "maxminddb::decoder", "geoip-record");
        tracing::error!(target: "smoltcp::iface", "tun-wire-packet");
        tracing::error!(target: "tun_rs", "tun-wire-packet");
        tracing::error!(target: "etherparse", "tun-wire-packet");
        tracing::debug!(target: "hpack::decoder", "hpack-header-diagnostics");
        tracing::info!(target: "hpack", "hpack-header-diagnostics");
    }

    #[test]
    fn live_filter_transitions_rebuild_interest_and_preserve_each_effective_threshold() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let (subscriber, control) =
            local_subscriber(Some("silent"), mihomo_log::LogBus::new(), output.clone());
        tracing::subscriber::with_default(subscriber, || {
            for (level, expected) in [
                ("silent", [false, false, false, false]),
                ("debug", [true, true, true, true]),
                ("warning", [false, false, true, true]),
                ("error", [false, false, false, true]),
                ("silent", [false, false, false, false]),
            ] {
                output.lock().unwrap().clear();
                control.set_level(Some(level)).unwrap();
                application_events();
                let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
                for (message, present) in [
                    "application-debug",
                    "application-info",
                    "application-warn",
                    "application-error",
                ]
                .into_iter()
                .zip(expected)
                {
                    assert_eq!(text.contains(message), present, "threshold {level}");
                }
                assert_eq!(
                    text.lines().count(),
                    expected.into_iter().filter(|v| *v).count()
                );
            }
        });
    }

    #[test]
    fn vendor_wire_logs_are_suppressed_while_application_levels_are_preserved() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let (subscriber, control) =
            local_subscriber(None, mihomo_log::LogBus::new(), output.clone());
        tracing::subscriber::with_default(subscriber, || {
            for (level, info, warn, error) in [
                (None, true, true, true),
                (Some("debug"), true, true, true),
                (Some("warning"), false, true, true),
                (Some("error"), false, false, true),
                (Some("silent"), false, false, false),
            ] {
                output.lock().unwrap().clear();
                control.set_level(level).unwrap();
                application_events();
                vendor_events();
                let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
                assert_eq!(text.contains("application-info"), info);
                assert_eq!(text.contains("application-warn"), warn);
                assert_eq!(text.contains("application-error"), error);
                for marker in [
                    "dns-wire-packet",
                    "ss-wire-packet",
                    "ws-wire-packet",
                    "geoip-record",
                    "tun-wire-packet",
                    "hpack-header-diagnostics",
                ] {
                    assert!(!text.contains(marker));
                }
            }
        });
    }

    #[test]
    fn file_silence_and_live_filter_changes_do_not_suppress_audited_log_bus_debug() {
        let bus = mihomo_log::LogBus::new();
        let mut receiver = bus.subscribe();
        let output = Arc::new(Mutex::new(Vec::new()));
        let (subscriber, control) = local_subscriber(Some("silent"), bus, output.clone());
        tracing::subscriber::with_default(subscriber, || {
            for level in ["silent", "debug", "error", "silent"] {
                output.lock().unwrap().clear();
                control.set_level(Some(level)).unwrap();
                tracing::debug!(target: "mihomo", "controller routing mode updated");
                let event = receiver.try_recv().unwrap();
                assert_eq!(event.level(), mihomo_log::LogLevel::Debug);
                assert_eq!(event.payload(), "controller routing mode updated");
                assert_eq!(output.lock().unwrap().is_empty(), level != "debug");
                assert!(receiver.try_recv().is_err());
            }
        });
    }

    #[test]
    fn level_control_fails_with_a_fixed_error_after_its_subscriber_is_dropped() {
        // Keep this subscriber unregistered: the global callsite registry
        // temporarily upgrades Dispatch weak references during other tests'
        // reloads, which can otherwise extend a dropped Dispatch's lifetime.
        let (filter, control) = reloadable_filter(Some("silent"));
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(io::sink)
                .with_filter(filter),
        );
        control.set_level(Some("debug")).unwrap();
        let cloned = control.clone();
        drop(subscriber);
        for control in [control, cloned] {
            let error = control.set_level(Some("warning")).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotConnected);
            assert_eq!(error.to_string(), "logging filter is unavailable");
        }
    }

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "mihomo-file-rotate-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn library_splits_at_the_byte_limit_and_keeps_the_configured_backups() {
        let directory = Directory::new();
        let path = directory.0.join("core.log");
        let mut writer = open_writer(path.clone(), 8, 2).unwrap();
        writer.write_all(b"aaaaaaaabbbbbbbbccccccccdddd").unwrap();
        writer.flush().unwrap();
        assert_eq!(
            fs::read(directory.0.join("core.log.1")).unwrap(),
            b"cccccccc"
        );
        assert_eq!(
            fs::read(directory.0.join("core.log.2")).unwrap(),
            b"bbbbbbbb"
        );
        assert_eq!(fs::read(path).unwrap(), b"dddd");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 3);
    }

    #[test]
    fn zero_backups_keeps_only_the_active_file() {
        let directory = Directory::new();
        let path = directory.0.join("core.log");
        let mut writer = open_writer(path.clone(), 8, 0).unwrap();
        writer.write_all(b"12345678tail").unwrap();
        writer.flush().unwrap();
        assert_eq!(fs::read(path).unwrap(), b"tail");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    }

    #[test]
    fn existing_bytes_are_appended_and_count_toward_the_limit() {
        let directory = Directory::new();
        let path = directory.0.join("core.log");
        fs::write(&path, b"123456").unwrap();
        let mut writer = open_writer(path.clone(), 8, 1).unwrap();
        writer.write_all(b"789next").unwrap();
        writer.flush().unwrap();
        assert_eq!(
            fs::read(directory.0.join("core.log.1")).unwrap(),
            b"12345678"
        );
        assert_eq!(fs::read(path).unwrap(), b"9next");
    }

    #[test]
    fn open_preflight_returns_redacted_errors_instead_of_library_panics() {
        let directory = Directory::new();
        let path = directory.0.join("private-log-path");
        fs::create_dir(&path).unwrap();
        let error = open_writer(path, 8, 1).err().unwrap();
        assert!(!format!("{error:#}").contains("private-log-path"));
        let parent = directory.0.join("private-parent");
        fs::write(&parent, b"not a directory").unwrap();
        let error = open_writer(parent.join("core.log"), 8, 1).err().unwrap();
        assert!(!format!("{error:#}").contains("private-parent"));
    }

    #[test]
    fn missing_parent_directories_are_created_without_altering_literal_names() {
        let directory = Directory::new();
        let path = directory.0.join("nested").join("core{}.log");
        let mut writer = open_writer(path.clone(), 8, 1).unwrap();
        writer.write_all(b"literal").unwrap();
        writer.flush().unwrap();
        assert_eq!(fs::read(path).unwrap(), b"literal");
    }

    #[test]
    fn backup_directory_conflicts_are_rejected_before_library_rotation() {
        for suffix in [".1", ".2.gz"] {
            let directory = Directory::new();
            let path = directory.0.join("core.log");
            fs::create_dir(directory.0.join(format!("core.log{suffix}"))).unwrap();
            let error = open_writer(path.clone(), 8, 2).err().unwrap();
            assert!(!format!("{error:#}").contains("core.log"));
            assert!(!path.exists());
        }
    }

    #[test]
    fn tracing_worker_drains_formatted_utf8_records_on_shutdown() {
        let directory = Directory::new();
        let path = directory.0.join("core.log");
        let file = open_writer(path.clone(), 65536, 2).unwrap();
        let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .buffered_lines_limit(1024)
            .lossy(true)
            .finish(file);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(writer)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(value = 42, "中文日志");
            tracing::warn!("last record");
        });
        drop(guard);
        let text = fs::read_to_string(path).unwrap();
        assert!(text.contains("中文日志"));
        assert!(text.contains("value=42"));
        assert!(text.contains("last record"));
        assert_eq!(text.lines().count(), 2);
    }
}
