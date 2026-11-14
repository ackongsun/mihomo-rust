//! Bounded, live-only controller log events projected from audited tracing
//! templates. File formatting/filtering remains independent of this bridge.
use std::fmt::{self, Write as _};
use std::sync::{Arc, OnceLock};

use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Metadata, Subscriber};
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::layer::{Context, Layer};

const EVENT_CAPACITY: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 1024;
const MAX_FIELDS: usize = 8;
const FIELD_BYTES: usize = 64;

const MESSAGES: &[&str] = &[
    "mihomo proxy runtime started",
    "unsupported proxy node isolated from the TCP data path",
    "proxy runtime stopped after a subsystem failure",
    "mihomo shutting down",
    "automatic group health refresh requested",
    "rule-provider update failed; retaining previous content",
    "cannot save selected groups; live choices remain active",
    "controller routing mode updated",
    "controller proxy selection accepted",
];

/// Controller query levels are case-sensitive and ordered by severity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
    Silent,
}
impl LogLevel {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "silent" => Some(Self::Silent),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }
}

/// Only the audited tracing projection constructs controller-visible events.
#[derive(Debug)]
pub struct LogEvent {
    level: LogLevel,
    payload: String,
}
impl LogEvent {
    pub fn level(&self) -> LogLevel {
        self.level
    }
    pub fn payload(&self) -> &str {
        &self.payload
    }
}

pub type LogReceiver = broadcast::Receiver<Arc<LogEvent>>;

/// A fixed shared ring, not one queue per subscriber. Publishing never waits
/// for receivers; a slow receiver observes Tokio's explicit Lagged result.
#[derive(Clone)]
pub struct LogBus {
    sender: broadcast::Sender<Arc<LogEvent>>,
}
impl Default for LogBus {
    fn default() -> Self {
        Self::new()
    }
}
impl LogBus {
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(EVENT_CAPACITY);
        Self { sender }
    }

    pub fn global() -> Self {
        static BUS: OnceLock<LogBus> = OnceLock::new();
        BUS.get_or_init(Self::new).clone()
    }

    pub fn subscribe(&self) -> LogReceiver {
        self.sender.subscribe()
    }
    pub fn receiver_count(&self) -> usize {
        self.sender.receiver_count()
    }

    fn publish(&self, event: LogEvent) {
        let _ = self.sender.send(Arc::new(event));
    }
}

/// Per-layer filtering lets a silent file sink coexist with DEBUG subscribers,
/// and never disables diagnostics accepted by another subscriber layer.
pub fn layer<S>(bus: LogBus) -> impl Layer<S> + Send + Sync
where
    S: Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span> + 'static,
{
    EventLayer { bus }.with_filter(filter_fn(approved_metadata))
}

fn approved_metadata(metadata: &Metadata<'_>) -> bool {
    let target = metadata.target();
    *metadata.level() != tracing::Level::TRACE
        && (target == "mihomo" || target.starts_with("mihomo::") || target.starts_with("mihomo_"))
}

struct EventLayer {
    bus: LogBus,
}
impl<S: Subscriber> Layer<S> for EventLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if self.bus.receiver_count() == 0 {
            return;
        }
        let mut visitor = Projection::new();
        event.record(&mut visitor);
        let level = match *event.metadata().level() {
            tracing::Level::DEBUG => LogLevel::Debug,
            tracing::Level::INFO => LogLevel::Info,
            tracing::Level::WARN => LogLevel::Warning,
            tracing::Level::ERROR => LogLevel::Error,
            _ => return,
        };
        if let Some(event) = visitor.finish(level) {
            self.bus.publish(event);
        }
    }
}

struct Projection {
    message: LimitedText,
    message_valid: bool,
    fields: Vec<(&'static str, String)>,
}
impl Projection {
    fn new() -> Self {
        Self {
            message: LimitedText::new(MAX_PAYLOAD_BYTES),
            message_valid: false,
            fields: Vec::with_capacity(MAX_FIELDS),
        }
    }

    fn field(&mut self, name: &'static str, value: String) {
        if self.fields.len() < MAX_FIELDS {
            self.fields.push((name, value));
        }
    }

    fn finish(self, level: LogLevel) -> Option<LogEvent> {
        if !self.message_valid
            || self.message.truncated
            || !MESSAGES.contains(&self.message.value.as_str())
        {
            return None;
        }
        let mut payload = self.message;
        for (name, value) in self.fields {
            if write!(&mut payload, " {name}={value}").is_err() {
                break;
            }
        }
        Some(LogEvent {
            level,
            payload: payload.value,
        })
    }
}
impl Visit for Projection {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        match field.name() {
            "message" => self.message_valid = write!(&mut self.message, "{value:?}").is_ok(),
            name @ ("kind" | "error_kind") if self.fields.len() < MAX_FIELDS => {
                let mut rendered = LimitedText::new(FIELD_BYTES);
                if write!(&mut rendered, "{value:?}").is_ok() && approved_kind(&rendered.value) {
                    self.field(name, rendered.value);
                }
            }
            // In particular, do not invoke Debug for error, reason, request,
            // headers or unknown fields: their formatters may expose secrets.
            _ => {}
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.message_valid = self.message.write_str(value).is_ok(),
            "mode" if matches!(value, "rule" | "direct" | "global") => {
                self.field("mode", value.into())
            }
            "service"
                if matches!(
                    value,
                    "tcp-listeners"
                        | "tun"
                        | "controller"
                        | "dns-listener"
                        | "transparent-udp"
                        | "tproxy-tcp"
                        | "redir-tcp"
                        | "rule-providers"
                        | "health-checks"
                        | "selected-persistence"
                        | "dns-persistence"
                ) =>
            {
                self.field("service", value.into())
            }
            "exit"
                if matches!(
                    value,
                    "returned-error" | "unexpected-return" | "panic" | "cancelled"
                ) =>
            {
                self.field("exit", value.into())
            }
            _ => {}
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if let Some(name) = scalar_field(field.name()) {
            self.field(name, value.to_string());
        }
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        if let Some(name) = scalar_field(field.name()) {
            self.field(name, value.to_string());
        }
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        if let Some(name) = scalar_field(field.name()) {
            self.field(name, value.to_string());
        }
    }
}

fn scalar_field(name: &str) -> Option<&'static str> {
    match name {
        "proxies" => Some("proxies"),
        "rules" => Some("rules"),
        "listeners" => Some("listeners"),
        "dns_listening" => Some("dns_listening"),
        "tcp_max_connections" => Some("tcp_max_connections"),
        "udp_max_connections" => Some("udp_max_connections"),
        "health_check_concurrency" => Some("health_check_concurrency"),
        "proxy_index" => Some("proxy_index"),
        "groups" => Some("groups"),
        "provider_index" => Some("provider_index"),
        _ => None,
    }
}

fn approved_kind(value: &str) -> bool {
    matches!(
        value,
        "NotFound"
            | "PermissionDenied"
            | "ConnectionRefused"
            | "ConnectionReset"
            | "HostUnreachable"
            | "NetworkUnreachable"
            | "ConnectionAborted"
            | "NotConnected"
            | "AddrInUse"
            | "AddrNotAvailable"
            | "NetworkDown"
            | "BrokenPipe"
            | "AlreadyExists"
            | "WouldBlock"
            | "NotADirectory"
            | "IsADirectory"
            | "DirectoryNotEmpty"
            | "ReadOnlyFilesystem"
            | "StaleNetworkFileHandle"
            | "InvalidInput"
            | "InvalidData"
            | "TimedOut"
            | "WriteZero"
            | "StorageFull"
            | "NotSeekable"
            | "QuotaExceeded"
            | "FileTooLarge"
            | "ResourceBusy"
            | "ExecutableFileBusy"
            | "Deadlock"
            | "CrossesDevices"
            | "TooManyLinks"
            | "InvalidFilename"
            | "ArgumentListTooLong"
            | "Interrupted"
            | "Unsupported"
            | "UnexpectedEof"
            | "OutOfMemory"
            | "InProgress"
            | "Other"
    )
}

/// Stop formatting as soon as its byte allowance is exhausted. UTF-8 is never
/// sliced in the middle, and the truncation marker is included in the limit.
struct LimitedText {
    value: String,
    limit: usize,
    truncated: bool,
}
impl LimitedText {
    fn new(limit: usize) -> Self {
        Self {
            value: String::with_capacity(limit),
            limit,
            truncated: false,
        }
    }
}
impl fmt::Write for LimitedText {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if self.truncated {
            return Err(fmt::Error);
        }
        if value.len() <= self.limit - self.value.len() {
            self.value.push_str(value);
            return Ok(());
        }
        let marker = self.limit.min(3);
        let end = self.limit - marker;
        let append = self.value.len() <= end;
        let mut retained = self.value.len().min(end);
        while !self.value.is_char_boundary(retained) {
            retained -= 1;
        }
        self.value.truncate(retained);
        if append {
            let mut prefix = (end - self.value.len()).min(value.len());
            while !value.is_char_boundary(prefix) {
                prefix -= 1;
            }
            self.value.push_str(&value[..prefix]);
        }
        for _ in 0..marker {
            self.value.push('.');
        }
        self.truncated = true;
        Err(fmt::Error)
    }
}

#[cfg(test)]
mod tests;
