use std::{fmt, io, path::PathBuf};
use thiserror::Error;

/// Configuration load/parse/validation errors.
///
/// Follows the mihomo-cpp split between strictly-rejected structural errors and
/// recognized-but-unimplemented features: [`ConfigError::Validation`] for
/// malformed values, [`ConfigError::Unsupported`] for a feature the port knows
/// about but has not implemented yet (carrying a precise, stable reason string).
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("yaml parse error: {0}")]
    Yaml(#[from] YamlConfigError),

    #[error("invalid value at {path}: {reason}")]
    Validation { path: String, reason: String },

    #[error("{0}")]
    Unsupported(String),
}

impl ConfigError {
    /// A schema field only; submitted map keys and values are never returned.
    pub fn safe_field(&self) -> Option<&'static str> {
        match self {
            Self::Yaml(error) => Some(error.safe_field()),
            Self::Validation { path, .. } => {
                SCHEMA_FIELDS.iter().copied().find(|field| *field == path)
            }
            Self::Io { .. } | Self::Unsupported(_) => None,
        }
    }

    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::Io { source, .. } => Some(source.kind()),
            _ => None,
        }
    }

    pub fn validation(path: impl Into<String>, reason: impl Into<String>) -> Self {
        ConfigError::Validation {
            path: path.into(),
            reason: reason.into(),
        }
    }
}

/// Safe YAML diagnostics retain source chaining without rendering input text.
/// The inner type of `ConfigError::Yaml` is intentionally distinct from Serde's
/// error, whose formatting may include arbitrary mapping keys or scalar values.
pub struct YamlConfigError {
    source: serde_yaml::Error,
    field: &'static str,
    message: &'static str,
}

impl YamlConfigError {
    fn new(source: serde_yaml::Error, field: &'static str) -> Self {
        // Config's post-deserialization checks have fixed semantic messages.
        // Preserve only exact known messages; never forward an error formatter.
        let rendered = source.to_string();
        let location_suffix = source
            .location()
            .map(|location| format!(" at line {} column {}", location.line(), location.column()));
        let message = location_suffix
            .as_deref()
            .and_then(|suffix| rendered.strip_suffix(suffix))
            .unwrap_or(&rendered);
        let message = SEMANTIC_MESSAGES
            .iter()
            .copied()
            .find(|known| *known == message)
            .unwrap_or("invalid configuration option types");
        Self {
            source,
            field,
            message,
        }
    }

    pub fn safe_field(&self) -> &'static str {
        self.field
    }

    pub fn location(&self) -> Option<serde_yaml::Location> {
        self.source.location()
    }
}

impl fmt::Display for YamlConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} at {}", self.message, self.field)?;
        if let Some(location) = self.location() {
            write!(
                formatter,
                " at line {} column {}",
                location.line(),
                location.column()
            )?;
        }
        Ok(())
    }
}

impl fmt::Debug for YamlConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("YamlConfigError")
            .field("field", &self.field)
            .field("message", &self.message)
            .field("location", &self.location())
            .finish()
    }
}

impl std::error::Error for YamlConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl From<serde_yaml::Error> for ConfigError {
    fn from(source: serde_yaml::Error) -> Self {
        Self::Yaml(YamlConfigError::new(source, "config"))
    }
}

impl From<serde_path_to_error::Error<serde_yaml::Error>> for ConfigError {
    fn from(error: serde_path_to_error::Error<serde_yaml::Error>) -> Self {
        let field = SCHEMA_FIELDS
            .iter()
            .copied()
            .filter(|field| matches_schema_path(field, error.path()))
            .max_by_key(|field| field.len())
            .unwrap_or("config");
        Self::Yaml(YamlConfigError::new(error.into_inner(), field))
    }
}

fn matches_schema_path(field: &str, path: &serde_path_to_error::Path) -> bool {
    use serde_path_to_error::Segment;
    let mut path = path.iter();
    field.split('.').all(|part| {
        let (name, sequence) = part
            .strip_suffix("[]")
            .map_or((part, false), |name| (name, true));
        matches!(path.next(), Some(Segment::Map { key }) if key == name)
            && (!sequence || matches!(path.next(), Some(Segment::Seq { .. })))
    })
}

const SEMANTIC_MESSAGES: &[&str] = &[
    "geodata-mode GeoIP.dat is not yet supported; use a local MMDB",
    "general options must be at the YAML top level; nested general is not supported",
    "listeners is not yet supported",
    "hosts is not yet supported",
    "external-controller-tls is not yet supported",
    "external-controller-unix is not yet supported",
    "external-controller-pipe is not yet supported",
    "proxy-providers is not yet supported",
    "invalid value at external-controller: expected a literal IP address and port",
    "invalid value at external-controller-cors: expected at most sixteen HTTP origins, null, or a single wildcard",
];

// Paths are schema declarations, not a token allowlist: a dynamic map boundary
// (policies, providers, headers, extras) has no descendant entries. Sequence
// indices become [] and can never expose a proxy/group name or submitted key.
const SCHEMA_FIELDS: &[&str] = &[
    "config",
    "port",
    "socks-port",
    "mixed-port",
    "redir-port",
    "tproxy-port",
    "allow-lan",
    "bind-address",
    "mode",
    "ipv6",
    "log-level",
    "log-file",
    "log-max-size",
    "log-max-backups",
    "log",
    "log.log-level",
    "log.log-file",
    "log.log-max-size",
    "log.log-max-backups",
    "runtime",
    "runtime.tcp-max-connections",
    "runtime.udp-max-connections",
    "runtime.health-check-concurrency",
    "runtime.health-check-interval",
    "sniffer",
    "dns",
    "dns.enable",
    "dns.respect-rules",
    "dns.cache-algorithm",
    "dns.cache-max-size",
    "dns.listen",
    "dns.enhanced-mode",
    "dns.ipv6",
    "dns.use-hosts",
    "dns.use-system-hosts",
    "dns.nameserver",
    "dns.proxy-server-nameserver",
    "dns.direct-nameserver",
    "dns.default-nameserver",
    "dns.nameserver-policy",
    "dns.proxy-server-nameserver-policy",
    "dns.direct-nameserver-follow-policy",
    "dns.fallback",
    "dns.fallback-filter",
    "dns.fallback-filter.geoip",
    "dns.fallback-filter.geoip-code",
    "dns.fallback-filter.ipcidr",
    "dns.fallback-filter.domain",
    "dns.fallback-filter.geosite",
    "dns.fallback-lazy-query",
    "dns.fake-ip-range",
    "dns.fake-ip-ttl",
    "dns.fake-ip-filter",
    "dns.fake-ip-filter-mode",
    "profile",
    "profile.store-selected",
    "profile.store-fake-ip",
    "proxies",
    "proxies[].name",
    "proxies[].type",
    "proxies[].server",
    "proxies[].port",
    "proxies[].username",
    "proxies[].password",
    "proxies[].tls",
    "proxies[].headers",
    "proxy-groups",
    "proxy-groups[].name",
    "proxy-groups[].type",
    "proxy-groups[].proxies",
    "proxy-groups.interval",
    "proxy-groups.timeout",
    "proxy-groups.tolerance",
    "proxy-groups.url",
    "proxy-groups.strategy",
    "rule-providers",
    "proxy-providers",
    "rules",
    "authentication",
    "general",
    "geodata-mode",
    "geosite-matcher",
    "tun",
    "tun.enable",
    "tun.device",
    "tun.stack",
    "tun.mtu",
    "tun.dns-hijack",
    "tun.disable-icmp-forwarding",
    "tun.auto-route",
    "tun.auto-redirect",
    "tun.auto-detect-interface",
    "tun.strict-route",
    "tun.gso",
    "listeners",
    "external-controller",
    "secret",
    "external-controller-cors",
    "external-controller-cors.allow-origins",
    "external-controller-cors.allow-private-network",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "hosts",
];
