use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer};

pub use crate::dns::Dns;
use crate::dns::Profile;
use crate::error::ConfigError;
use crate::{
    Controller, ControllerCors, Hosts, LogConfig, RuleProviderConfig, RuntimeOptions, Secret,
    Sniffer, Tun, UiOptions,
};

/// Modeled mihomo configuration. General options use the upstream top-level
/// YAML layout; unrelated, unmodeled sections remain tolerated.
#[derive(Clone, PartialEq, Default)]
pub struct Config {
    pub controller: Controller,
    pub general: General,
    pub log: LogConfig,
    pub runtime: RuntimeOptions,
    pub sniffer: Sniffer,
    pub dns: Dns,
    pub hosts: Hosts,
    pub tun: Tun,
    pub profile: Profile,
    pub proxies: Vec<ProxyNode>,
    pub rules: Vec<String>,
    pub authentication: Vec<String>,
    pub proxy_groups: Vec<ProxyGroup>,
    pub rule_providers: BTreeMap<String, RuleProviderConfig>,
    pub geosite_matcher: String,
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case")]
        struct Input {
            #[serde(flatten)]
            general_options: General,
            #[serde(default, deserialize_with = "crate::logging::deserialize_log")]
            log: LogConfig,
            #[serde(default, deserialize_with = "crate::runtime::deserialize_runtime")]
            runtime: RuntimeOptions,
            #[serde(default)]
            sniffer: Sniffer,
            // Legacy top-level fields are normalized into the same log config.
            #[serde(
                default,
                deserialize_with = "crate::logging::deserialize_optional_string"
            )]
            log_level: Option<String>,
            #[serde(
                default,
                deserialize_with = "crate::logging::deserialize_optional_string"
            )]
            log_file: Option<String>,
            #[serde(default)]
            log_max_size: Option<u64>,
            #[serde(default)]
            log_max_backups: Option<usize>,
            #[serde(default, deserialize_with = "crate::dns::deserialize_redacted")]
            dns: Dns,
            #[serde(default, deserialize_with = "crate::dns::deserialize_redacted")]
            profile: Profile,
            #[serde(default)]
            proxies: Vec<ProxyNode>,
            #[serde(default)]
            rules: Vec<String>,
            #[serde(default)]
            authentication: Vec<String>,
            #[serde(default)]
            proxy_groups: Vec<ProxyGroup>,
            #[serde(default)]
            general: Option<serde_yaml::Value>,
            #[serde(default)]
            geodata_mode: bool,
            #[serde(default, deserialize_with = "deserialize_geosite_matcher")]
            geosite_matcher: String,
            #[serde(default)]
            tun: Tun,
            #[serde(default)]
            listeners: Vec<serde_yaml::Value>,
            #[serde(default)]
            external_controller: Option<String>,
            #[serde(default)]
            secret: Secret,
            #[serde(default)]
            external_controller_cors: ControllerCors,
            #[serde(default)]
            external_controller_tls: String,
            #[serde(default)]
            external_controller_unix: String,
            #[serde(default)]
            external_controller_pipe: String,
            #[serde(default, deserialize_with = "crate::ui::deserialize_string")]
            external_ui: String,
            #[serde(default, deserialize_with = "crate::ui::deserialize_string")]
            external_ui_name: String,
            #[serde(default, deserialize_with = "crate::ui::deserialize_string")]
            external_ui_url: String,
            #[serde(default)]
            proxy_providers: BTreeMap<String, serde_yaml::Value>,
            #[serde(
                default,
                deserialize_with = "crate::rule_provider::deserialize_rule_providers"
            )]
            rule_providers: BTreeMap<String, RuleProviderConfig>,
            #[serde(default)]
            hosts: Hosts,
        }
        let mut input = Input::deserialize(deserializer)
            .map_err(|_| serde::de::Error::custom("invalid configuration option types"))?;
        input.general_options.mode.make_ascii_lowercase();
        let controller = Controller {
            address: Controller::parse_address(input.external_controller.as_deref())
                .map_err(serde::de::Error::custom)?,
            secret: input.secret,
            cors: input.external_controller_cors,
            ui: UiOptions {
                path: input.external_ui,
                name: input.external_ui_name,
                url: input.external_ui_url,
            },
        };
        controller
            .cors
            .validate()
            .map_err(serde::de::Error::custom)?;
        if input.geodata_mode {
            return Err(serde::de::Error::custom(
                "geodata-mode GeoIP.dat is not yet supported; use a local MMDB",
            ));
        }
        if input.general.is_some() {
            return Err(serde::de::Error::custom(
                "general options must be at the YAML top level; nested general is not supported",
            ));
        }
        for (enabled, feature) in [
            (!input.listeners.is_empty(), "listeners"),
            (
                !input.external_controller_tls.is_empty(),
                "external-controller-tls",
            ),
            (
                !input.external_controller_unix.is_empty(),
                "external-controller-unix",
            ),
            (
                !input.external_controller_pipe.is_empty(),
                "external-controller-pipe",
            ),
            (!input.proxy_providers.is_empty(), "proxy-providers"),
        ] {
            if enabled {
                return Err(serde::de::Error::custom(format!(
                    "{feature} is not yet supported"
                )));
            }
        }
        Ok(Self {
            controller,
            general: input.general_options,
            log: LogConfig {
                log_level: input.log.log_level.or(input.log_level),
                log_file: input.log.log_file.or(input.log_file),
                log_max_size: input.log.log_max_size.or(input.log_max_size),
                log_max_backups: input.log.log_max_backups.or(input.log_max_backups),
            },
            runtime: input.runtime,
            sniffer: input.sniffer,
            dns: input.dns,
            hosts: input.hosts,
            tun: input.tun,
            profile: input.profile,
            proxies: input.proxies,
            rules: input.rules,
            authentication: input.authentication,
            proxy_groups: input.proxy_groups,
            rule_providers: input.rule_providers,
            geosite_matcher: input.geosite_matcher,
        })
    }
}

fn deserialize_geosite_matcher<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    match serde_yaml::Value::deserialize(deserializer)? {
        serde_yaml::Value::Null => Ok(String::new()),
        serde_yaml::Value::String(value) if value.len() <= 64 => Ok(value),
        _ => Err(serde::de::Error::custom(
            "invalid geosite-matcher option type or byte bound",
        )),
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("controller", &self.controller)
            .field("general", &self.general)
            .field("log", &self.log)
            .field("runtime", &self.runtime)
            .field("sniffer", &self.sniffer)
            .field("dns", &self.dns)
            .field("hosts", &self.hosts)
            .field("tun", &self.tun)
            .field("profile", &self.profile)
            .field("proxies", &self.proxies)
            .field("rules", &self.rules)
            .field("authentication_count", &self.authentication.len())
            .field("proxy_groups", &self.proxy_groups)
            .field("rule_provider_count", &self.rule_providers.len())
            .finish()
    }
}

/// General listener options. A present port must be a valid u16; a
/// port of `0` is treated as "disabled" and left to the runtime layer.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct General {
    pub port: Option<u16>,
    pub socks_port: Option<u16>,
    pub mixed_port: Option<u16>,
    pub redir_port: Option<u16>,
    pub tproxy_port: Option<u16>,
    pub allow_lan: bool,
    pub bind_address: String,
    pub mode: String,
    /// Controls TUN IPv6 interface setup. Existing DNS IPv6 policy is separate.
    pub ipv6: bool,
}

impl Default for General {
    fn default() -> Self {
        Self {
            port: None,
            socks_port: None,
            mixed_port: None,
            redir_port: None,
            tproxy_port: None,
            allow_lan: false,
            bind_address: "*".into(),
            mode: "rule".into(),
            ipv6: false,
        }
    }
}

/// Supported DNS response and destination recovery modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnhancedMode {
    FakeIp,
    Normal,
    RedirHost,
}

impl EnhancedMode {
    /// Map a raw YAML scalar to a supported mode, or a precise error.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.to_ascii_lowercase().as_str() {
            "fake-ip" => Ok(EnhancedMode::FakeIp),
            "normal" => Ok(EnhancedMode::Normal),
            "redir-host" => Ok(EnhancedMode::RedirHost),
            _ => Err(ConfigError::validation(
                "dns.enhanced-mode",
                "expected normal, fake-ip or redir-host",
            )),
        }
    }
}

/// A proxy node with common TCP options. Runtime compilation decides whether
/// the protocol and retained extra options can be supported without changing
/// behavior; structural errors are rejected here.
#[derive(Clone, PartialEq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyNode {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Retained so unsupported options can isolate a node instead of silently
    /// changing its behavior. Values may contain secrets and are never debugged.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_yaml::Value>,
}

impl fmt::Debug for ProxyNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyNode")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Default, Deserialize)]
pub struct ProxyGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_yaml::Value>,
}

/// Validated automatic-group settings. Probe URLs are deliberately omitted
/// from Debug because their query strings may contain operator credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct AutomaticGroupOptions {
    pub url: String,
    pub interval: u64,
    pub timeout: u64,
    pub tolerance: u16,
    pub strategy: String,
}

impl fmt::Debug for AutomaticGroupOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutomaticGroupOptions")
            .field("interval", &self.interval)
            .field("timeout", &self.timeout)
            .field("tolerance", &self.tolerance)
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

impl ProxyGroup {
    pub fn automatic_options(&self) -> Result<Option<AutomaticGroupOptions>, ConfigError> {
        if self.kind == "select" {
            return if self.extra.is_empty() {
                Ok(None)
            } else {
                Err(ConfigError::Unsupported(
                    "proxy group options are not yet supported".into(),
                ))
            };
        }
        if !matches!(self.kind.as_str(), "url-test" | "fallback" | "load-balance") {
            return Err(ConfigError::Unsupported(
                "unsupported proxy group type".into(),
            ));
        }
        if self.extra.keys().any(|key| {
            !matches!(
                key.as_str(),
                "url" | "interval" | "timeout" | "tolerance" | "strategy"
            )
        }) {
            return Err(ConfigError::Unsupported(
                "proxy group options are not yet supported".into(),
            ));
        }
        let number = |key: &str, default: u64, maximum: u64| -> Result<u64, ConfigError> {
            let value = match self.extra.get(key) {
                None => default,
                Some(value) => value.as_u64().ok_or_else(|| {
                    ConfigError::validation(
                        format!("proxy-groups.{key}"),
                        "expected a non-negative integer",
                    )
                })?,
            };
            if value > maximum {
                return Err(ConfigError::validation(
                    format!("proxy-groups.{key}"),
                    "value exceeds the supported limit",
                ));
            }
            Ok(value)
        };
        let interval = match number("interval", 300, 86400)? {
            0 => 300,
            value => value,
        };
        let timeout = match number("timeout", 5000, 5000)? {
            0 => 5000,
            value => value,
        };
        let tolerance = number("tolerance", 0, u16::MAX.into())? as u16;
        let string = |key: &str, default: &str| -> Result<String, ConfigError> {
            match self.extra.get(key) {
                None => Ok(default.to_string()),
                Some(value) => value.as_str().map(str::to_string).ok_or_else(|| {
                    ConfigError::validation(format!("proxy-groups.{key}"), "expected a string")
                }),
            }
        };
        let url = string("url", "https://www.gstatic.com/generate_204")?;
        if url.len() > 2048
            || url.bytes().any(|byte| byte <= b' ' || byte == 127)
            || !url::Url::parse(&url).is_ok_and(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.host_str().is_some()
                    && url.port_or_known_default().is_some_and(|port| port != 0)
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none()
            })
        {
            return Err(ConfigError::validation(
                "proxy-groups.url",
                "expected a bounded HTTP(S) URL without userinfo or fragment",
            ));
        }
        let strategy = string("strategy", "consistent-hashing")?;
        if self.kind != "load-balance" && self.extra.contains_key("strategy") {
            return Err(ConfigError::validation(
                "proxy-groups.strategy",
                "strategy is only valid for load-balance",
            ));
        }
        if !matches!(
            strategy.as_str(),
            "consistent-hashing" | "round-robin" | "sticky-sessions"
        ) {
            return Err(ConfigError::validation(
                "proxy-groups.strategy",
                "unsupported load-balance strategy",
            ));
        }
        Ok(Some(AutomaticGroupOptions {
            url,
            interval,
            timeout,
            tolerance,
            strategy,
        }))
    }
}

impl fmt::Debug for ProxyGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyGroup")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("proxies", &self.proxies)
            .finish_non_exhaustive()
    }
}

impl ProxyNode {
    fn is_builtin(&self) -> bool {
        matches!(self.kind.as_str(), "direct" | "reject")
    }
}

impl Config {
    /// Resolve the configured log path or default to `<dir>/mihomo.log`.
    pub fn resolved_log_file(&self, dir: &Path) -> PathBuf {
        crate::logging::resolve_log_file(self.log.log_file.as_deref(), dir)
    }

    /// Validate the modeled subset before runtime compilation.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !matches!(self.geosite_matcher.as_str(), "" | "succinct") {
            return Err(ConfigError::Unsupported(
                "geosite-matcher supports only the default succinct matcher".into(),
            ));
        }
        self.controller.cors.validate()?;
        self.controller.ui.validate()?;
        self.log.validate()?;
        self.runtime.validate()?;
        self.sniffer.validate()?;
        crate::rule_provider::validate_rule_providers(&self.rule_providers)?;
        match self.general.mode.as_str() {
            "rule" | "direct" | "global" => {}
            _ => {
                return Err(ConfigError::validation(
                    "mode",
                    "expected rule, direct or global",
                ))
            }
        }
        if self.general.redir_port.is_some_and(|port| port != 0) && !cfg!(target_os = "linux") {
            return Err(ConfigError::Unsupported("redir-port requires Linux".into()));
        }
        if self.general.tproxy_port.is_some_and(|port| port != 0) && !cfg!(target_os = "linux") {
            return Err(ConfigError::Unsupported(
                "tproxy-port requires Linux".into(),
            ));
        }
        if self.general.bind_address != "*" && self.general.bind_address.parse::<IpAddr>().is_err()
        {
            return Err(ConfigError::validation(
                "bind-address",
                "expected * or an IP address",
            ));
        }
        self.dns.validate()?;
        self.tun.validate()?;
        if self.tun.enable {
            self.tun.resolved_addresses(&self.dns, self.general.ipv6)?;
        }
        self.profile.validate()?;
        for (path, len, limit) in [
            ("proxies", self.proxies.len(), 1024),
            ("proxy-groups", self.proxy_groups.len(), 256),
            ("authentication", self.authentication.len(), 1024),
            ("rules", self.rules.len(), 65536),
        ] {
            if len > limit {
                return Err(ConfigError::validation(
                    path,
                    format!("at most {limit} entries are allowed"),
                ));
            }
        }
        for (index, entry) in self.authentication.iter().enumerate() {
            if entry.len() > 4096
                || !entry
                    .split_once(':')
                    .is_some_and(|(user, _)| !user.is_empty())
            {
                return Err(ConfigError::validation(
                    format!("authentication[{index}]"),
                    "expected user:password with a non-empty user, at most 4096 bytes",
                ));
            }
        }

        let mut edges = 0;
        for (index, group) in self.proxy_groups.iter().enumerate() {
            validate_name(&format!("proxy-groups[{index}].name"), &group.name)?;
            group.automatic_options()?;
            if group.proxies.is_empty() {
                return Err(ConfigError::validation(
                    format!("proxy-groups[{index}].proxies"),
                    "must have at least one member",
                ));
            }
            edges += group.proxies.len();
            if edges > 16384 {
                return Err(ConfigError::validation(
                    "proxy-groups",
                    "at most 16384 member edges are allowed",
                ));
            }
            for member in &group.proxies {
                validate_name(&format!("proxy-groups[{index}].proxies"), member)?;
            }
        }

        for (index, node) in self.proxies.iter().enumerate() {
            let path = format!("proxies[{index}]");
            validate_name(&format!("{path}.name"), &node.name)?;
            if node.kind.trim().is_empty()
                || node.kind.len() > 64
                || node.kind.chars().any(char::is_control)
            {
                return Err(ConfigError::validation(
                    format!("{path}.type"),
                    "must be a non-empty type of at most 64 bytes without control characters",
                ));
            }
            if node
                .username
                .as_ref()
                .is_some_and(|value| value.len() > 4096)
                || node
                    .password
                    .as_ref()
                    .is_some_and(|value| value.len() > 4096)
            {
                return Err(ConfigError::validation(
                    &path,
                    "proxy credential fields must not exceed 4096 bytes",
                ));
            }
            if node.is_builtin() {
                continue;
            }
            match node.server.as_deref() {
                Some(server) if !server.trim().is_empty() => {}
                _ => {
                    return Err(ConfigError::validation(
                        format!("{path}.server"),
                        "required for non-builtin proxy nodes",
                    ))
                }
            }
            match node.port {
                Some(port) if port > 0 => {}
                Some(_) => {
                    return Err(ConfigError::validation(
                        format!("{path}.port"),
                        "must be in 1..=65535",
                    ))
                }
                None => {
                    return Err(ConfigError::validation(
                        format!("{path}.port"),
                        "required for non-builtin proxy nodes",
                    ))
                }
            }
        }

        Ok(())
    }
}

fn validate_name(path: &str, name: &str) -> Result<(), ConfigError> {
    if name.trim().is_empty() || name.len() > 512 || name.contains('\0') {
        return Err(ConfigError::validation(
            path,
            "must contain 1 to 512 bytes without NUL and cannot be blank",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_from(yaml: &str) -> Config {
        serde_yaml::from_str(yaml).expect("yaml deserializes")
    }

    #[test]
    fn geoip_database_mode_is_explicitly_limited_to_mmdb() {
        assert!(
            serde_yaml::from_str::<Config>("geodata-mode: false\nrules: ['GEOIP,CN,DIRECT']")
                .is_ok()
        );
        assert!(serde_yaml::from_str::<Config>("geodata-mode: true").is_err());
        assert!(serde_yaml::from_str::<Config>("geodata-mode: [false]").is_err());
    }

    #[test]
    fn enhanced_mode_mapping() {
        for mode in ["fake-ip", "FAKE-IP", "Fake-Ip"] {
            assert_eq!(EnhancedMode::parse(mode).unwrap(), EnhancedMode::FakeIp);
        }
        for mode in ["normal", "NORMAL", "Normal"] {
            assert_eq!(EnhancedMode::parse(mode).unwrap(), EnhancedMode::Normal);
        }
        let redir_host = EnhancedMode::parse("redir-host").unwrap();
        assert_ne!(redir_host, EnhancedMode::Normal);
        assert_ne!(redir_host, EnhancedMode::FakeIp);
        for mode in ["REDIR-HOST", "Redir-Host"] {
            assert_eq!(EnhancedMode::parse(mode).unwrap(), redir_host);
        }
        for mode in ["", "bogus", "redir_host", " redir-host", "redir-host "] {
            assert!(matches!(
                EnhancedMode::parse(mode).unwrap_err(),
                ConfigError::Validation { path, .. } if path == "dns.enhanced-mode"
            ));
        }
    }

    #[test]
    fn dns_resolved_mode_preserves_redir_host_and_absent_mode() {
        assert_eq!(
            config_from("{}").dns.resolved_enhanced_mode().unwrap(),
            None
        );
        for enable in [false, true] {
            let dns = config_from(&format!(
                "dns: {{enable: {enable}, enhanced-mode: redir-host}}"
            ))
            .dns;
            assert_eq!(
                dns.resolved_enhanced_mode().unwrap(),
                Some(EnhancedMode::parse("redir-host").unwrap())
            );
        }
    }

    #[test]
    fn validate_accepts_minimal_fake_ip_config() {
        let cfg = config_from("mixed-port: 7890\ndns:\n  enable: true\n  nameserver: [127.0.0.1]\n  enhanced-mode: fake-ip\n");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_accepts_redir_host_and_keeps_enabled_nameservers_required() {
        let disabled = config_from("dns: {enhanced-mode: redir-host}");
        assert!(disabled.validate().is_ok());
        let enabled =
            config_from("dns: {enable: true, nameserver: [127.0.0.1], enhanced-mode: redir-host}");
        assert!(enabled.validate().is_ok());
        let missing_nameserver = config_from("dns: {enable: true, enhanced-mode: redir-host}");
        assert!(matches!(
            missing_nameserver.validate().unwrap_err(),
            ConfigError::Validation { path, .. } if path == "dns.nameserver"
        ));
    }

    #[test]
    fn validate_rejects_non_builtin_proxy_without_server() {
        let cfg = config_from("proxies:\n  - {name: n1, type: ss}\n");
        let err = cfg.validate().unwrap_err();
        assert!(matches!(err, ConfigError::Validation { path, .. } if path == "proxies[0].server"));
    }

    #[test]
    fn validate_rejects_zero_port_on_real_node() {
        let cfg = config_from("proxies:\n  - {name: n1, type: ss, server: s, port: 0}\n");
        let err = cfg.validate().unwrap_err();
        assert!(matches!(err, ConfigError::Validation { path, .. } if path == "proxies[0].port"));
    }

    #[test]
    fn builtin_direct_needs_no_server_or_port() {
        let cfg = config_from("proxies:\n  - {name: DIRECT, type: direct}\n");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn empty_name_is_rejected() {
        let cfg = config_from("proxies:\n  - {name: '  ', type: direct}\n");
        let err = cfg.validate().unwrap_err();
        assert!(matches!(err, ConfigError::Validation { path, .. } if path == "proxies[0].name"));
    }

    #[test]
    fn unmodeled_keys_are_tolerated() {
        // A real mihomo config carries sections this batch does not model yet;
        // they must not break parsing of the modeled subset.
        let cfg: Config = serde_yaml::from_str(
            "mixed-port: 7890\nproxy-groups:\n  - {name: g, type: select, proxies: [DIRECT]}\nexperimental:\n  unrelated-option: true\n",
        )
        .expect("parses with unmodeled sections present");
        assert_eq!(cfg.general.mixed_port, Some(7890));
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn top_level_listener_fields_and_runtime_defaults() {
        let cfg = config_from(
            "mixed-port: 7890\nport: 7891\nsocks-port: 7892\nallow-lan: true\nbind-address: 127.0.0.1\nmode: direct\n",
        );
        assert_eq!(cfg.general.mixed_port, Some(7890));
        assert_eq!(cfg.general.port, Some(7891));
        assert_eq!(cfg.general.socks_port, Some(7892));
        assert!(cfg.general.allow_lan);
        assert_eq!(cfg.general.bind_address, "127.0.0.1");
        assert_eq!(cfg.general.mode, "direct");
        let defaults = config_from("{}");
        assert!(!defaults.general.allow_lan);
        assert_eq!(defaults.general.bind_address, "*");
        assert_eq!(defaults.general.mode, "rule");
    }

    #[test]
    fn legacy_nested_general_is_not_silently_ignored() {
        assert!(serde_yaml::from_str::<Config>("general:\n  mixed-port: 7890\n").is_err());
        assert!(serde_yaml::from_str::<Config>("mixed-port: 7890\ngeneral: {}\n").is_err());
    }

    #[test]
    fn authentication_select_groups_and_proxy_options_are_modeled() {
        let cfg = config_from(
            "authentication: ['user:password']\nproxy-groups:\n  - {name: chosen, type: select, proxies: [p, DIRECT]}\nproxies:\n  - name: p\n    type: http\n    server: localhost\n    port: 8080\n    username: user\n    password: password\n    tls: true\n    headers: {X-Test: value}\n    skip-cert-verify: true\n",
        );
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.authentication, ["user:password"]);
        assert_eq!(cfg.proxy_groups[0].kind, "select");
        assert_eq!(cfg.proxy_groups[0].proxies, ["p", "DIRECT"]);
        let node = &cfg.proxies[0];
        assert_eq!(node.username.as_deref(), Some("user"));
        assert_eq!(node.password.as_deref(), Some("password"));
        assert!(node.tls);
        assert_eq!(node.headers.get("X-Test").unwrap(), "value");
        assert_eq!(
            node.extra.get("skip-cert-verify"),
            Some(&serde_yaml::Value::Bool(true))
        );
    }

    #[test]
    fn unsupported_runtime_modes_and_transparent_ports_are_explicit() {
        assert!(matches!(
            config_from("mode: nonsense").validate(),
            Err(ConfigError::Validation { .. })
        ));
        assert!(config_from("redir-port: 0\ntproxy-port: 0")
            .validate()
            .is_ok());
    }

    #[test]
    fn redir_ports_are_disabled_at_zero_and_otherwise_require_linux() {
        for port in [None, Some(0), Some(1), Some(u16::MAX)] {
            let mut config = Config::default();
            config.general.redir_port = port;
            let result = config.validate();
            if port.is_none_or(|port| port == 0) || cfg!(target_os = "linux") {
                assert!(result.is_ok());
            } else {
                let error = result.unwrap_err();
                assert!(matches!(error, ConfigError::Unsupported(_)));
                assert_eq!(error.to_string(), "redir-port requires Linux");
            }
        }
    }

    #[test]
    fn log_levels_and_bind_addresses_are_validated_even_for_local_only_listeners() {
        for level in ["debug", "info", "warning", "error", "silent"] {
            assert!(config_from(&format!("log-level: {level}"))
                .validate()
                .is_ok());
        }
        for level in ["trace", "warn", "off", "", "private-invalid-level"] {
            let err = config_from(&format!("log-level: '{level}'"))
                .validate()
                .unwrap_err();
            assert!(
                matches!(err, ConfigError::Validation { ref path, .. } if path == "log.log-level")
            );
            assert!(!err.to_string().contains("private-invalid-level"));
        }
        for allow_lan in [false, true] {
            for address in ["*", "127.0.0.1", "0.0.0.0", "::1", "::"] {
                assert!(config_from(&format!(
                    "allow-lan: {allow_lan}\nbind-address: '{address}'"
                ))
                .validate()
                .is_ok());
            }
            for address in [
                "",
                "localhost",
                "127.0.0.1:7890",
                "[::1]",
                "private-invalid-host",
            ] {
                let err = config_from(&format!(
                    "allow-lan: {allow_lan}\nbind-address: '{address}'"
                ))
                .validate()
                .unwrap_err();
                assert!(
                    matches!(err, ConfigError::Validation { ref path, .. } if path == "bind-address")
                );
                assert!(!err.to_string().contains("private-invalid-host"));
            }
        }
    }

    #[test]
    fn group_shape_and_policy_are_validated_before_runtime() {
        for yaml in [
            "proxy-groups: [{name: '', type: select, proxies: [DIRECT]}]",
            "proxy-groups: [{name: g, type: select, proxies: []}]",
        ] {
            assert!(matches!(
                config_from(yaml).validate(),
                Err(ConfigError::Validation { .. })
            ));
        }
        for kind in ["url-test", "fallback", "load-balance"] {
            assert!(config_from(&format!(
                "proxy-groups: [{{name: g, type: {kind}, proxies: [DIRECT]}}]"
            ))
            .validate()
            .is_ok());
        }
    }

    #[test]
    fn unimplemented_group_options_cannot_silently_change_membership_or_policy() {
        for option in [
            "use: [private-provider]",
            "include-all: true",
            "include-all-proxies: true",
            "include-all-providers: true",
            "filter: private-filter",
            "exclude-filter: private-filter",
            "disable-udp: true",
            "url: private-probe-url",
        ] {
            let cfg = config_from(&format!("proxy-groups:\n  - name: chosen\n    type: select\n    proxies: [DIRECT]\n    {option}\n"));
            let err = cfg.validate().unwrap_err();
            assert!(matches!(err, ConfigError::Unsupported(_)));
            assert_eq!(err.to_string(), "proxy group options are not yet supported");
            assert!(!format!("{cfg:?}").contains("private-"));
        }
    }

    #[test]
    fn configuration_debug_redacts_credentials_and_arbitrary_proxy_options() {
        let cfg = config_from("authentication: ['private-user:private-password']\nproxies: [{name: p, type: socks5, server: localhost, port: 1080, username: private-user, password: private-password, uuid: private-token, headers: {Authorization: private-header}}]");
        let debug = format!("{cfg:?}");
        for private in [
            "private-user",
            "private-password",
            "private-token",
            "private-header",
        ] {
            assert!(!debug.contains(private));
        }
    }

    #[test]
    fn collection_and_identity_limits_are_enforced() {
        let mut cfg = Config {
            proxies: vec![
                ProxyNode {
                    name: "p".into(),
                    kind: "direct".into(),
                    ..ProxyNode::default()
                };
                1025
            ],
            ..Config::default()
        };
        assert!(cfg.validate().is_err());
        cfg.proxies.truncate(1);
        cfg.proxies[0].name = "n".repeat(513);
        assert!(cfg.validate().is_err());
        cfg.proxies.clear();
        cfg.authentication = vec!["u:p".into(); 1025];
        assert!(cfg.validate().is_err());
    }
    #[test]
    fn automatic_group_options_are_validated_without_network_or_secret_echo() {
        for kind in ["url-test", "fallback", "load-balance"] {
            let config = config_from(&format!("proxy-groups: [{{name: auto, type: {kind}, proxies: [DIRECT], url: 'http://127.0.0.1:9/check', interval: 300, tolerance: 150}}]"));
            config.validate().unwrap();
            let options = config.proxy_groups[0].automatic_options().unwrap().unwrap();
            assert_eq!(options.interval, 300);
            assert_eq!(options.tolerance, 150);
        }
        for option in [
            "interval: -1",
            "interval: true",
            "timeout: 5001",
            "tolerance: 65536",
            "strategy: private-invalid-strategy",
            "url: 'file:///private-token'",
            "url: 'http://private-token@localhost/'",
            "url: 'http://localhost:0/'",
            "url: 'http://localhost/private token'",
        ] {
            let config = config_from(&format!(
                "proxy-groups: [{{name: auto, type: load-balance, proxies: [DIRECT], {option}}}]"
            ));
            let error = config.validate().unwrap_err();
            assert!(matches!(error, ConfigError::Validation { .. }));
            assert!(!error.to_string().contains("private-"));
            assert!(!format!("{config:?}").contains("private-"));
        }
        for strategy in ["consistent-hashing", "round-robin", "sticky-sessions"] {
            config_from(&format!("proxy-groups: [{{name: auto, type: load-balance, proxies: [DIRECT], strategy: {strategy}}}]")).validate().unwrap();
        }
        let prefix = "http://127.0.0.1/";
        for (length, accepted) in [(2048, true), (2049, false)] {
            let url = format!("{prefix}{}", "a".repeat(length - prefix.len()));
            let config = config_from(&format!(
                "proxy-groups: [{{name: auto, type: url-test, proxies: [DIRECT], url: '{url}'}}]"
            ));
            assert_eq!(config.validate().is_ok(), accepted);
        }
    }
}

#[cfg(test)]
mod transparent_config_tests {
    use super::*;
    #[test]
    fn tproxy_is_linux_only_and_zero_is_disabled_on_all_platforms() {
        for port in [1, 7895, 65535] {
            let config: Config = serde_yaml::from_str(&format!("tproxy-port: {port}")).unwrap();
            assert_eq!(config.validate().is_ok(), cfg!(target_os = "linux"));
            if !cfg!(target_os = "linux") {
                assert_eq!(
                    config.validate().unwrap_err().to_string(),
                    "tproxy-port requires Linux"
                );
            }
        }
        assert!(crate::parse_config_str("tproxy-port: 0").is_ok());
        for value in ["-1", "65536", "[private]", "private"] {
            assert!(crate::parse_config_str(&format!("tproxy-port: {value}")).is_err());
        }
    }
}
