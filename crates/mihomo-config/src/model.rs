use serde::Deserialize;

use crate::error::ConfigError;

/// Top-level configuration for the modeled subset. Unrecognized keys are
/// tolerated (serde default) so a real mihomo config with not-yet-modeled
/// sections (proxy-groups, tun, rule-providers, ...) still parses for the parts
/// this batch covers; each section becomes strictly validated as it is modeled.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Config {
    #[serde(default)]
    pub general: General,
    #[serde(default)]
    pub dns: Dns,
    #[serde(default)]
    pub proxies: Vec<ProxyNode>,
    #[serde(default)]
    pub rules: Vec<String>,
}

/// General listener ports and logging. A present port must be a valid u16; a
/// port of `0` is treated as "disabled" and left to the runtime layer.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct General {
    #[serde(default)]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub redir_port: Option<u16>,
    #[serde(default)]
    pub tproxy_port: Option<u16>,
    #[serde(default)]
    pub log_level: Option<String>,
}

/// DNS enhanced-mode values the port understands. `redir-host` is recognized but
/// not implemented, matching mihomo-cpp; it is reported as `Unsupported` rather
/// than silently accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnhancedMode {
    FakeIp,
    Normal,
}

impl EnhancedMode {
    /// Map a raw YAML scalar to a supported mode, or a precise error.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw {
            "fake-ip" => Ok(EnhancedMode::FakeIp),
            "normal" => Ok(EnhancedMode::Normal),
            "redir-host" => Err(ConfigError::Unsupported(
                "dns.enhanced-mode redir-host is not yet supported".into(),
            )),
            other => Err(ConfigError::validation(
                "dns.enhanced-mode",
                format!("unsupported value '{other}'"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Dns {
    #[serde(default)]
    pub enable: bool,
    /// Kept as the raw scalar so validation can emit a precise reason.
    #[serde(default)]
    pub enhanced_mode: Option<String>,
    #[serde(default)]
    pub fake_ip_range: Option<String>,
}

impl Dns {
    /// Resolved enhanced-mode, or `None` when unset.
    pub fn resolved_enhanced_mode(&self) -> Result<Option<EnhancedMode>, ConfigError> {
        self.enhanced_mode
            .as_deref()
            .map(EnhancedMode::parse)
            .transpose()
    }
}

/// A single proxy node definition. This batch validates structure only
/// (name/type/server/port); per-protocol options and runtime support are handled
/// by the outbound layer in later batches and tracked in COMPATIBILITY.md.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyNode {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

impl ProxyNode {
    fn is_builtin(&self) -> bool {
        matches!(self.kind.as_str(), "direct" | "reject")
    }
}

impl Config {
    /// Validate the modeled subset. Returns the first error in a stable order:
    /// general, dns, then proxies.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.dns.resolved_enhanced_mode()?;

        for (index, node) in self.proxies.iter().enumerate() {
            let path = format!("proxies[{index}]");
            if node.name.trim().is_empty() {
                return Err(ConfigError::validation(
                    format!("{path}.name"),
                    "must be a non-empty string",
                ));
            }
            if node.kind.trim().is_empty() {
                return Err(ConfigError::validation(
                    format!("{path}.type"),
                    "must be a non-empty string",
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
                        format!("required for proxy type '{}'", node.kind),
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
                        format!("required for proxy type '{}'", node.kind),
                    ))
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_from(yaml: &str) -> Config {
        serde_yaml::from_str(yaml).expect("yaml deserializes")
    }

    #[test]
    fn enhanced_mode_mapping() {
        assert_eq!(
            EnhancedMode::parse("fake-ip").unwrap(),
            EnhancedMode::FakeIp
        );
        assert_eq!(EnhancedMode::parse("normal").unwrap(), EnhancedMode::Normal);

        let err = EnhancedMode::parse("redir-host").unwrap_err();
        assert!(matches!(err, ConfigError::Unsupported(msg)
            if msg == "dns.enhanced-mode redir-host is not yet supported"));

        assert!(matches!(
            EnhancedMode::parse("bogus").unwrap_err(),
            ConfigError::Validation { .. }
        ));
    }

    #[test]
    fn dns_resolved_mode_propagates_unsupported() {
        let dns = config_from("dns:\n  enable: true\n  enhanced-mode: redir-host\n").dns;
        let err = dns.resolved_enhanced_mode().unwrap_err();
        assert!(matches!(err, ConfigError::Unsupported(_)));
    }

    #[test]
    fn validate_accepts_minimal_fake_ip_config() {
        let cfg = config_from(
            "general:\n  mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n",
        );
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_redir_host() {
        let cfg = config_from("dns:\n  enhanced-mode: redir-host\n");
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::Unsupported(_)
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
            "general:\n  mixed-port: 7890\nproxy-groups:\n  - {name: g, type: select}\ntun:\n  enable: true\n",
        )
        .expect("parses with unmodeled sections present");
        assert_eq!(cfg.general.mixed_port, Some(7890));
        assert!(cfg.validate().is_ok());
    }
}
