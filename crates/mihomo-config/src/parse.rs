use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::ConfigError;
use crate::model::Config;

/// Upper bound for the entire YAML document, before deserialization allocates
/// any per-node or per-rule storage.
pub const MAXIMUM_CONFIG_BYTES: usize = 4 * 1024 * 1024;

/// Parse and validate a configuration from a YAML string.
pub fn parse_config_str(text: &str) -> Result<Config, ConfigError> {
    if text.len() > MAXIMUM_CONFIG_BYTES {
        return Err(ConfigError::validation(
            "config",
            "configuration exceeds the 4 MiB size limit",
        ));
    }
    let config: Config = serde_yaml::from_str(text)?;
    config.validate()?;
    Ok(config)
}

/// Read, parse and validate `<path>` as a mihomo config file.
pub fn load_config_file(path: &Path) -> Result<Config, ConfigError> {
    let file = File::open(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut text = String::new();
    file.take((MAXIMUM_CONFIG_BYTES + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    parse_config_str(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_config_reports_modeled_fields() {
        let cfg = parse_config_str(
            "mixed-port: 7890\nlog-level: warning\ndns:\n  enable: true\n  nameserver: [127.0.0.1]\n  enhanced-mode: fake-ip\nproxies:\n  - {name: DIRECT, type: direct}\nrules:\n  - MATCH,DIRECT\n",
        )
        .expect("valid config parses");
        assert_eq!(cfg.general.mixed_port, Some(7890));
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.rules, vec!["MATCH,DIRECT".to_string()]);
        assert_eq!(
            cfg.dns.resolved_enhanced_mode().unwrap(),
            Some(crate::model::EnhancedMode::FakeIp)
        );
    }

    #[test]
    fn parse_surfaces_unsupported_redir_host() {
        let err = parse_config_str("dns:\n  enhanced-mode: redir-host\n").unwrap_err();
        assert!(matches!(err, ConfigError::Unsupported(_)));
    }

    #[test]
    fn parse_surfaces_yaml_error() {
        let err = parse_config_str("general: [this is not a mapping\n").unwrap_err();
        assert!(matches!(err, ConfigError::Yaml(_)));
    }

    #[test]
    fn load_missing_file_reports_io_error() {
        let err = load_config_file(Path::new("/nonexistent/mihomo/config.yaml")).unwrap_err();
        assert!(matches!(err, ConfigError::Io { .. }));
    }

    #[test]
    fn oversized_document_is_rejected_before_yaml_deserialization() {
        let oversized = " ".repeat(MAXIMUM_CONFIG_BYTES + 1);
        assert!(
            matches!(parse_config_str(&oversized), Err(ConfigError::Validation { path, .. }) if path == "config")
        );
    }

    #[test]
    fn malformed_credential_errors_do_not_echo_the_secret() {
        let err = parse_config_str("authentication: [private-secret-without-colon]").unwrap_err();
        assert!(!err.to_string().contains("private-secret"));
    }

    #[test]
    fn unwired_entrypoints_are_rejected_with_fixed_yaml_errors() {
        for (yaml, feature) in [
            (
                "listeners: [{name: private-listener, type: http, port: 7890}]",
                "listeners",
            ),
            ("external-ui: private-ui", "external-ui"),
        ] {
            let err = parse_config_str(yaml).unwrap_err();
            assert!(matches!(err, ConfigError::Yaml(_)));
            let message = err.to_string();
            assert!(message.contains(&format!("{feature} is not yet supported")));
            assert!(!message.contains("private-"));
        }
        assert!(
            parse_config_str("tun: {enable: false}\nlisteners: []\nexternal-controller: ''")
                .is_ok()
        );
    }

    #[test]
    fn custom_hosts_cannot_be_silently_ignored() {
        for yaml in [
            "hosts: {localhost: 192.0.2.1}",
            "hosts: {private-domain: private-address}",
            "hosts: {private-domain: [192.0.2.1, 192.0.2.2]}",
        ] {
            let err = parse_config_str(yaml).unwrap_err();
            assert!(matches!(err, ConfigError::Yaml(_)));
            let message = err.to_string();
            assert!(message.contains("hosts is not yet supported"));
            for private in ["private-domain", "private-address", "192.0.2."] {
                assert!(!message.contains(private));
            }
        }
        assert!(parse_config_str("hosts: {}").is_ok());
        assert!(parse_config_str("{}").is_ok());
    }

    #[test]
    fn redir_port_yaml_retains_u16_types_and_linux_gate() {
        for value in ["0", "1", "65535"] {
            let result = parse_config_str(&format!("redir-port: {value}"));
            if value == "0" || cfg!(target_os = "linux") {
                assert_eq!(
                    result.unwrap().general.redir_port,
                    Some(value.parse().unwrap())
                );
            } else {
                assert_eq!(result.unwrap_err().to_string(), "redir-port requires Linux");
            }
        }
        for value in ["-1", "65536", "true", "[]", "{}", "'7892'", "7892.0"] {
            let error = parse_config_str(&format!("redir-port: {value}")).unwrap_err();
            assert!(matches!(error, ConfigError::Yaml(_)));
            assert!(error
                .to_string()
                .contains("invalid configuration option types"));
        }
        assert_eq!(parse_config_str("{}").unwrap().general.redir_port, None);
    }
}
