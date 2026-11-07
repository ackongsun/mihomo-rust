use std::fs;
use std::path::Path;

use crate::error::ConfigError;
use crate::model::Config;

/// Parse and validate a configuration from a YAML string.
pub fn parse_config_str(text: &str) -> Result<Config, ConfigError> {
    let config: Config = serde_yaml::from_str(text)?;
    config.validate()?;
    Ok(config)
}

/// Read, parse and validate `<path>` as a mihomo config file.
pub fn load_config_file(path: &Path) -> Result<Config, ConfigError> {
    let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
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
            "general:\n  mixed-port: 7890\n  log-level: warning\ndns:\n  enable: true\n  enhanced-mode: fake-ip\nproxies:\n  - {name: DIRECT, type: direct}\nrules:\n  - MATCH,DIRECT\n",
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
}
