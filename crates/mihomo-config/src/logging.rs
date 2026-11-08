use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer};

use crate::{ConfigError, General};

const MAXIMUM_FILE_BYTES: usize = 4096;
const MINIMUM_LOG_SIZE: u64 = 64 * 1024;
const MAXIMUM_LOG_SIZE: u64 = 1024 * 1024;
const MAXIMUM_BACKUPS: usize = 32;

impl General {
    /// Maximum bytes per file, defaulting to 1 MiB.
    pub fn log_max_size(&self) -> u64 {
        self.log_max_size.unwrap_or(MAXIMUM_LOG_SIZE)
    }

    /// Rotated files retained beside the active log, defaulting to two.
    pub fn log_max_backups(&self) -> usize {
        self.log_max_backups.unwrap_or(2)
    }

    pub(crate) fn validate_logging(&self) -> Result<(), ConfigError> {
        if let Some(file) = &self.log_file {
            if file.len() > MAXIMUM_FILE_BYTES {
                return Err(ConfigError::validation(
                    "log-file",
                    format!("at most {MAXIMUM_FILE_BYTES} bytes are allowed"),
                ));
            }
            if file.chars().any(char::is_control) {
                return Err(ConfigError::validation(
                    "log-file",
                    "control characters are not allowed",
                ));
            }
        }
        if !(MINIMUM_LOG_SIZE..=MAXIMUM_LOG_SIZE).contains(&self.log_max_size()) {
            return Err(ConfigError::validation(
                "log-max-size",
                format!("expected {MINIMUM_LOG_SIZE}..{MAXIMUM_LOG_SIZE} bytes"),
            ));
        }
        if self.log_max_backups() > MAXIMUM_BACKUPS {
            return Err(ConfigError::validation(
                "log-max-backups",
                format!("at most {MAXIMUM_BACKUPS} files are allowed"),
            ));
        }
        Ok(())
    }
}

pub(crate) fn resolve_log_file(file: Option<&str>, dir: &Path) -> PathBuf {
    let path = Path::new(file.filter(|file| !file.is_empty()).unwrap_or("mihomo.log"));
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        dir.join(path)
    }
}

pub(crate) fn deserialize_log_file<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    match serde_yaml::Value::deserialize(deserializer)? {
        serde_yaml::Value::Null => Ok(None),
        serde_yaml::Value::String(value) => Ok(Some(value)),
        _ => Err(serde::de::Error::custom("log file requires a string")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_config_str, Config};

    #[test]
    fn default_and_configured_log_paths_resolve_against_run_directory() {
        let dir = Path::new("/etc/nikki/run");
        for yaml in ["{}", "log-file: ''", "log-file: null"] {
            let config = parse_config_str(yaml).unwrap();
            assert_eq!(config.resolved_log_file(dir), dir.join("mihomo.log"));
            assert_eq!(config.general.log_max_size(), 1_048_576);
            assert_eq!(config.general.log_max_backups(), 2);
        }
        for (file, expected) in [
            ("logs/core.log", "/etc/nikki/run/logs/core.log"),
            ("/var/log/core.log", "/var/log/core.log"),
        ] {
            let config = parse_config_str(&format!("log-file: {file}")).unwrap();
            assert_eq!(config.general.log_file.as_deref(), Some(file));
            assert_eq!(config.resolved_log_file(dir), PathBuf::from(expected));
        }
    }

    #[test]
    fn rotation_bounds_enforce_one_mib_and_bounded_backup_count() {
        for size in [65_536, 1_048_576] {
            for backups in [0, 32] {
                let config =
                    parse_config_str(&format!("log-max-size: {size}\nlog-max-backups: {backups}"))
                        .unwrap();
                assert_eq!(config.general.log_max_size(), size);
                assert_eq!(config.general.log_max_backups(), backups);
            }
        }
        for (yaml, expected) in [
            ("log-max-size: 0", "log-max-size"),
            ("log-max-size: 65535", "log-max-size"),
            ("log-max-size: 1048577", "log-max-size"),
            ("log-max-backups: 33", "log-max-backups"),
        ] {
            assert!(matches!(
                parse_config_str(yaml).unwrap_err(),
                ConfigError::Validation { path, .. } if path == expected
            ));
        }
    }

    #[test]
    fn log_file_validation_rejects_controls_and_overlong_paths_without_echoing() {
        for file in [
            "a".repeat(4097),
            "core\n.log".into(),
            "core\r.log".into(),
            "core\0.log".into(),
            "core\t.log".into(),
            "\u{1b}core.log".into(),
        ] {
            let mut config = Config::default();
            config.general.log_file = Some(file.clone());
            let error = config.validate().unwrap_err();
            assert!(matches!(
                error,
                ConfigError::Validation { ref path, .. } if path == "log-file"
            ));
            assert!(!error.to_string().contains(&file));
        }
        let mut config = Config::default();
        config.general.log_file = Some("a".repeat(4096));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn malformed_logging_fields_fail_without_echoing_values() {
        for yaml in [
            "log-file: 123",
            "log-file: true",
            "log-file: [private-log-sentinel]",
            "log-file: {private-log-sentinel: value}",
            "log-max-size: -1",
            "log-max-size: true",
            "log-max-backups: -1",
            "log-max-backups: true",
            "log-max-backups: private-log-sentinel",
        ] {
            let error = parse_config_str(yaml).unwrap_err();
            assert!(matches!(error, ConfigError::Yaml(_)));
            assert!(!error.to_string().contains("private-log-sentinel"));
        }
    }

    #[test]
    fn path_limit_counts_utf8_bytes_and_yaml_controls_are_redacted() {
        let mut config = Config::default();
        config.general.log_file = Some("界".repeat(1365));
        assert!(config.validate().is_ok());
        config.general.log_file = Some("界".repeat(1366));
        let error = config.validate().unwrap_err();
        assert!(matches!(error, ConfigError::Validation { ref path, .. } if path == "log-file"));
        assert!(!error.to_string().contains('界'));

        for control in ["\\n", "\\r", "\\t", "\\0", "\\e", "\\u0085"] {
            let error =
                parse_config_str(&format!("log-file: \"private-log-sentinel{control}.log\""))
                    .unwrap_err();
            assert!(
                matches!(error, ConfigError::Validation { ref path, .. } if path == "log-file")
            );
            assert!(!error.to_string().contains("private-log-sentinel"));
        }
    }

    #[test]
    fn null_rotation_options_use_defaults() {
        let config = parse_config_str("log-max-size: null\nlog-max-backups: null").unwrap();
        assert_eq!(config.general.log_max_size(), 1_048_576);
        assert_eq!(config.general.log_max_backups(), 2);
    }
}
