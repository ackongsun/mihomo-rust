use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer};

use crate::ConfigError;

const MAXIMUM_FILE_BYTES: usize = 4096;
const MINIMUM_LOG_SIZE: u64 = 64 * 1024;
const MAXIMUM_LOG_SIZE: u64 = 1024 * 1024;
const MAXIMUM_BACKUPS: usize = 32;

/// Validated file logging threshold, shared with live controller updates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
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

/// File logging options, grouped under the YAML `log` section.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct LogConfig {
    #[serde(deserialize_with = "deserialize_optional_string")]
    pub log_level: Option<String>,
    /// Relative paths are resolved against the run directory.
    #[serde(deserialize_with = "deserialize_optional_string")]
    pub log_file: Option<String>,
    /// Bytes per file: 64 KiB..=1 MiB; defaults to 1 MiB.
    pub log_max_size: Option<u64>,
    /// Backups retained: 0..=32; defaults to two.
    pub log_max_backups: Option<usize>,
}

pub(crate) fn deserialize_log<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<LogConfig, D::Error> {
    match serde_yaml::Value::deserialize(deserializer)? {
        serde_yaml::Value::Null => Ok(LogConfig::default()),
        value @ serde_yaml::Value::Mapping(_) => serde_yaml::from_value(value)
            .map_err(|_| serde::de::Error::custom("invalid log option types")),
        _ => Err(serde::de::Error::custom("log requires a mapping")),
    }
}

impl LogConfig {
    /// Maximum bytes per file, defaulting to 1 MiB.
    pub fn log_max_size(&self) -> u64 {
        self.log_max_size.unwrap_or(MAXIMUM_LOG_SIZE)
    }

    /// Rotated files retained beside the active log, defaulting to two.
    pub fn log_max_backups(&self) -> usize {
        self.log_max_backups.unwrap_or(2)
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self
            .log_level
            .as_deref()
            .is_some_and(|level| LogLevel::parse(level).is_none())
        {
            return Err(ConfigError::validation(
                "log.log-level",
                "expected debug, info, warning, error or silent",
            ));
        }
        if let Some(file) = &self.log_file {
            if file.len() > MAXIMUM_FILE_BYTES {
                return Err(ConfigError::validation(
                    "log.log-file",
                    format!("at most {MAXIMUM_FILE_BYTES} bytes are allowed"),
                ));
            }
            if file.chars().any(char::is_control) {
                return Err(ConfigError::validation(
                    "log.log-file",
                    "control characters are not allowed",
                ));
            }
        }
        if !(MINIMUM_LOG_SIZE..=MAXIMUM_LOG_SIZE).contains(&self.log_max_size()) {
            return Err(ConfigError::validation(
                "log.log-max-size",
                format!("expected {MINIMUM_LOG_SIZE}..{MAXIMUM_LOG_SIZE} bytes"),
            ));
        }
        if self.log_max_backups() > MAXIMUM_BACKUPS {
            return Err(ConfigError::validation(
                "log.log-max-backups",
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

pub(crate) fn deserialize_optional_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    match serde_yaml::Value::deserialize(deserializer)? {
        serde_yaml::Value::Null => Ok(None),
        serde_yaml::Value::String(value) => Ok(Some(value)),
        _ => Err(serde::de::Error::custom("log option requires a string")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_config_str, Config};

    #[test]
    fn typed_log_levels_use_only_the_five_canonical_lowercase_names() {
        for (name, level) in [
            ("debug", LogLevel::Debug),
            ("info", LogLevel::Info),
            ("warning", LogLevel::Warning),
            ("error", LogLevel::Error),
            ("silent", LogLevel::Silent),
        ] {
            assert_eq!(LogLevel::parse(name), Some(level));
            assert_eq!(level.as_str(), name);
            assert!(parse_config_str(&format!("log-level: {name}")).is_ok());
        }
        for name in [
            "", "Debug", "INFO", "warn", "off", " info", "info ", "info\n",
        ] {
            assert_eq!(LogLevel::parse(name), None);
            let mut config = Config::default();
            config.log.log_level = Some(name.into());
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn nested_log_and_legacy_fields_normalize_to_one_config() {
        let legacy =
            "log-level: warning\nlog-file: logs/core.log\nlog-max-size: 65536\nlog-max-backups: 0";
        let nested = format!("log:\n  {}", legacy.replace('\n', "\n  "));
        let config = parse_config_str(&nested).unwrap();
        assert_eq!(config.log, parse_config_str(legacy).unwrap().log);
        assert_eq!(config.log.log_level.as_deref(), Some("warning"));
        assert_eq!(config.log.log_max_size(), 65536);
        assert_eq!(config.log.log_max_backups(), 0);
        assert_eq!(
            config.resolved_log_file(Path::new("/run")),
            Path::new("/run/logs/core.log")
        );
        for yaml in [
            "{}",
            "log: {}",
            "log: null",
            "log: {log-file: null, log-level: null, log-max-size: null, log-max-backups: null}",
        ] {
            assert_eq!(parse_config_str(yaml).unwrap().log, LogConfig::default());
        }
    }

    #[test]
    fn nested_non_null_fields_override_legacy_per_field() {
        let config = parse_config_str("log-file: old.log\nlog-level: debug\nlog-max-size: 65536\nlog-max-backups: 1\nlog: {log-file: new.log, log-level: null, log-max-size: 1048576, log-max-backups: 0}").unwrap();
        assert_eq!(config.log.log_file.as_deref(), Some("new.log"));
        assert_eq!(config.log.log_level.as_deref(), Some("debug"));
        assert_eq!(config.log.log_max_size(), 1048576);
        assert_eq!(config.log.log_max_backups(), 0);
        let config = parse_config_str("log-file: old.log\nlog: {log-file: ''}").unwrap();
        assert_eq!(
            config.resolved_log_file(Path::new("/run")),
            Path::new("/run/mihomo.log")
        );
    }

    #[test]
    fn nested_log_rejects_bad_types_unknown_keys_and_duplicates_without_echo() {
        for yaml in [
            "log: []",
            "log: [private-log-sentinel]",
            "log: true",
            "log: private-log-sentinel",
            "log: {unknown: private-log-sentinel}",
            "log: {log-file: 123}",
            "log: {log-level: true}",
            "log: {log-level: 123}",
            "log: {log-max-size: -1}",
            "log: {log-max-backups: true}",
            "log: {log-file: first.log, log-file: private-log-sentinel}",
            "log: {}\nlog: {log-file: private-log-sentinel}",
        ] {
            let error = parse_config_str(yaml).unwrap_err();
            assert!(matches!(error, ConfigError::Yaml(_)), "{yaml}");
            assert!(!error.to_string().contains("private-log-sentinel"));
        }
    }

    #[test]
    fn nested_log_validates_effective_values_with_nested_error_paths() {
        for (fields, path) in [
            ("log-level: private-log-sentinel", "log.log-level"),
            ("log-file: \"private-log-sentinel\\n.log\"", "log.log-file"),
            ("log-max-size: 65535", "log.log-max-size"),
            ("log-max-size: 1048577", "log.log-max-size"),
            ("log-max-backups: 33", "log.log-max-backups"),
        ] {
            let error = parse_config_str(&format!("log: {{{fields}}}")).unwrap_err();
            assert!(
                matches!(&error, ConfigError::Validation { path: actual, .. } if actual == path)
            );
            assert!(!error.to_string().contains("private-log-sentinel"));
        }
    }

    #[test]
    fn default_and_configured_log_paths_resolve_against_run_directory() {
        let dir = Path::new("/etc/nikki/run");
        for yaml in ["{}", "log-file: ''", "log-file: null"] {
            let config = parse_config_str(yaml).unwrap();
            assert_eq!(config.resolved_log_file(dir), dir.join("mihomo.log"));
            assert_eq!(config.log.log_max_size(), 1_048_576);
            assert_eq!(config.log.log_max_backups(), 2);
        }
        for (file, expected) in [
            ("logs/core.log", "/etc/nikki/run/logs/core.log"),
            ("/var/log/core.log", "/var/log/core.log"),
        ] {
            let config = parse_config_str(&format!("log-file: {file}")).unwrap();
            assert_eq!(config.log.log_file.as_deref(), Some(file));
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
                assert_eq!(config.log.log_max_size(), size);
                assert_eq!(config.log.log_max_backups(), backups);
            }
        }
        for (yaml, expected) in [
            ("log-max-size: 0", "log.log-max-size"),
            ("log-max-size: 65535", "log.log-max-size"),
            ("log-max-size: 1048577", "log.log-max-size"),
            ("log-max-backups: 33", "log.log-max-backups"),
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
            config.log.log_file = Some(file.clone());
            let error = config.validate().unwrap_err();
            assert!(matches!(
                error,
                ConfigError::Validation { ref path, .. } if path == "log.log-file"
            ));
            assert!(!error.to_string().contains(&file));
        }
        let mut config = Config::default();
        config.log.log_file = Some("a".repeat(4096));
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
        config.log.log_file = Some("界".repeat(1365));
        assert!(config.validate().is_ok());
        config.log.log_file = Some("界".repeat(1366));
        let error = config.validate().unwrap_err();
        assert!(
            matches!(error, ConfigError::Validation { ref path, .. } if path == "log.log-file")
        );
        assert!(!error.to_string().contains('界'));

        for control in ["\\n", "\\r", "\\t", "\\0", "\\e", "\\u0085"] {
            let error =
                parse_config_str(&format!("log-file: \"private-log-sentinel{control}.log\""))
                    .unwrap_err();
            assert!(
                matches!(error, ConfigError::Validation { ref path, .. } if path == "log.log-file")
            );
            assert!(!error.to_string().contains("private-log-sentinel"));
        }
    }

    #[test]
    fn null_rotation_options_use_defaults() {
        let config = parse_config_str("log-max-size: null\nlog-max-backups: null").unwrap();
        assert_eq!(config.log.log_max_size(), 1_048_576);
        assert_eq!(config.log.log_max_backups(), 2);
    }
}
