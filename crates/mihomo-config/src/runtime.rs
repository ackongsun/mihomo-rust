use serde::{Deserialize, Deserializer, Serialize};

use crate::ConfigError;

/// Bounded data-plane and automatic-group resource budgets.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct RuntimeOptions {
    pub tcp_max_connections: usize,
    pub udp_max_connections: usize,
    pub health_check_concurrency: usize,
    /// Seconds; absent preserves each group's configured interval.
    pub health_check_interval: Option<u64>,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            tcp_max_connections: 256,
            udp_max_connections: 64,
            health_check_concurrency: 8,
            health_check_interval: None,
        }
    }
}

pub(crate) fn deserialize_runtime<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<RuntimeOptions, D::Error> {
    match serde_yaml::Value::deserialize(deserializer)? {
        serde_yaml::Value::Null => Ok(RuntimeOptions::default()),
        value @ serde_yaml::Value::Mapping(_) => serde_yaml::from_value(value)
            .map_err(|_| serde::de::Error::custom("invalid runtime option types")),
        _ => Err(serde::de::Error::custom("runtime requires a mapping")),
    }
}

impl RuntimeOptions {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        for (key, value, maximum) in [
            ("tcp-max-connections", self.tcp_max_connections, 256),
            ("udp-max-connections", self.udp_max_connections, 64),
            ("health-check-concurrency", self.health_check_concurrency, 8),
        ] {
            if !(1..=maximum).contains(&value) {
                return Err(ConfigError::validation(
                    format!("runtime.{key}"),
                    format!("expected 1..={maximum}"),
                ));
            }
        }
        if self
            .health_check_interval
            .is_some_and(|value| !(30..=86400).contains(&value))
        {
            return Err(ConfigError::validation(
                "runtime.health-check-interval",
                "expected 30..=86400 seconds",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_config_str;

    #[test]
    fn defaults_and_custom_budgets() {
        for yaml in ["{}", "runtime: {}", "runtime: null"] {
            assert_eq!(
                parse_config_str(yaml).unwrap().runtime,
                RuntimeOptions::default()
            );
        }
        let config = parse_config_str("runtime: {tcp-max-connections: 128, udp-max-connections: 48, health-check-concurrency: 4, health-check-interval: 300}").unwrap();
        assert_eq!(config.runtime.tcp_max_connections, 128);
        assert_eq!(config.runtime.udp_max_connections, 48);
        assert_eq!(config.runtime.health_check_concurrency, 4);
        assert_eq!(config.runtime.health_check_interval, Some(300));
    }

    #[test]
    fn budgets_reject_zero_excess_and_bad_types_without_echo() {
        for (key, maximum) in [
            ("tcp-max-connections", 256),
            ("udp-max-connections", 64),
            ("health-check-concurrency", 8),
        ] {
            for value in [0, maximum + 1] {
                let error = parse_config_str(&format!("runtime: {{{key}: {value}}}")).unwrap_err();
                assert!(
                    matches!(error, ConfigError::Validation { path, .. } if path == format!("runtime.{key}"))
                );
            }
        }
        for interval in [0, 29, 86401] {
            assert!(
                parse_config_str(&format!("runtime: {{health-check-interval: {interval}}}"))
                    .is_err()
            );
        }
        for yaml in [
            "runtime: []",
            "runtime: private-runtime-sentinel",
            "runtime: {unknown: private-runtime-sentinel}",
            "runtime: {tcp-max-connections: -1}",
            "runtime: {udp-max-connections: true}",
            "runtime: {health-check-concurrency: null}",
            "runtime: {health-check-interval: private-runtime-sentinel}",
        ] {
            let error = parse_config_str(yaml).unwrap_err();
            assert!(!error.to_string().contains("private-runtime-sentinel"));
        }
    }
}
