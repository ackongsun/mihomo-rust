use std::path::PathBuf;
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
    Yaml(#[from] serde_yaml::Error),

    #[error("invalid value at {path}: {reason}")]
    Validation { path: String, reason: String },

    #[error("{0}")]
    Unsupported(String),
}

impl ConfigError {
    pub fn validation(path: impl Into<String>, reason: impl Into<String>) -> Self {
        ConfigError::Validation {
            path: path.into(),
            reason: reason.into(),
        }
    }
}
