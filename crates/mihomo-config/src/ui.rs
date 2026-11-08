use std::fmt;
use std::path::{Component, Path};

use serde::{Deserialize, Deserializer};

use crate::{parse::MAXIMUM_CONFIG_BYTES, ConfigError};

/// Configuration metadata only; resource preparation owns filesystem checks.
#[derive(Clone, Default, PartialEq)]
pub struct UiOptions {
    pub path: String,
    pub name: String,
    pub url: String,
}

impl UiOptions {
    /// A URL alone does not activate Go's UI updater or serving route.
    pub fn is_inert(&self) -> bool {
        self.path.is_empty() && self.name.is_empty()
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let length = self
            .path
            .len()
            .checked_add(self.name.len())
            .and_then(|length| length.checked_add(self.url.len()));
        if length.is_none_or(|length| length > MAXIMUM_CONFIG_BYTES) {
            return Err(ConfigError::validation(
                "external-ui",
                "UI configuration exceeds the 4 MiB size limit",
            ));
        }
        if !self.name.is_empty() && !is_local(&self.name) {
            return Err(ConfigError::validation(
                "external-ui-name",
                "expected a local relative path",
            ));
        }
        // Absolute containment needs the actual run directory at preparation.
        if !self.path.is_empty() && !Path::new(&self.path).is_absolute() && !is_local(&self.path) {
            return Err(ConfigError::validation(
                "external-ui",
                "relative path must remain inside the run directory",
            ));
        }
        // The URL remains raw: preparation decides whether it is ever used.
        Ok(())
    }
}

impl fmt::Debug for UiOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UiOptions")
            .field("path_configured", &!self.path.is_empty())
            .field("name_configured", &!self.name.is_empty())
            .field("url_configured", &!self.url.is_empty())
            .finish()
    }
}

fn is_local(value: &str) -> bool {
    let mut depth = 0usize;
    for component in Path::new(value).components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => return false,
        }
    }
    !value.is_empty()
}

pub(crate) fn deserialize_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    match serde_yaml::Value::deserialize(deserializer)? {
        serde_yaml::Value::String(value) => Ok(value),
        _ => Err(serde::de::Error::custom("invalid UI option type")),
    }
}
