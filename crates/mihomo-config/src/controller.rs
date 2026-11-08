use std::{fmt, net::SocketAddr};

use serde::{Deserialize, Deserializer};

use crate::{ConfigError, UiOptions};

#[derive(Clone, Default, PartialEq)]
pub struct Secret(String);

impl Secret {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match serde_yaml::Value::deserialize(deserializer)? {
            serde_yaml::Value::String(value)
                if value.len() <= 1024 && !value.chars().any(char::is_control) =>
            {
                Ok(Self(value))
            }
            _ => Err(serde::de::Error::custom("invalid controller secret")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct ControllerCors {
    pub allow_origins: Vec<String>,
    pub allow_private_network: bool,
}

impl Default for ControllerCors {
    fn default() -> Self {
        Self {
            allow_origins: vec!["*".into()],
            allow_private_network: true,
        }
    }
}

impl ControllerCors {
    pub fn validate(&self) -> Result<(), ConfigError> {
        let valid = self.allow_origins.len() <= 16
            && self.allow_origins.iter().all(|origin| {
                if origin == "*" {
                    return self.allow_origins.len() == 1;
                }
                if origin == "null" {
                    return true;
                }
                origin.len() <= 1024
                    && origin.is_ascii()
                    && !origin.bytes().any(|b| b <= b' ' || b == 127)
                    && url::Url::parse(origin).is_ok_and(|url| {
                        matches!(url.scheme(), "http" | "https")
                            && url.host_str().is_some()
                            && url.username().is_empty()
                            && url.password().is_none()
                            && url.query().is_none()
                            && url.fragment().is_none()
                            && url.path() == "/"
                            && !origin.ends_with('/')
                    })
            });
        if valid {
            Ok(())
        } else {
            Err(ConfigError::validation(
                "external-controller-cors",
                "expected at most sixteen HTTP origins, null, or a single wildcard",
            ))
        }
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct Controller {
    pub address: Option<SocketAddr>,
    pub secret: Secret,
    pub cors: ControllerCors,
    pub ui: UiOptions,
}

impl fmt::Debug for Controller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Controller")
            .field("address", &self.address)
            .field("authentication_configured", &!self.secret.is_empty())
            .field("cors", &self.cors)
            .field("ui", &self.ui)
            .finish()
    }
}

impl Controller {
    pub(crate) fn parse_address(value: Option<&str>) -> Result<Option<SocketAddr>, ConfigError> {
        let Some(value) = value.filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        let endpoint = if value.starts_with(':') && value.matches(':').count() == 1 {
            format!("[::]{value}")
        } else {
            value.to_owned()
        };
        endpoint.parse().map(Some).map_err(|_| {
            ConfigError::validation(
                "external-controller",
                "expected a literal IP address and port",
            )
        })
    }
}
