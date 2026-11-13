//! Neutral control-plane admission for a service-owned configuration reload.
//! The API observes completion; the app owns the accepted operation's lifetime.
use std::future::Future;
use std::pin::Pin;

use axum::body::Bytes;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use mihomo_config::LogLevel;
use mihomo_core::RoutingMode;
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::router::{error, RequestState};

/// Go-compatible request values. A nonempty payload takes precedence over the
/// path; the app validates configuration and resolves paths against its policy.
#[derive(Clone, Default)]
pub struct ConfigReloadRequest {
    pub payload: String,
    pub path: String,
    pub force: bool,
}

/// Validated live controls. The app atomically applies the entire request;
/// absent/null fields preserve their current values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigPatchRequest {
    pub mode: Option<RoutingMode>,
    pub log_level: Option<LogLevel>,
}

/// Fixed error classes never carry submitted YAML, paths or credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigReloadError {
    NotImplemented,
    InvalidConfig,
    InvalidPath,
    RequiresRestart,
    Busy,
    Stopped,
    PreparationFailed,
    CommitFailed,
    Stale,
    RetainedLimit,
    RecoveryRequired,
    Unavailable,
    CommittedButStopped,
}

pub type ConfigReloadReceipt =
    Pin<Box<dyn Future<Output = Result<(), ConfigReloadError>> + Send + 'static>>;

pub trait ConfigReloader: Send + Sync {
    /// Admit without blocking. Accepted work must belong to the app, not this
    /// future: dropping or timing out its receipt only abandons observation.
    fn reload(
        &self,
        request: ConfigReloadRequest,
    ) -> Result<ConfigReloadReceipt, ConfigReloadError>;

    /// Share the service-owned admission/observer contract with full reloads.
    /// Existing reload-only implementations remain explicitly unsupported.
    fn patch(
        &self,
        _request: ConfigPatchRequest,
    ) -> Result<ConfigReloadReceipt, ConfigReloadError> {
        Err(ConfigReloadError::NotImplemented)
    }
}

impl<'de> Deserialize<'de> for ConfigReloadRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = ConfigReloadRequest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("one configuration reload object or null")
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ConfigReloadRequest::default())
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut request = ConfigReloadRequest::default();
                while let Some(key) = map.next_key::<String>()? {
                    // encoding/json matches these string fields without case
                    // sensitivity. Unknown fields are skipped, duplicate values
                    // overwrite, and null leaves the previous string unchanged.
                    let field = if key.eq_ignore_ascii_case("path") {
                        Some(&mut request.path)
                    } else if key.eq_ignore_ascii_case("payload") {
                        Some(&mut request.payload)
                    } else {
                        None
                    };
                    if let Some(field) = field {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            *field = value;
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }
        deserializer.deserialize_any(Object)
    }
}

pub(crate) async fn reload(RequestState(state): RequestState, uri: Uri, bytes: Bytes) -> Response {
    let Some(reloader) = &state.config_reloader else {
        return error(StatusCode::NOT_IMPLEMENTED, "Not implemented");
    };
    // from_slice rejects trailing JSON/garbage even though Go's single Decode
    // may leave it unread. Existing body authentication and bounds run first.
    let Ok(mut request) = serde_json::from_slice::<ConfigReloadRequest>(&bytes) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    request.force = uri.query().is_some_and(|query| {
        form_urlencoded::parse(query.as_bytes())
            .find(|(name, _)| name == "force")
            .is_some_and(|(_, value)| value == "true")
    });
    let result = match reloader.reload(request) {
        Ok(receipt) => receipt.await,
        Err(error) => Err(error),
    };
    response(result)
}

pub(crate) fn response(result: Result<(), ConfigReloadError>) -> Response {
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => {
            let (status, message) = match failure {
                ConfigReloadError::NotImplemented => {
                    (StatusCode::NOT_IMPLEMENTED, "Not implemented")
                }
                ConfigReloadError::InvalidConfig => {
                    (StatusCode::BAD_REQUEST, "Configuration invalid")
                }
                ConfigReloadError::InvalidPath => {
                    (StatusCode::BAD_REQUEST, "Configuration path invalid")
                }
                ConfigReloadError::RequiresRestart => (
                    StatusCode::CONFLICT,
                    "Configuration changes require restart",
                ),
                ConfigReloadError::Busy => (StatusCode::CONFLICT, "Configuration reload busy"),
                ConfigReloadError::Stale => (StatusCode::CONFLICT, "Runtime generation changed"),
                ConfigReloadError::Stopped => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Configuration reload stopped",
                ),
                ConfigReloadError::PreparationFailed => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Configuration preparation failed",
                ),
                ConfigReloadError::CommitFailed => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Configuration activation failed",
                ),
                ConfigReloadError::RetainedLimit => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Retired generation capacity exceeded",
                ),
                ConfigReloadError::RecoveryRequired => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Configuration recovery required",
                ),
                ConfigReloadError::Unavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Configuration reload unavailable",
                ),
                ConfigReloadError::CommittedButStopped => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Configuration committed but service stopped",
                ),
            };
            error(status, message)
        }
    }
}
