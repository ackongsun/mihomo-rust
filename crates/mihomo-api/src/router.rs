use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{MatchedPath, Path, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use mihomo_core::{RoutingMode, SelectionError};
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json as value, Value};
use tokio::sync::OwnedSemaphorePermit;
use tower::ServiceExt;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::{auth, health, views, ApiState, BODY_LIMIT, RESPONSE_LIMIT, RULES_RESPONSE_LIMIT};

#[derive(Clone)]
pub(crate) struct HealthConnection(pub(crate) Arc<AtomicBool>);

pub(crate) fn router(state: ApiState) -> Router {
    let origins = &state.cors.allow_origins;
    let origin = if origins.iter().any(|origin| origin == "*") {
        AllowOrigin::any()
    } else {
        AllowOrigin::list(origins.iter().map(|origin| {
            origin
                .parse::<HeaderValue>()
                .expect("validated controller origin")
        }))
    };
    let cors = CorsLayer::new()
        .allow_origin(origin)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
        .allow_private_network(state.cors.allow_private_network)
        .max_age(Duration::from_secs(300));
    let app = Router::new()
        .route("/", get(|| async { json(value!({"hello":"mihomo"})) }))
        .route(
            "/version",
            get(|| async { json(value!({"meta":true,"version":concat!("v", env!("CARGO_PKG_VERSION"), "-rust")})) }),
        )
        .route("/proxies", get(proxies))
        .route("/proxies/", get(proxies))
        .route("/proxies/{name}", get(proxy).put(select).delete(unfix))
        .route("/proxies/{name}/delay", get(health::proxy_delay))
        .route("/group", get(groups))
        .route("/group/", get(groups))
        .route("/group/{name}", get(group))
        .route("/group/{name}/delay", get(health::group_delay))
        .route("/rules", get(rules))
        .route("/rules/", get(rules))
        .route(
            "/configs",
            get(configs).patch(patch_configs).put(unsupported),
        )
        .route(
            "/configs/",
            get(configs).patch(patch_configs).put(unsupported),
        )
        .route(
            "/providers/proxies",
            get(|| async { json(value!({"providers":{}})) }),
        )
        .route(
            "/providers/proxies/",
            get(|| async { json(value!({"providers":{}})) }),
        )
        .route(
            "/providers/rules",
            get(|| async { json(value!({"providers":{}})) }),
        )
        .route(
            "/providers/rules/",
            get(|| async { json(value!({"providers":{}})) }),
        )
        .route("/traffic", get(unsupported))
        .route("/memory", get(unsupported))
        .route("/logs", get(unsupported))
        .route("/connections", get(unsupported).delete(unsupported))
        .route("/connections/{id}", axum::routing::delete(unsupported))
        .route("/restart", axum::routing::post(unsupported))
        .route("/upgrade", axum::routing::post(unsupported))
        .route("/upgrade/ui", axum::routing::post(unsupported))
        .route("/storage/zashboard", get(unsupported).put(unsupported).delete(unsupported))
        .route("/configs/geo", axum::routing::post(unsupported))
        .route("/rules/disable", axum::routing::patch(unsupported))
        .fallback(|| async { error(StatusCode::NOT_FOUND, "Resource not found") })
        .method_not_allowed_fallback(|| async {
            error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")
        })
;
    let app = if state.ui.enabled() {
        app
    } else {
        app.route("/ui", get(unsupported))
            .route("/ui/", get(unsupported))
            .route("/ui/{*path}", get(unsupported))
    };
    let app = app
        .layer(middleware::from_fn_with_state(state.clone(), boundary))
        .with_state(state.clone())
        .merge(crate::ui::router(state.ui.clone()));
    let options = OrdinaryOptions {
        app: app.clone(),
        origins: state.cors.allow_origins.clone(),
    };
    app.layer(cors)
        .layer(middleware::from_fn_with_state(options, ordinary_options))
}

#[derive(Clone)]
struct OrdinaryOptions {
    app: Router,
    origins: Vec<String>,
}

async fn ordinary_options(
    State(state): State<OrdinaryOptions>,
    request: Request,
    next: Next,
) -> Response {
    // tower-http treats every OPTIONS as preflight. chi only does so when
    // Origin is present and the requested method is nonempty.
    let preflight = request.headers().contains_key(header::ORIGIN)
        && request
            .headers()
            .get(header::ACCESS_CONTROL_REQUEST_METHOD)
            .is_some_and(|method| !method.is_empty());
    if request.method() != Method::OPTIONS || preflight {
        return next.run(request).await;
    }
    let origin = request.headers().get(header::ORIGIN).cloned();
    let mut response = state.app.oneshot(request).await.expect("infallible router");
    // Only actual-response CORS headers are needed here; tower-http retains
    // responsibility for all preflight and other HTTP requests.
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = origin.filter(|origin| !origin.is_empty()) {
        let wildcard = state.origins.iter().any(|allowed| allowed == "*");
        if wildcard
            || state
                .origins
                .iter()
                .any(|allowed| allowed.as_bytes().eq_ignore_ascii_case(origin.as_bytes()))
        {
            response.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                if wildcard {
                    HeaderValue::from_static("*")
                } else {
                    origin
                },
            );
        }
    }
    response
}

struct OutputOwner {
    bytes: Bytes,
    _permit: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for OutputOwner {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

async fn boundary(State(state): State<ApiState>, request: Request, next: Next) -> Response {
    // Go resolves unmatched methods before entering route authentication.
    if request.method() == Method::OPTIONS {
        return if request.extensions().get::<MatchedPath>().is_some() {
            close(error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed"))
        } else {
            close(error(StatusCode::NOT_FOUND, "Resource not found"))
        };
    }
    if !auth::authorized(request.headers(), request.uri(), &state.secret) {
        return close(error(StatusCode::UNAUTHORIZED, "Unauthorized"));
    }
    // Reserve the maximum response before view construction/serialization.
    // The conservative slot remains attached to the transmitted Bytes owner,
    // so Hyper cannot release it merely by polling the final body frame early.
    let response_limit = if request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| matches!(path.as_str(), "/rules" | "/rules/"))
    {
        RULES_RESPONSE_LIMIT
    } else {
        RESPONSE_LIMIT
    };
    let Ok(permit) = state
        .output_budget
        .clone()
        .try_acquire_many_owned(response_limit as u32)
    else {
        return close(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Controller output capacity exceeded",
        ));
    };
    let health = request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| {
            matches!(
                path.as_str(),
                "/proxies/{name}/delay" | "/group/{name}/delay"
            )
        });
    if health {
        if let Some(connection) = request.extensions().get::<HealthConnection>() {
            connection.0.store(true, Ordering::Release);
        }
    }
    let operation = async {
        let (parts, body) = request.into_parts();
        let bytes =
            match tokio::time::timeout(Duration::from_secs(5), to_bytes(body, BODY_LIMIT)).await {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(error)) => {
                    let limited = std::error::Error::source(&error)
                        .is_some_and(|source| source.is::<http_body_util::LengthLimitError>());
                    return close(if limited {
                        self::error(StatusCode::PAYLOAD_TOO_LARGE, "Body too large")
                    } else {
                        self::error(StatusCode::BAD_REQUEST, "Body invalid")
                    });
                }
                Err(_) => return close(error(StatusCode::REQUEST_TIMEOUT, "Timeout")),
            };
        next.run(Request::from_parts(parts, Body::from(bytes)))
            .await
    };
    let response =
        match tokio::time::timeout(Duration::from_secs(if health { 31 } else { 5 }), operation)
            .await
        {
            Ok(response) => response,
            Err(_) => close(error(StatusCode::REQUEST_TIMEOUT, "Timeout")),
        };
    let (parts, body) = response.into_parts();
    match to_bytes(body, response_limit).await {
        Ok(bytes) => Response::from_parts(
            parts,
            Body::from(Bytes::from_owner(OutputOwner {
                bytes,
                _permit: permit,
            })),
        ),
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Controller response capacity exceeded",
        ),
    }
}

fn close(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

struct LimitedWriter {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for LimitedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::Error::other("controller response capacity exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn json(value: Value) -> Response {
    json_serialized(&value, RESPONSE_LIMIT)
}

fn json_serialized(value: &impl Serialize, limit: usize) -> Response {
    let mut writer = LimitedWriter {
        bytes: Vec::with_capacity(4096),
        limit,
    };
    let (status, bytes) = if serde_json::to_writer(&mut writer, value).is_ok() {
        (StatusCode::OK, writer.bytes)
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            b"{\"message\":\"Controller response capacity exceeded\"}".to_vec(),
        )
    };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .expect("fixed controller response headers")
}

pub(crate) fn error(status: StatusCode, message: &str) -> Response {
    let mut response = json(value!({"message":message}));
    *response.status_mut() = status;
    response
}

async fn unsupported() -> Response {
    error(StatusCode::NOT_IMPLEMENTED, "Not implemented")
}

async fn proxies(State(state): State<ApiState>) -> Response {
    json_serialized(&views::Inventory(&state), RESPONSE_LIMIT)
}

async fn proxy(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    match views::Proxy::new(&state, &name) {
        Some(proxy) => json_serialized(&proxy, RESPONSE_LIMIT),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn groups(State(state): State<ApiState>) -> Response {
    json_serialized(&views::Groups(&state), RESPONSE_LIMIT)
}

async fn group(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    match views::Proxy::new(&state, &name).filter(views::Proxy::is_group) {
        Some(proxy) => json_serialized(&proxy, RESPONSE_LIMIT),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    name: String,
}

async fn select(State(state): State<ApiState>, Path(name): Path<String>, bytes: Bytes) -> Response {
    if state.snapshot.proxy_info(&name).is_none() {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    }
    let Ok(selection) = serde_json::from_slice::<Selection>(&bytes) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    match state.snapshot.try_select_group(&name, &selection.name) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(SelectionError::UnknownGroup) => error(StatusCode::NOT_FOUND, "Resource not found"),
        Err(SelectionError::NotSelector) => error(StatusCode::BAD_REQUEST, "Must be a Selector"),
        Err(SelectionError::UnknownMember) => error(
            StatusCode::BAD_REQUEST,
            "Selector update error: proxy not exist",
        ),
    }
}

async fn unfix(State(state): State<ApiState>, Path(name): Path<String>) -> Response {
    if state.snapshot.proxy_info(&name).is_none() {
        error(StatusCode::NOT_FOUND, "Resource not found")
    } else {
        // Only automatic groups have a fixed override in Go. This runtime
        // currently supports manual selectors and leaves, neither removable.
        error(StatusCode::BAD_REQUEST, "Body invalid")
    }
}

async fn configs(State(state): State<ApiState>) -> Response {
    let mut value =
        serde_json::to_value(state.config.as_ref()).expect("public config fields serialize");
    value["mode"] = value!(match state.snapshot.mode() {
        RoutingMode::Rule => "rule",
        RoutingMode::Direct => "direct",
        RoutingMode::Global => "global",
    });
    json(value)
}

struct Patch(BTreeMap<String, Value>);
impl<'de> Deserialize<'de> for Patch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Patch;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("one configuration object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Patch, M::Error> {
                let mut result = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    if result.insert(key, value).is_some() {
                        return Err(M::Error::custom("duplicate configuration field"));
                    }
                }
                Ok(Patch(result))
            }
        }
        deserializer.deserialize_map(Object)
    }
}

async fn patch_configs(State(state): State<ApiState>, bytes: Bytes) -> Response {
    let Ok(Patch(values)) = serde_json::from_slice::<Patch>(&bytes) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    if values.keys().any(|key| key != "mode") {
        return error(
            StatusCode::NOT_IMPLEMENTED,
            "Configuration field is not implemented",
        );
    }
    if let Some(value) = values.get("mode").filter(|value| !value.is_null()) {
        let mode = match value.as_str().map(str::to_ascii_lowercase).as_deref() {
            Some("rule") => RoutingMode::Rule,
            Some("direct") => RoutingMode::Direct,
            Some("global") => RoutingMode::Global,
            _ => return error(StatusCode::BAD_REQUEST, "Body invalid"),
        };
        state.snapshot.set_mode(mode);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn rules(State(state): State<ApiState>) -> Response {
    json_serialized(&views::Rules(state.snapshot.rules()), RULES_RESPONSE_LIMIT)
}
