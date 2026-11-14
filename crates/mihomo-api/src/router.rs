use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{FromRequestParts, MatchedPath, Path, Request, State};
use axum::http::{header, request::Parts, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use mihomo_config::LogLevel;
use mihomo_core::{RoutingMode, RuleProviderInfo, SelectionError};
use serde::de::{Error as _, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json as value, Value};
use tokio::sync::OwnedSemaphorePermit;
use tower::ServiceExt;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::{
    auth, health, views, ApiSource, ApiState, BODY_LIMIT, RESPONSE_LIMIT, RULES_RESPONSE_LIMIT,
};

#[derive(Clone)]
pub(crate) struct HealthConnection(pub(crate) Arc<AtomicBool>);

pub(crate) fn router(state: ApiState) -> Router {
    router_with_source(ApiSource::Static(state))
}

pub(crate) struct RequestState(pub(crate) ApiState);

impl<S: Send + Sync> FromRequestParts<S> for RequestState {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<ApiState>()
            .cloned()
            .map(Self)
            .ok_or_else(|| {
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Runtime generation unavailable",
                )
            })
    }
}

async fn pin_request(
    State(source): State<ApiSource>,
    mut request: Request,
    next: Next,
) -> Response {
    match source.request_state() {
        Ok(state) => {
            request.extensions_mut().insert(state);
            next.run(request).await
        }
        Err(_) => close(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Runtime generation unavailable",
        )),
    }
}

pub(crate) fn router_with_source(source: ApiSource) -> Router {
    let cors_config = source.cors();
    let ui = source.ui();
    let origins = &cors_config.allow_origins;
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
        .allow_private_network(cors_config.allow_private_network)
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
        .route("/proxies/{name}/delay", get(proxy_delay))
        .route("/group", get(groups))
        .route("/group/", get(groups))
        .route("/group/{name}", get(group))
        .route("/group/{name}/delay", get(group_delay))
        .route("/rules", get(rules))
        .route("/rules/", get(rules))
        .route(
            "/configs",
            get(configs).patch(patch_configs).put(crate::config_reload::reload),
        )
        .route(
            "/configs/",
            get(configs).patch(patch_configs).put(crate::config_reload::reload),
        )
        .route(
            "/providers/proxies",
            get(|| async { json(value!({"providers":{}})) }),
        )
        .route(
            "/providers/proxies/",
            get(|| async { json(value!({"providers":{}})) }),
        )
        .route("/providers/rules", get(rule_providers))
        .route("/providers/rules/", get(rule_providers))
        .route("/providers/rules/{name}", axum::routing::put(update_rule_provider))
        .route("/providers/rules/{name}/", axum::routing::put(update_rule_provider))
        .route("/traffic", get(crate::streaming::traffic))
        .route("/memory", get(crate::streaming::memory))
        .route("/logs", get(logs))
        .route("/connections", get(crate::connections::snapshot).delete(crate::connections::close_all))
        .route("/connections/", get(crate::connections::snapshot).delete(crate::connections::close_all))
        .route("/connections/{id}", axum::routing::delete(crate::connections::close_one))
        .route("/connections/{id}/", axum::routing::delete(crate::connections::close_one))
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
    let app = if ui.enabled() {
        app
    } else {
        app.route("/ui", get(unsupported))
            .route("/ui/", get(unsupported))
            .route("/ui/{*path}", get(unsupported))
    };
    let app = app
        .layer(middleware::from_fn(boundary))
        .merge(crate::ui::router(ui));
    let options = OrdinaryOptions {
        app: app.clone(),
        origins: cors_config.allow_origins.clone(),
    };
    app.layer(cors)
        .layer(middleware::from_fn_with_state(options, ordinary_options))
        .layer(middleware::from_fn_with_state(source, pin_request))
}

async fn proxy_delay(
    RequestState(state): RequestState,
    path: Path<String>,
    request: Request,
) -> Response {
    health::proxy_delay(State(state), path, request).await
}

async fn group_delay(
    RequestState(state): RequestState,
    path: Path<String>,
    request: Request,
) -> Response {
    health::group_delay(State(state), path, request).await
}

async fn logs(RequestState(state): RequestState, request: Request) -> Response {
    crate::logs::subscribe(State(state), request).await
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
    _permit: Arc<OwnedSemaphorePermit>,
}
impl AsRef<[u8]> for OutputOwner {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

async fn boundary(RequestState(state): RequestState, mut request: Request, next: Next) -> Response {
    // Go resolves unmatched methods before entering route authentication.
    if request.method() == Method::OPTIONS {
        return if request.extensions().get::<MatchedPath>().is_some() {
            close(error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed"))
        } else {
            close(error(StatusCode::NOT_FOUND, "Resource not found"))
        };
    }
    // axum automatically maps HEAD to GET; Go's routes do not. A HEAD must
    // neither start a stream nor construct an under-reserved snapshot.
    if request.method() == Method::HEAD
        && request
            .extensions()
            .get::<MatchedPath>()
            .is_some_and(|path| {
                matches!(
                    path.as_str(),
                    "/connections" | "/connections/" | "/traffic" | "/memory" | "/logs"
                )
            })
    {
        return close(error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed"));
    }
    if !auth::authorized(request.headers(), request.uri(), &state.secret) {
        return close(error(StatusCode::UNAUTHORIZED, "Unauthorized"));
    }
    // Reserve the maximum response before view construction/serialization.
    // The conservative slot remains attached to the transmitted Bytes owner,
    // so Hyper cannot release it merely by polling the final body frame early.
    let response_limit = match request
        .extensions()
        .get::<MatchedPath>()
        .map(|path| path.as_str())
    {
        Some("/rules" | "/rules/") => RULES_RESPONSE_LIMIT,
        Some("/proxies/{name}/delay") => crate::health::PROXY_DELAY_RESPONSE_LIMIT,
        _ => RESPONSE_LIMIT,
    };
    // A connections view retains a bounded copy of live metadata while the
    // bounded serializer constructs its output. Charge both under the same
    // global budget; never build an uncharged JSON Value tree.
    let stream_reservation = crate::streaming::reservation(&request);
    let reservation = if let Some(reservation) = stream_reservation {
        reservation
    } else if request.method() == Method::GET
        && request
            .extensions()
            .get::<MatchedPath>()
            .is_some_and(|path| matches!(path.as_str(), "/connections" | "/connections/"))
    {
        2 * response_limit
    } else {
        response_limit
    };
    // Leave a control-response slot while a persistent snapshot subscriber
    // holds its reservation. Borrow the headroom atomically, then release it.
    let headroom = if stream_reservation == Some(crate::streaming::CONNECTIONS_RESERVATION) {
        RESPONSE_LIMIT
    } else {
        0
    };
    let Ok(mut permit) = state
        .output_budget
        .clone()
        .try_acquire_many_owned((reservation + headroom) as u32)
    else {
        return close(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Controller output capacity exceeded",
        ));
    };
    if headroom != 0 {
        drop(
            permit
                .split(headroom)
                .expect("reserved controller headroom"),
        );
    }
    let permit = Arc::new(permit);
    if stream_reservation.is_some() {
        request
            .extensions_mut()
            .insert(crate::streaming::StreamPermit {
                _permit: permit.clone(),
            });
    }
    let health = request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| {
            matches!(
                path.as_str(),
                "/proxies/{name}/delay" | "/group/{name}/delay"
            )
        });
    let provider_update = request.method() == Method::PUT
        && request
            .extensions()
            .get::<MatchedPath>()
            .is_some_and(|path| {
                matches!(
                    path.as_str(),
                    "/providers/rules/{name}" | "/providers/rules/{name}/"
                )
            });
    let config_reload = (request.method() == Method::PUT || request.method() == Method::PATCH)
        && request
            .extensions()
            .get::<MatchedPath>()
            .is_some_and(|path| matches!(path.as_str(), "/configs" | "/configs/"));
    let long_operation = health || provider_update || config_reload;
    if long_operation {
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
    let response = match tokio::time::timeout(
        Duration::from_secs(if long_operation { 31 } else { 5 }),
        operation,
    )
    .await
    {
        Ok(response) => response,
        Err(_) => close(error(StatusCode::REQUEST_TIMEOUT, "Timeout")),
    };
    // Only our authenticated, budget-owning handlers set this marker. Hyper
    // polls their bounded frames directly rather than collecting an endless body.
    if response
        .extensions()
        .get::<crate::streaming::StreamingResponse>()
        .is_some()
    {
        return response;
    }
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

pub(crate) fn json_serialized(value: &impl Serialize, limit: usize) -> Response {
    let (status, bytes) = match serialized_json(value, limit) {
        Ok(bytes) => (StatusCode::OK, bytes),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            b"{\"message\":\"Controller response capacity exceeded\"}".to_vec(),
        ),
    };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .expect("fixed controller response headers")
}

pub(crate) fn serialized_json(value: &impl Serialize, limit: usize) -> io::Result<Vec<u8>> {
    let mut writer = LimitedWriter {
        bytes: Vec::with_capacity(4096.min(limit)),
        limit,
    };
    serde_json::to_writer(&mut writer, value)
        .map_err(|_| io::Error::other("controller response capacity exceeded"))?;
    Ok(writer.bytes)
}

pub(crate) fn error(status: StatusCode, message: &str) -> Response {
    let mut response = json(value!({"message":message}));
    *response.status_mut() = status;
    response
}

async fn unsupported() -> Response {
    error(StatusCode::NOT_IMPLEMENTED, "Not implemented")
}

async fn proxies(RequestState(state): RequestState) -> Response {
    json_serialized(&views::Inventory(&state), RESPONSE_LIMIT)
}

async fn proxy(RequestState(state): RequestState, Path(name): Path<String>) -> Response {
    match views::Proxy::new(&state, &name) {
        Some(proxy) => json_serialized(&proxy, RESPONSE_LIMIT),
        None => error(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn groups(RequestState(state): RequestState) -> Response {
    json_serialized(&views::Groups(&state), RESPONSE_LIMIT)
}

async fn group(RequestState(state): RequestState, Path(name): Path<String>) -> Response {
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

async fn select(
    RequestState(state): RequestState,
    Path(name): Path<String>,
    bytes: Bytes,
) -> Response {
    if state.snapshot.proxy_info(&name).is_none() {
        return error(StatusCode::NOT_FOUND, "Resource not found");
    }
    let Ok(selection) = serde_json::from_slice::<Selection>(&bytes) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    match state.snapshot.try_select_group(&name, &selection.name) {
        Ok(()) => {
            tracing::info!("controller proxy selection accepted");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(SelectionError::UnknownGroup) => error(StatusCode::NOT_FOUND, "Resource not found"),
        Err(SelectionError::NotSelector) => error(StatusCode::BAD_REQUEST, "Must be a Selector"),
        Err(SelectionError::Unavailable) => error(StatusCode::CONFLICT, "Selection unavailable"),
        Err(SelectionError::UnknownMember) => error(
            StatusCode::BAD_REQUEST,
            "Selector update error: proxy not exist",
        ),
    }
}

async fn unfix(RequestState(state): RequestState, Path(name): Path<String>) -> Response {
    match state.snapshot.try_unfix_group(&name) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(SelectionError::UnknownGroup) => error(StatusCode::NOT_FOUND, "Resource not found"),
        Err(SelectionError::Unavailable) => error(StatusCode::CONFLICT, "Selection unavailable"),
        Err(SelectionError::NotSelector | SelectionError::UnknownMember) => {
            error(StatusCode::BAD_REQUEST, "Body invalid")
        }
    }
}

async fn configs(RequestState(state): RequestState) -> Response {
    let mut value =
        serde_json::to_value(state.config.as_ref()).expect("public config fields serialize");
    let controls = state.snapshot.control_state();
    value["mode"] = value!(controls.mode.as_str());
    value["log-level"] = value!(controls.log_level.as_str());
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

async fn patch_configs(RequestState(state): RequestState, bytes: Bytes) -> Response {
    let Ok(Patch(values)) = serde_json::from_slice::<Patch>(&bytes) else {
        return error(StatusCode::BAD_REQUEST, "Body invalid");
    };
    if values.keys().any(|key| key != "mode" && key != "log-level") {
        return error(
            StatusCode::NOT_IMPLEMENTED,
            "Configuration field is not implemented",
        );
    }
    let mode = if let Some(value) = values.get("mode").filter(|value| !value.is_null()) {
        Some(
            match value.as_str().map(str::to_ascii_lowercase).as_deref() {
                Some("rule") => RoutingMode::Rule,
                Some("direct") => RoutingMode::Direct,
                Some("global") => RoutingMode::Global,
                _ => return error(StatusCode::BAD_REQUEST, "Body invalid"),
            },
        )
    } else {
        None
    };
    let log_level = if let Some(value) = values.get("log-level").filter(|value| !value.is_null()) {
        let Some(level) = value
            .as_str()
            .and_then(|value| LogLevel::parse(&value.to_ascii_lowercase()))
        else {
            return error(StatusCode::BAD_REQUEST, "Body invalid");
        };
        Some(level)
    } else {
        None
    };
    if mode.is_none() && log_level.is_none() {
        return StatusCode::NO_CONTENT.into_response();
    }
    if let Some(reloader) = &state.config_reloader {
        let result = match reloader.patch(crate::ConfigPatchRequest { mode, log_level }) {
            Ok(receipt) => receipt.await,
            Err(error) => Err(error),
        };
        return crate::config_reload::response(result);
    }
    if log_level.is_some() {
        return error(StatusCode::NOT_IMPLEMENTED, "Not implemented");
    }
    let changed = state.snapshot.patch_control(mode, None);
    if let Some(mode) = mode.filter(|_| changed) {
        tracing::debug!(mode = mode.as_str(), "controller routing mode updated");
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn rules(RequestState(state): RequestState) -> Response {
    json_serialized(&views::Rules(state.snapshot.rules()), RULES_RESPONSE_LIMIT)
}

#[derive(Serialize)]
struct RuleProviders<'a> {
    providers: RuleProviderMap<'a>,
}

struct RuleProviderMap<'a>(&'a [RuleProviderInfo]);

impl Serialize for RuleProviderMap<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for info in self.0 {
            let updated_at = provider_time(info.updated_at)
                .map_err(|()| serde::ser::Error::custom("invalid rule-provider timestamp"))?;
            let entry = RuleProviderView {
                name: &info.name,
                behavior: info.behavior,
                format: info.format,
                rule_count: info.rule_count,
                kind: "Rule",
                vehicle_type: info.vehicle_type,
                updated_at,
            };
            map.serialize_entry(&info.name, &entry)?;
        }
        map.end()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleProviderView<'a> {
    name: &'a str,
    behavior: &'a str,
    format: &'a str,
    rule_count: usize,
    #[serde(rename = "type")]
    kind: &'static str,
    vehicle_type: &'a str,
    updated_at: String,
}

fn provider_time(value: Option<std::time::SystemTime>) -> Result<String, ()> {
    let Some(value) = value else {
        return Ok("0001-01-01T00:00:00Z".into());
    };
    let nanos = match value.duration_since(std::time::SystemTime::UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(error) => -(error.duration().as_nanos() as i128),
    };
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|_| ())?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| ())
}

async fn rule_providers(RequestState(state): RequestState) -> Response {
    let infos = state.snapshot.rule_provider_infos();
    json_serialized(
        &RuleProviders {
            providers: RuleProviderMap(&infos),
        },
        RESPONSE_LIMIT,
    )
}

async fn update_rule_provider(
    RequestState(state): RequestState,
    Path(name): Path<String>,
) -> Response {
    match state.snapshot.update_rule_provider(&name).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            self::error(StatusCode::NOT_FOUND, "Resource not found")
        }
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Rule provider update unavailable",
        ),
    }
}

#[cfg(test)]
mod provider_time_tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn provider_times_use_go_zero_value_and_utc_rfc3339_nanoseconds() {
        assert_eq!(provider_time(None).unwrap(), "0001-01-01T00:00:00Z");
        assert_eq!(
            provider_time(Some(SystemTime::UNIX_EPOCH)).unwrap(),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            provider_time(Some(
                SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 123_400_000)
            ))
            .unwrap(),
            "2023-11-14T22:13:20.1234Z"
        );
        assert_eq!(
            provider_time(Some(SystemTime::UNIX_EPOCH - Duration::from_secs(1))).unwrap(),
            "1969-12-31T23:59:59Z"
        );
    }
}
