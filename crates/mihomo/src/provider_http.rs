//! Request-owned HTTP resource downloads. No pool or detached driver is created.
use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::header::{
    HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONNECTION, CONTENT_LENGTH, COOKIE, ETAG,
    HOST, IF_NONE_MATCH, LOCATION, PROXY_AUTHORIZATION, USER_AGENT,
};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::{RuleProviderConfig, RuleProviderType};
use mihomo_core::RuntimeSnapshot;
use mihomo_transport::{TlsClient, VerifiedTls};
use tokio::io::{AsyncRead, AsyncWrite};
use url::{Host, Position, Url};

const SOURCE_LIMIT: usize = 4 * 1024 * 1024;
const HEAD_LIMIT: usize = 16 * 1024;
const FIELD_LIMIT: usize = 64;
// User headers retain the model's 64/16 KiB caps. Generated authority,
// credentials, cache validator and connection headers need their own margin.
const REQUEST_HEAD_LIMIT: usize = 32 * 1024;
const REQUEST_FIELD_LIMIT: usize = 72;
const ETAG_LIMIT: usize = 1024;
const URL_LIMIT: usize = 4096;
const REDIRECT_LIMIT: usize = 10;
const TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) enum FetchResult {
    Content {
        bytes: Vec<u8>,
        etag: Option<String>,
    },
    NotModified,
}

pub(crate) struct Fetcher {
    tls: Arc<VerifiedTls>,
    #[cfg(test)]
    tls_loader: Option<std::sync::Arc<dyn Fn() -> io::Result<TlsClient> + Send + Sync>>,
}

impl Fetcher {
    pub(crate) fn for_snapshot(
        snapshot: &RuntimeSnapshot,
        require_https: bool,
    ) -> io::Result<Self> {
        Self::with_source(snapshot.verified_tls().clone(), require_https)
    }

    #[cfg(test)]
    pub(crate) fn new(require_https: bool) -> io::Result<Self> {
        Self::with_source(Arc::new(VerifiedTls::default()), require_https)
    }

    fn with_source(tls: Arc<VerifiedTls>, require_https: bool) -> io::Result<Self> {
        let fetcher = Self {
            tls,
            #[cfg(test)]
            tls_loader: None,
        };
        if require_https {
            fetcher.tls()?;
        }
        Ok(fetcher)
    }

    fn tls(&self) -> io::Result<TlsClient> {
        #[cfg(test)]
        let loaded = match &self.tls_loader {
            Some(loader) => self.tls.get_or_init(|| loader()),
            None => self.tls.get(),
        };
        #[cfg(not(test))]
        let loaded = self.tls.get();
        loaded.map_err(|error| sanitized(error, "cannot initialize resource TLS trust"))
    }

    pub(crate) async fn fetch(
        &self,
        snapshot: &RuntimeSnapshot,
        plan: &RuleProviderConfig,
        etag: Option<&str>,
        initial: bool,
    ) -> io::Result<FetchResult> {
        tokio::time::timeout(TIMEOUT, self.fetch_inner(snapshot, plan, etag, initial))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "resource download timed out"))?
    }

    async fn fetch_inner(
        &self,
        snapshot: &RuntimeSnapshot,
        plan: &RuleProviderConfig,
        etag: Option<&str>,
        initial: bool,
    ) -> io::Result<FetchResult> {
        plan.validate()
            .map_err(|_| invalid("invalid resource HTTP configuration"))?;
        if plan.kind != RuleProviderType::Http {
            return Err(invalid("HTTP resource vehicle is required"));
        }
        let mut url = parse_url(
            plan.url
                .as_deref()
                .ok_or_else(|| invalid("missing resource URL"))?,
        )?;
        let limit = if plan.size_limit == 0 {
            SOURCE_LIMIT
        } else {
            plan.size_limit as usize
        };
        let mut headers = configured_headers(plan)?;
        if !headers.contains_key(AUTHORIZATION) {
            if let Some(auth) = basic_auth(&url)? {
                headers.insert(AUTHORIZATION, auth);
            }
        }
        let etag = etag.filter(|etag| !etag.is_empty());
        if let Some(etag) = etag {
            if etag.len() > ETAG_LIMIT || etag.chars().any(char::is_control) {
                return Err(invalid("resource validator exceeds its limit"));
            }
            headers.insert(
                IF_NONE_MATCH,
                HeaderValue::from_str(etag).map_err(|_| invalid("invalid resource validator"))?,
            );
        }
        for redirects in 0..=REDIRECT_LIMIT {
            let identity = identity(&url)?;
            let port = url
                .port_or_known_default()
                .ok_or_else(|| invalid("invalid resource URL port"))?;
            if port == 0 {
                return Err(invalid("invalid resource URL port"));
            }
            let destination = match url.host().ok_or_else(|| invalid("missing resource host"))? {
                Host::Ipv4(ip) => Destination::Ip(ip.into()),
                Host::Ipv6(ip) => Destination::Ip(ip.into()),
                Host::Domain(host) => Destination::Domain(host.to_owned()),
            };
            let flow = FlowMetadata::new(Network::Tcp, destination, port);
            let stream = if initial {
                snapshot
                    .connect_initial_rule_provider(&flow, plan.proxy.as_deref())
                    .await
            } else if let Some(proxy) = plan.proxy.as_deref().filter(|proxy| !proxy.is_empty()) {
                snapshot.connect_tcp_via(proxy, &flow).await
            } else {
                snapshot.connect_tcp(&flow).await
            }
            .map_err(|error| sanitized(error, "cannot connect resource download"))?;
            let mut request_headers = headers.clone();
            request_headers.insert(
                HOST,
                HeaderValue::from_str(&url[Position::BeforeHost..Position::AfterPort])
                    .map_err(|_| invalid("invalid resource HTTP host"))?,
            );
            request_headers.insert(CONNECTION, HeaderValue::from_static("close"));
            if request_headers
                .get(USER_AGENT)
                .is_none_or(|value| value.is_empty())
            {
                request_headers.insert(USER_AGENT, HeaderValue::from_static("mihomo-rust"));
            }
            check_headers(&request_headers, REQUEST_FIELD_LIMIT, REQUEST_HEAD_LIMIT)?;
            let sent_etag = etag.is_some_and(|etag| {
                let mut values = request_headers.get_all(IF_NONE_MATCH).iter();
                values
                    .next()
                    .is_some_and(|value| value.as_bytes() == etag.as_bytes())
                    && values.next().is_none()
            });
            let mut request = Request::builder()
                .method("GET")
                .uri(&url[Position::BeforePath..Position::AfterQuery])
                .body(Empty::<Bytes>::new())
                .map_err(|_| invalid("invalid resource HTTP request"))?;
            *request.headers_mut() = request_headers;
            let response = if url.scheme() == "https" {
                let tls = self.tls()?;
                let stream = tls
                    .connect_http1_stream(stream, &identity)
                    .await
                    .map_err(|error| sanitized(error, "resource TLS verification failed"))?;
                exchange(stream, request, limit, sent_etag).await?
            } else {
                exchange(stream, request, limit, sent_etag).await?
            };
            match response {
                Hop::Complete(result) => return Ok(result),
                Hop::Redirect(location) => {
                    if redirects == REDIRECT_LIMIT {
                        return Err(invalid("resource redirect limit exceeded"));
                    }
                    if location.len() > URL_LIMIT || location.chars().any(char::is_control) {
                        return Err(invalid("invalid resource redirect"));
                    }
                    let mut next = url
                        .join(&location)
                        .map_err(|_| invalid("invalid resource redirect"))?;
                    validate_url(&next)?;
                    if url.origin() != next.origin() {
                        for name in [AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION] {
                            headers.remove(name);
                        }
                        next.set_username("")
                            .map_err(|_| invalid("invalid resource redirect"))?;
                        next.set_password(None)
                            .map_err(|_| invalid("invalid resource redirect"))?;
                    } else if !headers.contains_key(AUTHORIZATION) {
                        if let Some(auth) = basic_auth(&next)? {
                            headers.insert(AUTHORIZATION, auth);
                        }
                    }
                    url = next;
                }
            }
        }
        Err(invalid("resource redirect limit exceeded"))
    }

    #[cfg(test)]
    pub(crate) fn with_tls(tls: TlsClient) -> Self {
        let source = Arc::new(VerifiedTls::default());
        source.get_or_init(|| Ok(tls)).unwrap();
        Self {
            tls: source,
            tls_loader: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_tls_loader(
        loader: std::sync::Arc<dyn Fn() -> io::Result<TlsClient> + Send + Sync>,
    ) -> Self {
        Self {
            tls: Arc::new(VerifiedTls::default()),
            tls_loader: Some(loader),
        }
    }
}

enum Hop {
    Complete(FetchResult),
    Redirect(String),
}

async fn exchange<S>(
    stream: S,
    request: Request<Empty<Bytes>>,
    limit: usize,
    sent_etag: bool,
) -> io::Result<Hop>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder
        .max_buf_size(HEAD_LIMIT)
        .max_header_size(HEAD_LIMIT)
        .max_headers(FIELD_LIMIT);
    let (mut sender, connection) = builder
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| invalid("invalid resource HTTP connection"))?;
    tokio::pin!(connection);
    let operation = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| invalid("invalid resource HTTP response"))?;
        let (parts, mut body) = response.into_parts();
        let (mut fields, mut head_bytes) = check_headers(&parts.headers, FIELD_LIMIT, HEAD_LIMIT)?;
        let etag = response_etag(&parts.headers)?;
        if matches!(parts.status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let location = parts
                .headers
                .get(LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| invalid("invalid resource redirect"))?;
            if location.len() > URL_LIMIT {
                return Err(invalid("invalid resource redirect"));
            }
            return Ok(Hop::Redirect(location.to_owned()));
        }
        if parts.status == StatusCode::NOT_MODIFIED && sent_etag {
            return Ok(Hop::Complete(FetchResult::NotModified));
        }
        if !parts.status.is_success() {
            return Err(invalid("resource HTTP status was not successful"));
        }
        if let Some(length) = parts.headers.get(CONTENT_LENGTH) {
            let length = length
                .to_str()
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| invalid("invalid resource HTTP length"))?;
            if length > limit as u64 {
                return Err(invalid("resource body exceeds its byte limit"));
            }
        }
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| invalid("incomplete resource HTTP body"))?;
            if let Some(data) = frame.data_ref() {
                let next = bytes
                    .len()
                    .checked_add(data.len())
                    .filter(|&next| next <= limit)
                    .ok_or_else(|| invalid("resource body exceeds its byte limit"))?;
                if next > bytes.capacity() {
                    let capacity = bytes
                        .capacity()
                        .saturating_mul(2)
                        .max(8192)
                        .max(next)
                        .min(limit);
                    bytes
                        .try_reserve_exact(capacity - bytes.len())
                        .map_err(|_| invalid("cannot allocate resource body"))?;
                }
                bytes.extend_from_slice(data);
            } else if let Some(trailers) = frame.trailers_ref() {
                let (count, size) = check_headers(trailers, FIELD_LIMIT, HEAD_LIMIT)?;
                fields += count;
                head_bytes += size;
                if fields > FIELD_LIMIT || head_bytes > HEAD_LIMIT {
                    return Err(invalid("resource HTTP headers exceed their limits"));
                }
            }
        }
        Ok(Hop::Complete(FetchResult::Content { bytes, etag }))
    };
    tokio::pin!(operation);
    tokio::select! {
        result = &mut operation => result,
        result = &mut connection => {
            result.map_err(|_| invalid("invalid resource HTTP connection"))?;
            operation.await
        }
    }
}

fn configured_headers(plan: &RuleProviderConfig) -> io::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    for (name, values) in &plan.header {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| invalid("invalid resource HTTP header"))?;
        for value in values {
            headers.append(
                name.clone(),
                HeaderValue::from_str(value)
                    .map_err(|_| invalid("invalid resource HTTP header"))?,
            );
        }
    }
    Ok(headers)
}

fn response_etag(headers: &HeaderMap) -> io::Result<Option<String>> {
    let mut etags = headers.get_all(ETAG).iter();
    match etags.next() {
        Some(value) if value.len() <= ETAG_LIMIT && etags.next().is_none() => {
            let value = value
                .to_str()
                .map_err(|_| invalid("invalid resource validator"))?;
            if value.chars().any(char::is_control) {
                return Err(invalid("invalid resource validator"));
            }
            Ok((!value.is_empty()).then(|| value.to_owned()))
        }
        Some(_) => Err(invalid("resource validator exceeds its limit")),
        None => Ok(None),
    }
}

fn check_headers(
    headers: &HeaderMap,
    field_limit: usize,
    head_limit: usize,
) -> io::Result<(usize, usize)> {
    let mut count = 0;
    let mut bytes = 0_usize;
    for (name, value) in headers {
        count += 1;
        bytes = bytes
            .checked_add(name.as_str().len())
            .and_then(|size| size.checked_add(value.len()))
            .and_then(|size| size.checked_add(4))
            .ok_or_else(|| invalid("resource HTTP headers exceed their limits"))?;
        if count > field_limit || bytes > head_limit {
            return Err(invalid("resource HTTP headers exceed their limits"));
        }
    }
    Ok((count, bytes))
}

fn parse_url(value: &str) -> io::Result<Url> {
    if value.len() > URL_LIMIT || value.chars().any(char::is_control) {
        return Err(invalid("invalid resource URL"));
    }
    let url = Url::parse(value).map_err(|_| invalid("invalid resource URL"))?;
    validate_url(&url)?;
    Ok(url)
}

fn validate_url(url: &Url) -> io::Result<()> {
    if url.as_str().len() > URL_LIMIT
        || !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || url.fragment().is_some()
    {
        return Err(invalid("invalid resource URL"));
    }
    Ok(())
}

fn identity(url: &Url) -> io::Result<String> {
    Ok(
        match url.host().ok_or_else(|| invalid("missing resource host"))? {
            Host::Domain(host) => host.to_owned(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        },
    )
}

fn basic_auth(url: &Url) -> io::Result<Option<HeaderValue>> {
    if url.username().is_empty() && url.password().is_none() {
        return Ok(None);
    }
    let mut bytes = decode_userinfo(url.username())?;
    bytes.push(b':');
    bytes.extend_from_slice(&decode_userinfo(url.password().unwrap_or_default())?);
    HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(bytes)))
        .map(Some)
        .map_err(|_| invalid("invalid resource HTTP authorization"))
}

fn decode_userinfo(value: &str) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut input = value.bytes();
    while let Some(byte) = input.next() {
        bytes.push(if byte == b'%' {
            let high = input.next().and_then(|byte| char::from(byte).to_digit(16));
            let low = input.next().and_then(|byte| char::from(byte).to_digit(16));
            match (high, low) {
                (Some(high), Some(low)) => ((high << 4) | low) as u8,
                _ => return Err(invalid("invalid resource HTTP authorization")),
            }
        } else {
            byte
        });
    }
    Ok(bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn sanitized(error: io::Error, message: &'static str) -> io::Error {
    io::Error::new(error.kind(), message)
}

#[cfg(test)]
#[path = "provider_http_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "provider_http_shared_tls_tests.rs"]
mod shared_tls_owner_tests;
