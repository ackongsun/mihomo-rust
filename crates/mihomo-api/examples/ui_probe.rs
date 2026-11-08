//! Bounded synthetic HTTP evidence fixture, separate from production logging.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};

type Result<T> = std::result::Result<T, &'static str>;
const SPEC_LIMIT: usize = 65_536;
const BODY_LIMIT: u64 = 64 * 1024 * 1024;
const PREFIX_LIMIT: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Complete,
    Partial,
    Hold,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestSpec {
    address: SocketAddr,
    method: String,
    path: String,
    #[serde(default)]
    headers: Vec<[String; 2]>,
    #[serde(default)]
    body_hex: String,
    mode: Mode,
    timeout_ms: u64,
    max_body_bytes: u64,
    prefix_bytes: usize,
    #[serde(default)]
    expected_status: Option<u16>,
    #[serde(default)]
    expected_bytes: Option<u64>,
    #[serde(default)]
    expected_pattern: bool,
    #[serde(default)]
    release_file: Option<String>,
}

#[derive(Serialize)]
struct Evidence {
    event: &'static str,
    mode: Mode,
    status: u16,
    headers: BTreeMap<String, String>,
    bytes: u64,
    fnv1a64: String,
    prefix_hex: String,
    complete: bool,
    partial: bool,
    closed: bool,
    verified: bool,
    local: SocketAddr,
    peer: SocketAddr,
}

#[derive(Clone, Copy)]
struct SentinelOptions {
    address: SocketAddr,
    duration_ms: u64,
    max_connections: usize,
}

fn validate_sentinel(options: SentinelOptions) -> Result<()> {
    if !options.address.ip().is_loopback()
        || !(1..=600_000).contains(&options.duration_ms)
        || !(1..=32).contains(&options.max_connections)
    {
        return Err("invalid sentinel bounds");
    }
    Ok(())
}

fn emit(value: &impl Serialize) -> Result<()> {
    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, value).map_err(|_| "cannot write probe evidence")?;
    output
        .write_all(b"\n")
        .and_then(|()| output.flush())
        .map_err(|_| "cannot write probe evidence")
}

async fn run_sentinel(options: SentinelOptions) -> Result<(usize, usize)> {
    validate_sentinel(options)?;
    let listener = TcpListener::bind(options.address)
        .await
        .map_err(|_| "cannot bind sentinel")?;
    let address = listener
        .local_addr()
        .map_err(|_| "cannot inspect sentinel")?;
    let deadline = Instant::now() + Duration::from_millis(options.duration_ms);
    let accepts = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let mut jobs = JoinSet::new();
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "cannot initialize sentinel shutdown")?;
    let termination = async {
        #[cfg(unix)]
        {
            term.recv().await;
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    };
    tokio::pin!(termination);
    emit(&serde_json::json!({"event":"ready","kind":"sentinel","address":address}))?;
    let result: Result<()> = async {
        loop {
            let accepting = accepts.load(Ordering::Relaxed) < options.max_connections;
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                _ = &mut termination => break,
                joined = jobs.join_next(), if !jobs.is_empty() => {
                    joined.ok_or("missing sentinel task")?
                        .map_err(|_| "sentinel task failed")??;
                }
                accepted = listener.accept(), if accepting => {
                    let (stream, _) = accepted.map_err(|_| "sentinel accept failed")?;
                    accepts.fetch_add(1, Ordering::Relaxed);
                    emit(&serde_json::json!({"event":"counts","accepts":accepts.load(Ordering::Relaxed),"requests":requests.load(Ordering::Relaxed)}))?;
                    let accepts = accepts.clone();
                    let requests = requests.clone();
                    jobs.spawn(async move {
                        let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                            let accepts = accepts.clone();
                            let requests = requests.clone();
                            async move {
                                let mut bytes = 0usize;
                                while let Some(frame) = request.body_mut().frame().await {
                                    let frame = frame.map_err(|_| "invalid sentinel request body")?;
                                    if let Some(data) = frame.data_ref() {
                                        bytes = bytes.checked_add(data.len()).ok_or("sentinel request exceeds bound")?;
                                        if bytes > SPEC_LIMIT {
                                            return Err("sentinel request exceeds bound");
                                        }
                                    }
                                }
                                requests.fetch_add(1, Ordering::Relaxed);
                                emit(&serde_json::json!({"event":"counts","accepts":accepts.load(Ordering::Relaxed),"requests":requests.load(Ordering::Relaxed)}))?;
                                Response::builder().status(403)
                                    .header("content-length", "0")
                                    .header("connection", "close")
                                    .body(Full::new(Bytes::new()))
                                    .map_err(|_| "cannot construct sentinel response")
                            }
                        });
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder.max_headers(64).max_header_size(8192).max_buf_size(8192)
                            .keep_alive(false).timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5));
                        let connection = builder.serve_connection(TokioIo::new(stream), service);
                        let _ = timeout_at(deadline.min(Instant::now() + Duration::from_secs(5)), connection).await;
                        Ok::<(), &'static str>(())
                    });
                }
            }
        }
        Ok(())
    }.await;
    jobs.abort_all();
    while jobs.join_next().await.is_some() {}
    result?;
    let counts = (
        accepts.load(Ordering::Relaxed),
        requests.load(Ordering::Relaxed),
    );
    emit(
        &serde_json::json!({"event":"result","kind":"sentinel","accepts":counts.0,"requests":counts.1}),
    )?;
    Ok(counts)
}

fn parse_spec(bytes: &[u8]) -> Result<RequestSpec> {
    if bytes.len() > SPEC_LIMIT {
        return Err("request specification exceeds bound");
    }
    let spec: RequestSpec =
        serde_json::from_slice(bytes).map_err(|_| "invalid request specification")?;
    validate_spec(&spec)?;
    Ok(spec)
}

fn validate_spec(spec: &RequestSpec) -> Result<()> {
    if !spec.address.ip().is_loopback() || spec.address.port() == 0 {
        return Err("request address must be literal loopback with a nonzero port");
    }
    if !(1..=30_000).contains(&spec.timeout_ms)
        || !(1..=BODY_LIMIT).contains(&spec.max_body_bytes)
        || spec.prefix_bytes > PREFIX_LIMIT
        || spec.prefix_bytes as u64 > spec.max_body_bytes
        || (spec.mode != Mode::Complete && spec.prefix_bytes == 0)
        || (spec.mode == Mode::Complete
            && spec
                .expected_bytes
                .is_some_and(|length| length > spec.max_body_bytes))
    {
        return Err("invalid request bounds");
    }
    if spec.method.len() > 16 || hyper::Method::from_bytes(spec.method.as_bytes()).is_err() {
        return Err("invalid request method");
    }
    if !spec.path.starts_with('/')
        || spec.path.len() > 4096
        || spec.path.bytes().any(|byte| byte.is_ascii_control())
        || spec.path.parse::<hyper::Uri>().is_err()
    {
        return Err("invalid request target");
    }
    if spec.headers.len() > 64 {
        return Err("request headers exceed bound");
    }
    let mut bytes = 0usize;
    for [name, value] in &spec.headers {
        bytes = bytes
            .checked_add(name.len())
            .and_then(|total| total.checked_add(value.len()))
            .and_then(|total| total.checked_add(4))
            .ok_or("request headers exceed bound")?;
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| "invalid request header")?;
        if bytes > 8192
            || HeaderValue::from_str(value).is_err()
            || matches!(
                name.as_str(),
                "host" | "content-length" | "transfer-encoding" | "connection"
            )
        {
            return Err("invalid or reserved request header");
        }
    }
    if spec.mode == Mode::Hold
        && !spec
            .release_file
            .as_deref()
            .is_some_and(|path| Path::new(path).is_absolute())
    {
        return Err("hold requires an absolute release file");
    }
    decode_body(&spec.body_hex)?;
    Ok(())
}

fn decode_body(value: &str) -> Result<Vec<u8>> {
    if value.len() > SPEC_LIMIT * 2 || !value.len().is_multiple_of(2) {
        return Err("invalid request body encoding or size");
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = (pair[0] as char)
                .to_digit(16)
                .ok_or("invalid request body encoding")?;
            let low = (pair[1] as char)
                .to_digit(16)
                .ok_or("invalid request body encoding")?;
            Ok((high * 16 + low) as u8)
        })
        .collect()
}

fn pattern_byte(offset: u64) -> u8 {
    ((offset % 251 * 17 + 31) % 251) as u8
}

fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |value, byte| {
        (value ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
    })
}

struct ObservedBody {
    bytes: u64,
    hash: u64,
    prefix: Vec<u8>,
}

impl ObservedBody {
    fn new() -> Self {
        Self {
            bytes: 0,
            hash: hash(&[]),
            prefix: Vec::new(),
        }
    }

    fn consume(&mut self, data: &[u8], spec: &RequestSpec) -> Result<()> {
        if data.len() as u64 > spec.max_body_bytes - self.bytes {
            return Err("response body exceeds read budget");
        }
        for (offset, byte) in data.iter().enumerate() {
            if spec.expected_pattern && *byte != pattern_byte(self.bytes + offset as u64) {
                return Err("response pattern mismatch");
            }
            self.hash = (self.hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
        }
        let keep = data.len().min(spec.prefix_bytes - self.prefix.len());
        self.prefix.extend_from_slice(&data[..keep]);
        self.bytes += data.len() as u64;
        Ok(())
    }
}

fn closed_transport(error: &hyper::Error) -> bool {
    // Hyper's is_closed describes an internal sender channel, not wire EOF.
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = source {
        if error
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
        {
            return true;
        }
        if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
            )
        }) {
            return true;
        }
        source = error.source();
    }
    false
}

fn selected_headers(headers: &hyper::HeaderMap) -> Result<BTreeMap<String, String>> {
    let mut selected = BTreeMap::new();
    for name in [
        "content-length",
        "content-type",
        "location",
        "last-modified",
        "content-range",
        "accept-ranges",
        "etag",
        "connection",
        "access-control-allow-origin",
        "access-control-allow-methods",
        "access-control-allow-private-network",
        "vary",
    ] {
        if let Some(value) = headers.get(name) {
            selected.insert(
                name.to_owned(),
                value
                    .to_str()
                    .map_err(|_| "invalid selected response header")?
                    .to_owned(),
            );
        }
    }
    Ok(selected)
}

async fn read_response(
    mut response: Response<Incoming>,
    spec: &RequestSpec,
    local: SocketAddr,
    peer: SocketAddr,
) -> Result<Evidence> {
    let status = response.status().as_u16();
    if spec
        .expected_status
        .is_some_and(|expected| expected != status)
    {
        return Err("response status mismatch");
    }
    let headers = selected_headers(response.headers())?;
    if spec.mode == Mode::Hold {
        emit(
            &serde_json::json!({"event":"ready","mode":"hold","status":status,"local":local,"peer":peer}),
        )?;
        let release = spec
            .release_file
            .as_deref()
            .ok_or("missing hold release file")?;
        loop {
            match std::fs::metadata(release) {
                Ok(metadata) if metadata.is_file() => break,
                Ok(_) => return Err("invalid hold release resource"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("cannot inspect hold release resource"),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    let mut observed = ObservedBody::new();
    let mut body_eof = false;
    let mut closed = false;
    loop {
        let Some(frame) = response.body_mut().frame().await else {
            body_eof = true;
            closed = true;
            break;
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(error) if spec.mode == Mode::Hold && closed_transport(&error) => {
                closed = true;
                break;
            }
            Err(_) => return Err("response body was invalid or truncated"),
        };
        if let Some(data) = frame.data_ref() {
            let consume = if spec.mode == Mode::Partial {
                &data[..data.len().min(spec.prefix_bytes - observed.bytes as usize)]
            } else {
                data.as_ref()
            };
            observed.consume(consume, spec)?;
            if spec.mode == Mode::Partial && observed.bytes == spec.prefix_bytes as u64 {
                break;
            }
        }
    }
    if spec.mode == Mode::Partial {
        if observed.bytes != spec.prefix_bytes as u64 {
            return Err("response ended before requested prefix");
        }
    } else if (spec.mode == Mode::Complete || body_eof)
        && (!closed
            || spec
                .expected_bytes
                .is_some_and(|length| length != observed.bytes))
    {
        return Err("response byte count mismatch");
    }
    if spec.mode == Mode::Hold && !closed {
        return Err("hold did not observe transport closure");
    }
    let complete = spec.mode == Mode::Complete && body_eof;
    Ok(Evidence {
        event: "result",
        mode: spec.mode,
        status,
        headers,
        bytes: observed.bytes,
        fnv1a64: format!("{:016x}", observed.hash),
        prefix_hex: hex(&observed.prefix),
        complete,
        partial: spec.mode == Mode::Partial,
        closed,
        verified: complete,
        local,
        peer,
    })
}

async fn execute_request(spec: RequestSpec) -> Result<Evidence> {
    validate_spec(&spec)?;
    let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms);
    let socket = if spec.address.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|_| "cannot create request socket")?;
    if spec.mode == Mode::Hold {
        socket
            .set_recv_buffer_size(4096)
            .map_err(|_| "cannot bound hold receive buffer")?;
    }
    let stream = timeout_at(deadline, socket.connect(spec.address))
        .await
        .map_err(|_| "request deadline exceeded")?
        .map_err(|_| "request connection failed")?;
    let local = stream
        .local_addr()
        .map_err(|_| "cannot inspect request socket")?;
    let peer = stream
        .peer_addr()
        .map_err(|_| "cannot inspect request socket")?;
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder
        .max_headers(64)
        .max_header_size(8192)
        .max_buf_size(8192);
    let (mut sender, connection) = timeout_at(deadline, builder.handshake(TokioIo::new(stream)))
        .await
        .map_err(|_| "request deadline exceeded")?
        .map_err(|_| "HTTP handshake failed")?;
    let driver = tokio::spawn(connection);
    let result = timeout_at(deadline, async {
        let mut request = Request::builder()
            .method(spec.method.as_str())
            .uri(spec.path.as_str())
            .header("host", spec.address.to_string())
            .header("connection", "close");
        for [name, value] in &spec.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        let request = request
            .body(Full::new(Bytes::from(decode_body(&spec.body_hex)?)))
            .map_err(|_| "cannot construct request")?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| "HTTP response failed")?;
        read_response(response, &spec, local, peer).await
    })
    .await
    .map_err(|_| "request deadline exceeded")
    .and_then(|result| result);
    drop(sender);
    driver.abort();
    let _ = driver.await;
    result
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 15) as usize] as char);
    }
    encoded
}

async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("request") if args.len() == 3 && args[1] == "--request" => {
            let mut bytes = Vec::new();
            std::fs::File::open(&args[2])
                .map_err(|_| "cannot open request specification")?
                .take((SPEC_LIMIT + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read request specification")?;
            let evidence = execute_request(parse_spec(&bytes)?).await?;
            emit(&evidence)
        }
        Some("sentinel") if args.len() == 7 => {
            let mut values = BTreeMap::new();
            for pair in args[1..].as_chunks::<2>().0 {
                if !matches!(
                    pair[0].as_str(),
                    "--listen" | "--duration-ms" | "--max-connections"
                ) || values.insert(pair[0].as_str(), pair[1].as_str()).is_some()
                {
                    return Err("invalid sentinel options");
                }
            }
            let options = SentinelOptions {
                address: values
                    .get("--listen")
                    .ok_or("missing sentinel address")?
                    .parse()
                    .map_err(|_| "invalid sentinel address")?,
                duration_ms: values
                    .get("--duration-ms")
                    .ok_or("missing sentinel duration")?
                    .parse()
                    .map_err(|_| "invalid sentinel duration")?,
                max_connections: values
                    .get("--max-connections")
                    .ok_or("missing sentinel admission bound")?
                    .parse()
                    .map_err(|_| "invalid sentinel admission bound")?,
            };
            run_sentinel(options).await.map(|_| ())
        }
        _ => Err("invalid probe command"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(reason) = run().await {
        eprintln!("{reason}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::time::Duration;

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const FIXTURE_WINDOW: Duration = Duration::from_secs(2);

    fn spawn_fixture(
        future: impl Future<Output = ()> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            tokio::time::timeout(FIXTURE_WINDOW, future)
                .await
                .expect("HTTP fixture did not complete within its two-second window");
        })
    }

    async fn join_fixture(mut job: tokio::task::JoinHandle<()>) {
        match tokio::time::timeout(FIXTURE_WINDOW, &mut job).await {
            Ok(result) => result.expect("HTTP fixture failed"),
            Err(_) => {
                job.abort();
                let _ = job.await;
                panic!("HTTP fixture join exceeded its two-second window");
            }
        }
    }

    fn spec() -> RequestSpec {
        RequestSpec {
            address: "127.0.0.1:1".parse().unwrap(),
            method: "GET".into(),
            path: "/ui/synthetic.bin".into(),
            headers: Vec::new(),
            body_hex: String::new(),
            mode: Mode::Complete,
            timeout_ms: 1000,
            max_body_bytes: BODY_LIMIT,
            prefix_bytes: 256,
            expected_status: Some(200),
            expected_bytes: Some(123),
            expected_pattern: true,
            release_file: None,
        }
    }

    fn json_spec() -> serde_json::Value {
        serde_json::json!({
            "address": "127.0.0.1:1", "method": "GET", "path": "/ui/fixture",
            "mode": "complete", "timeout_ms": 1000, "max_body_bytes": BODY_LIMIT,
            "prefix_bytes": 256
        })
    }

    #[test]
    fn typed_spec_retains_options_and_rejects_unknown_or_oversized_documents() {
        let mut value = json_spec();
        let parsed = parse_spec(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.mode, Mode::Complete);
        assert!(parsed.headers.is_empty());
        assert!(parsed.expected_bytes.is_none());
        value["private-unknown"] = true.into();
        assert!(parse_spec(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(parse_spec(&vec![b' '; SPEC_LIMIT + 1]).is_err());
    }

    #[test]
    fn spec_enforces_loopback_deadline_headers_and_decoded_body_bounds() {
        for (key, value) in [
            ("address", serde_json::json!("192.0.2.1:9090")),
            ("address", serde_json::json!("127.0.0.1:0")),
            ("timeout_ms", serde_json::json!(0)),
            ("timeout_ms", serde_json::json!(30001)),
            ("max_body_bytes", serde_json::json!(BODY_LIMIT + 1)),
            ("prefix_bytes", serde_json::json!(PREFIX_LIMIT + 1)),
            ("method", serde_json::json!("GET\r\n")),
            ("path", serde_json::json!("https://example.test/")),
            ("headers", serde_json::json!([["Host", "private-sentinel"]])),
            ("headers", serde_json::json!([["Content-Length", "0"]])),
            (
                "headers",
                serde_json::json!([["Transfer-Encoding", "chunked"]]),
            ),
            ("headers", serde_json::json!([["Connection", "keep-alive"]])),
            (
                "headers",
                serde_json::json!([["x-private", "private\nvalue"]]),
            ),
        ] {
            let mut json = json_spec();
            json[key] = value;
            let error = parse_spec(&serde_json::to_vec(&json).unwrap())
                .err()
                .unwrap();
            assert!(!error.contains("private"));
        }
        assert_eq!(decode_body("0061ff").unwrap(), [0, b'a', 255]);
        assert!(decode_body("0").is_err());
        assert!(decode_body("gg").is_err());
        assert!(decode_body(&"00".repeat(SPEC_LIMIT + 1)).is_err());
    }

    #[test]
    fn partial_and_hold_accept_large_metadata_without_large_allocation() {
        for mode in ["partial", "hold"] {
            let mut value = json_spec();
            value["mode"] = mode.into();
            value["expected_bytes"] = (128 * 1024 * 1024u64).into();
            value["max_body_bytes"] = 1024.into();
            value["release_file"] = "/synthetic-release".into();
            assert!(parse_spec(&serde_json::to_vec(&value).unwrap()).is_ok());
        }
        let mut value = json_spec();
        value["expected_bytes"] = (BODY_LIMIT + 1).into();
        assert!(parse_spec(&serde_json::to_vec(&value).unwrap()).is_err());
        value["mode"] = "partial".into();
        value["prefix_bytes"] = 0.into();
        assert!(parse_spec(&serde_json::to_vec(&value).unwrap()).is_err());
        value["mode"] = "hold".into();
        value["prefix_bytes"] = 256.into();
        assert!(parse_spec(&serde_json::to_vec(&value).unwrap()).is_err());

        let mut value = json_spec();
        value["max_body_bytes"] = 122.into();
        value["prefix_bytes"] = 1.into();
        value["expected_bytes"] = 123.into();
        assert!(parse_spec(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    #[test]
    fn fnv_and_pattern_are_stable_and_offset_arithmetic_is_bounded() {
        assert_eq!(hash(b"hello"), 0xa430_d846_80aa_bd0b);
        assert_eq!(pattern_byte(0), 31);
        assert_eq!(pattern_byte(251), 31);
        assert_eq!(pattern_byte(u64::MAX), pattern_byte(u64::MAX % 251));
    }

    #[test]
    fn incremental_observation_checks_offsets_without_growing_the_retained_prefix() {
        let input = spec();
        let data: Vec<_> = (0..16_400).map(pattern_byte).collect();
        let mut observed = ObservedBody::new();
        for fragment in data.chunks(511) {
            observed.consume(fragment, &input).unwrap();
        }
        assert_eq!(observed.bytes, data.len() as u64);
        assert_eq!(observed.hash, hash(&data));
        assert_eq!(observed.prefix, data[..256]);

        let mut bounded = spec();
        bounded.max_body_bytes = 122;
        bounded.prefix_bytes = 1;
        bounded.expected_bytes = None;
        bounded.expected_pattern = false;
        validate_spec(&bounded).unwrap();
        let mut observed = ObservedBody::new();
        assert_eq!(
            observed.consume(&data[..123], &bounded),
            Err("response body exceeds read budget")
        );
        assert_eq!(observed.bytes, 0);
        assert!(observed.prefix.is_empty());
    }

    async fn origin(response: Vec<u8>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::time::timeout(FIXTURE_WINDOW, TcpListener::bind("127.0.0.1:0"))
            .await
            .unwrap()
            .unwrap();
        let address = listener.local_addr().unwrap();
        let job = spawn_fixture(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 8192];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        });
        (address, job)
    }

    #[tokio::test]
    async fn complete_verifies_incrementally_and_never_treats_truncation_as_success() {
        let data: Vec<_> = (0..123).map(pattern_byte).collect();
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 123\r\n\r\n".to_vec();
        response.extend_from_slice(&data);
        let (address, job) = origin(response).await;
        let mut input = spec();
        input.address = address;
        let evidence = execute_request(input).await.unwrap();
        join_fixture(job).await;
        assert_eq!(evidence.bytes, 123);
        assert_eq!(evidence.fnv1a64, format!("{:016x}", hash(&data)));
        assert!(evidence.complete && evidence.verified && evidence.closed);
        assert!(!evidence.partial);

        for body in [b"".as_slice(), b"short".as_slice()] {
            let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 123\r\n\r\n".to_vec();
            response.extend_from_slice(body);
            let (address, job) = origin(response).await;
            let mut input = spec();
            input.address = address;
            assert!(execute_request(input).await.is_err());
            join_fixture(job).await;
        }
    }

    #[tokio::test]
    async fn partial_only_reports_its_fixed_prefix_and_is_never_verified() {
        let data: Vec<_> = (0..2048).map(pattern_byte).collect();
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 134217728\r\n\r\n".to_vec();
        response.extend_from_slice(&data);
        let (address, job) = origin(response).await;
        let mut input = spec();
        input.address = address;
        input.mode = Mode::Partial;
        input.expected_bytes = Some(128 * 1024 * 1024);
        let evidence = execute_request(input).await.unwrap();
        join_fixture(job).await;
        assert_eq!(evidence.bytes, 256);
        assert_eq!(evidence.prefix_hex.len(), 512);
        assert!(evidence.partial);
        assert!(!evidence.complete && !evidence.verified && !evidence.closed);
    }

    #[tokio::test]
    async fn complete_rejects_cap_overflow_and_each_pattern_or_status_mismatch() {
        for (status, length, pattern, cap) in [
            ("200 OK", 123, false, 122),
            ("403 Forbidden", 123, true, 256),
            ("200 OK", 122, true, 256),
            ("200 OK", 123, false, 256),
        ] {
            let mut response =
                format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\n\r\n").into_bytes();
            response.extend((0..length).map(|i| if pattern { pattern_byte(i) } else { 0 }));
            let (address, job) = origin(response).await;
            let mut input = spec();
            input.address = address;
            input.max_body_bytes = cap;
            if cap == 122 {
                input.prefix_bytes = 1;
                input.expected_bytes = None;
                input.expected_pattern = false;
                validate_spec(&input).unwrap();
            }
            let result = execute_request(input).await;
            if cap == 122 {
                assert_eq!(result.err(), Some("response body exceeds read budget"));
            } else {
                assert!(result.is_err());
            }
            join_fixture(job).await;
        }
    }

    #[tokio::test]
    async fn hold_reports_only_observed_closure_and_never_full_verification() {
        let release =
            std::env::temp_dir().join(format!("mihomo-ui-probe-release-{}", std::process::id()));
        std::fs::write(&release, b"release").unwrap();
        for length in [0, 2048] {
            let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 134217728\r\n\r\n".to_vec();
            response.extend((0..length).map(pattern_byte));
            let (address, job) = origin(response).await;
            let mut input = spec();
            input.address = address;
            input.mode = Mode::Hold;
            input.expected_bytes = Some(128 * 1024 * 1024);
            input.release_file = Some(release.to_string_lossy().into_owned());
            let evidence = execute_request(input).await.unwrap();
            join_fixture(job).await;
            assert!(!evidence.partial);
            assert!(!evidence.complete && !evidence.verified);
            assert_eq!(evidence.bytes, length);
            assert_eq!(evidence.prefix_hex.len(), length.min(256) as usize * 2);
            assert!(evidence.closed);
        }
        std::fs::remove_file(release).unwrap();
    }

    #[tokio::test]
    async fn hold_budget_and_release_deadline_are_failures_instead_of_fake_closure() {
        let release = std::env::temp_dir().join(format!(
            "mihomo-ui-probe-budget-release-{}",
            std::process::id()
        ));
        std::fs::write(&release, b"release").unwrap();
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 134217728\r\n\r\n".to_vec();
        response.extend((0..123).map(pattern_byte));
        let (address, job) = origin(response).await;
        let mut input = spec();
        input.address = address;
        input.mode = Mode::Hold;
        input.max_body_bytes = 122;
        input.prefix_bytes = 1;
        input.expected_bytes = Some(128 * 1024 * 1024);
        input.release_file = Some(release.to_string_lossy().into_owned());
        validate_spec(&input).unwrap();
        assert_eq!(
            execute_request(input).await.err(),
            Some("response body exceeds read budget")
        );
        join_fixture(job).await;
        std::fs::remove_file(&release).unwrap();

        let (address, job) =
            origin(b"HTTP/1.1 200 OK\r\nContent-Length: 134217728\r\n\r\n".to_vec()).await;
        let mut input = spec();
        input.address = address;
        input.mode = Mode::Hold;
        input.timeout_ms = 100;
        input.expected_bytes = Some(128 * 1024 * 1024);
        input.release_file = Some(release.to_string_lossy().into_owned());
        assert_eq!(
            execute_request(input).await.err(),
            Some("request deadline exceeded")
        );
        join_fixture(job).await;
    }

    #[tokio::test]
    async fn request_deadline_aborts_and_joins_its_connection_driver() {
        let listener = tokio::time::timeout(FIXTURE_WINDOW, TcpListener::bind("127.0.0.1:0"))
            .await
            .unwrap()
            .unwrap();
        let mut input = spec();
        input.address = listener.local_addr().unwrap();
        input.timeout_ms = 100;
        let job = spawn_fixture(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 8192];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 123\r\n\r\n")
                .await
                .unwrap();
            let mut byte = [0];
            let read = stream.read(&mut byte).await;
            assert!(read.is_err() || read.unwrap() == 0);
        });
        assert!(execute_request(input).await.is_err());
        join_fixture(job).await;
    }

    #[tokio::test]
    async fn response_header_limits_are_enforced_before_body_observation() {
        for headers in [
            format!("X-Large: {}\r\n", "a".repeat(8192)),
            (0..65).map(|index| format!("X-{index}: a\r\n")).collect(),
        ] {
            let response = format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 0\r\n\r\n");
            let (address, job) = origin(response.into_bytes()).await;
            let mut input = spec();
            input.address = address;
            input.expected_bytes = Some(0);
            input.expected_pattern = false;
            assert_eq!(
                execute_request(input).await.err(),
                Some("HTTP response failed")
            );
            join_fixture(job).await;
        }
    }

    #[tokio::test]
    async fn response_evidence_keeps_cors_headers_and_excludes_authentication_and_cookies() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nAccess-Control-Allow-Origin: https://dashboard.example.test\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Private-Network: true\r\nVary: Origin\r\nAuthorization: Bearer private-auth-sentinel\r\nSet-Cookie: private-cookie-sentinel=true\r\nX-Private: private-custom-sentinel\r\n\r\n";
        let (address, job) = origin(response.to_vec()).await;
        let mut input = spec();
        input.address = address;
        input.expected_bytes = Some(0);
        input.expected_pattern = false;
        let evidence = execute_request(input).await.unwrap();
        join_fixture(job).await;
        for (name, value) in [
            (
                "access-control-allow-origin",
                "https://dashboard.example.test",
            ),
            ("access-control-allow-methods", "GET, POST, OPTIONS"),
            ("access-control-allow-private-network", "true"),
            ("vary", "Origin"),
        ] {
            assert_eq!(evidence.headers.get(name).map(String::as_str), Some(value));
        }
        assert_eq!(evidence.headers.len(), 5);
        let json = serde_json::to_string(&evidence).unwrap();
        for sentinel in [
            "private-auth-sentinel",
            "private-cookie-sentinel",
            "private-custom-sentinel",
        ] {
            assert!(!json.contains(sentinel));
        }
    }

    #[tokio::test]
    async fn malformed_chunk_framing_is_an_error_in_complete_and_hold_modes() {
        let release = std::env::temp_dir().join(format!(
            "mihomo-ui-probe-malformed-release-{}",
            std::process::id()
        ));
        std::fs::write(&release, b"release").unwrap();
        for mode in [Mode::Complete, Mode::Hold] {
            let response =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nZ\r\n";
            let (address, job) = origin(response.to_vec()).await;
            let mut input = spec();
            input.address = address;
            input.mode = mode;
            input.expected_bytes = None;
            input.expected_pattern = false;
            input.release_file = Some(release.to_string_lossy().into_owned());
            validate_spec(&input).unwrap();
            assert!(execute_request(input).await.is_err());
            join_fixture(job).await;
        }
        std::fs::remove_file(release).unwrap();
    }

    #[tokio::test]
    async fn sentinel_has_bounded_loopback_admission_and_needs_no_readiness_request() {
        let options = SentinelOptions {
            address: "127.0.0.1:0".parse().unwrap(),
            duration_ms: 10,
            max_connections: 32,
        };
        assert!(validate_sentinel(options).is_ok());
        for invalid in [
            SentinelOptions {
                duration_ms: 0,
                ..options
            },
            SentinelOptions {
                duration_ms: 600001,
                ..options
            },
            SentinelOptions {
                max_connections: 33,
                ..options
            },
            SentinelOptions {
                address: "192.0.2.1:9090".parse().unwrap(),
                ..options
            },
        ] {
            assert!(validate_sentinel(invalid).is_err());
        }
        assert_eq!(run_sentinel(options).await.unwrap(), (0, 0));
    }
}
