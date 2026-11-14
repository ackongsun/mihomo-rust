//! Owned local DNS peers for a transport-cost probe. Connections remain open
//! until their client disconnects, so this fixture does not manufacture churn.
use std::{
    io,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering},
        Arc,
    },
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hickory_resolver::proto::{
    op::{Message, ResponseCode},
    rr::{rdata::A, RData, Record, RecordType},
};
use hyper::body::Bytes;
use mihomo_transport::{
    dns_exchange::{decode_message, DnsEndpoint, DnsProtocol, DohEndpoint, DotEndpoint},
    TlsClient,
};
use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore, ServerConfig};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::{watch, Semaphore},
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsAcceptor;

const MAX_CONNECTIONS: usize = 32;
const MAX_REQUESTS: usize = 32;
const MAX_H2_STREAMS: usize = 16;
const MAX_WIRE: usize = 4096;
const MAX_HEADER: usize = 8192;

#[derive(Clone, Copy, Debug)]
pub enum Protocol {
    Udp,
    Tcp,
    Dot,
    Doh1,
    Doh2,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    pub accepted_tcp: usize,
    pub successful_tls: usize,
    pub queries: usize,
    pub active: usize,
    pub peak_active: usize,
    pub open_connections: usize,
    pub peak_connections: usize,
}

#[derive(Default)]
struct Metrics {
    accepted_tcp: AtomicUsize,
    successful_tls: AtomicUsize,
    queries: AtomicUsize,
    active: AtomicUsize,
    peak_active: AtomicUsize,
    open_connections: AtomicUsize,
    peak_connections: AtomicUsize,
}
impl Metrics {
    fn counts(&self) -> Counts {
        Counts {
            accepted_tcp: self.accepted_tcp.load(Ordering::SeqCst),
            successful_tls: self.successful_tls.load(Ordering::SeqCst),
            queries: self.queries.load(Ordering::SeqCst),
            active: self.active.load(Ordering::SeqCst),
            peak_active: self.peak_active.load(Ordering::SeqCst),
            open_connections: self.open_connections.load(Ordering::SeqCst),
            peak_connections: self.peak_connections.load(Ordering::SeqCst),
        }
    }
}
struct Gauge<'a>(&'a AtomicUsize);
impl<'a> Gauge<'a> {
    fn enter(active: &'a AtomicUsize, peak: &AtomicUsize) -> Self {
        let current = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(current, Ordering::SeqCst);
        Self(active)
    }
}
impl Drop for Gauge<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Shared {
    metrics: Metrics,
    held: watch::Sender<bool>,
    stop: watch::Sender<bool>,
    marker: AtomicU8,
    ttl: AtomicU32,
    fail: AtomicBool,
    requests: Arc<Semaphore>,
}

pub struct Origin {
    endpoint: DnsEndpoint,
    tls: Option<Arc<TlsClient>>,
    shared: Arc<Shared>,
    task: Option<JoinHandle<io::Result<()>>>,
}
impl Origin {
    pub async fn bind(protocol: Protocol) -> io::Result<Self> {
        let (held, _) = watch::channel(false);
        let (stop, _) = watch::channel(false);
        let shared = Arc::new(Shared {
            metrics: Metrics::default(),
            held,
            stop,
            marker: AtomicU8::new(1),
            ttl: AtomicU32::new(60),
            fail: AtomicBool::new(false),
            requests: Arc::new(Semaphore::new(MAX_REQUESTS)),
        });
        let mut tls = None;
        let (address, task) = if matches!(protocol, Protocol::Udp) {
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
            let address = socket.local_addr()?;
            (address, tokio::spawn(serve_udp(socket, shared.clone())))
        } else {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let acceptor = if matches!(protocol, Protocol::Tcp) {
                None
            } else {
                let (client, config) = material(protocol)?;
                tls = Some(Arc::new(client));
                Some(TlsAcceptor::from(Arc::new(config)))
            };
            (
                address,
                tokio::spawn(serve_tcp(listener, protocol, acceptor, shared.clone())),
            )
        };
        let endpoint = match protocol {
            Protocol::Udp | Protocol::Tcp => DnsEndpoint::Plain {
                address,
                protocol: if matches!(protocol, Protocol::Udp) {
                    DnsProtocol::Udp
                } else {
                    DnsProtocol::Tcp
                },
            },
            Protocol::Dot => DnsEndpoint::Tls(Arc::new(DotEndpoint {
                host: address.ip().to_string(),
                port: address.port(),
                ip: Some(address.ip()),
            })),
            Protocol::Doh1 | Protocol::Doh2 => DnsEndpoint::Https(Arc::new(DohEndpoint {
                host: address.ip().to_string(),
                port: address.port(),
                ip: Some(address.ip()),
                authority: address.to_string(),
                path: "/dns-query".into(),
            })),
        };
        Ok(Self {
            endpoint,
            tls,
            shared,
            task: Some(task),
        })
    }
    pub fn endpoint(&self) -> DnsEndpoint {
        self.endpoint.clone()
    }
    pub fn tls(&self) -> Option<Arc<TlsClient>> {
        self.tls.clone()
    }
    pub fn counts(&self) -> Counts {
        self.shared.metrics.counts()
    }
    pub fn hold(&self, held: bool) {
        self.shared.held.send_replace(held);
    }
    pub fn marker(&self, marker: u8) {
        self.shared.marker.store(marker, Ordering::SeqCst);
    }
    pub fn ttl(&self, ttl: u32) {
        self.shared.ttl.store(ttl, Ordering::SeqCst);
    }
    pub fn fail(&self, fail: bool) {
        self.shared.fail.store(fail, Ordering::SeqCst);
    }
    pub async fn shutdown(mut self) -> io::Result<Counts> {
        self.shared.stop.send_replace(true);
        self.shared.held.send_replace(false);
        if let Some(task) = self.task.take() {
            task.await
                .map_err(|_| invalid("origin owner task failed"))??;
        }
        Ok(self.counts())
    }
}
impl Drop for Origin {
    fn drop(&mut self) {
        self.shared.stop.send_replace(true);
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn interrupted() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "origin stopped")
}
fn disconnected(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
    )
}
fn job_result(result: Result<io::Result<()>, tokio::task::JoinError>) -> io::Result<()> {
    match result.map_err(|_| invalid("origin child task failed"))? {
        Err(error) if disconnected(&error) => Ok(()),
        result => result,
    }
}
async fn stopped(mut stop: watch::Receiver<bool>) {
    while !*stop.borrow() {
        if stop.changed().await.is_err() {
            break;
        }
    }
}
fn material(protocol: Protocol) -> io::Result<(TlsClient, ServerConfig)> {
    let generated = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])
        .map_err(|_| invalid("cannot create temporary origin certificate"))?;
    let certificate = generated.cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots
        .add(certificate.clone())
        .map_err(|_| invalid("cannot import temporary origin certificate"))?;
    let mut server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid("cannot prepare origin TLS"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate],
                PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
            )
            .map_err(|_| invalid("cannot prepare origin identity"))?;
    server.alpn_protocols = match protocol {
        Protocol::Doh1 => vec![b"http/1.1".to_vec()],
        Protocol::Doh2 => vec![b"h2".to_vec()],
        _ => Vec::new(),
    };
    Ok((TlsClient::from_roots(roots)?, server))
}

async fn answer(shared: &Shared, wire: &[u8]) -> io::Result<Vec<u8>> {
    if wire.is_empty() || wire.len() > MAX_WIRE {
        return Err(invalid("origin DNS frame exceeds bound"));
    }
    let request = decode_message(wire)?;
    if request.queries.len() != 1 || request.queries[0].query_type() != RecordType::A {
        return Err(invalid("origin requires one A question"));
    }
    let _permit = shared
        .requests
        .clone()
        .try_acquire_owned()
        .map_err(|_| invalid("origin request budget exhausted"))?;
    shared.metrics.queries.fetch_add(1, Ordering::SeqCst);
    let _active = Gauge::enter(&shared.metrics.active, &shared.metrics.peak_active);
    let mut held = shared.held.subscribe();
    while *held.borrow() {
        tokio::select! {
            _ = stopped(shared.stop.subscribe()) => return Err(interrupted()),
            change = held.changed() => { change.map_err(|_| interrupted())?; }
        }
    }
    if *shared.stop.borrow() {
        return Err(interrupted());
    }
    let mut response = Message::response(request.id, request.op_code);
    response.queries = request.queries;
    response.metadata.recursion_available = true;
    response.metadata.authoritative = true;
    if shared.fail.load(Ordering::SeqCst) {
        response.metadata.response_code = ResponseCode::ServFail;
    } else {
        response.add_answer(Record::from_rdata(
            response.queries[0].name().clone(),
            shared.ttl.load(Ordering::SeqCst),
            RData::A(A(Ipv4Addr::new(
                192,
                0,
                2,
                shared.marker.load(Ordering::SeqCst),
            ))),
        ));
    }
    let wire = response
        .to_vec()
        .map_err(|_| invalid("cannot encode origin response"))?;
    if wire.len() > MAX_WIRE {
        return Err(invalid("origin response exceeds bound"));
    }
    Ok(wire)
}
async fn serve_udp(socket: Arc<UdpSocket>, shared: Arc<Shared>) -> io::Result<()> {
    let mut jobs = JoinSet::new();
    let mut wire = vec![0; MAX_WIRE + 1];
    let mut failure = None;
    loop {
        tokio::select! {
            biased;
            _ = stopped(shared.stop.subscribe()) => break,
            result = jobs.join_next(), if !jobs.is_empty() => {
                if let Some(Err(error)) = result.map(job_result) { failure = Some(error); break; }
            }
            received = socket.recv_from(&mut wire), if jobs.len() < MAX_REQUESTS => {
                let (size, peer) = match received { Ok(value) => value, Err(error) => { failure=Some(error); break; } };
                let request = wire[..size].to_vec();
                let socket = socket.clone(); let shared = shared.clone();
                jobs.spawn(async move {
                    let response = answer(&shared, &request).await?;
                    socket.send_to(&response, peer).await?;
                    Ok(())
                });
            }
        }
    }
    jobs.shutdown().await;
    failure.map_or(Ok(()), Err)
}
async fn serve_tcp(
    listener: TcpListener,
    protocol: Protocol,
    acceptor: Option<TlsAcceptor>,
    shared: Arc<Shared>,
) -> io::Result<()> {
    let mut jobs = JoinSet::new();
    let mut failure = None;
    loop {
        tokio::select! {
            biased;
            _ = stopped(shared.stop.subscribe()) => break,
            result = jobs.join_next(), if !jobs.is_empty() => {
                if let Some(Err(error)) = result.map(job_result) { failure=Some(error); break; }
            }
            accepted = listener.accept(), if jobs.len() < MAX_CONNECTIONS => {
                let (socket, _) = match accepted { Ok(value) => value, Err(error) => { failure=Some(error); break; } };
                shared.metrics.accepted_tcp.fetch_add(1, Ordering::SeqCst);
                let shared=shared.clone(); let acceptor=acceptor.clone();
                jobs.spawn(async move {
                    let _connection = Gauge::enter(&shared.metrics.open_connections, &shared.metrics.peak_connections);
                    if let Some(acceptor) = acceptor {
                        let stream = tokio::select! {
                            _ = stopped(shared.stop.subscribe()) => return Ok(()),
                            result = acceptor.accept(socket) => result?,
                        };
                        shared.metrics.successful_tls.fetch_add(1, Ordering::SeqCst);
                        match protocol {
                            Protocol::Doh1 => serve_http1(stream, &shared).await,
                            Protocol::Doh2 => serve_http2(stream, &shared).await,
                            Protocol::Dot => serve_frames(stream, &shared).await,
                            _ => Err(invalid("invalid origin TLS protocol")),
                        }
                    } else { serve_frames(socket, &shared).await }
                });
            }
        }
    }
    shared.stop.send_replace(true);
    while let Some(result) = jobs.join_next().await {
        if let Err(error) = job_result(result) {
            if failure.is_none() {
                failure = Some(error);
            }
        }
    }
    failure.map_or(Ok(()), Err)
}
async fn serve_frames<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    shared: &Shared,
) -> io::Result<()> {
    loop {
        let request = async {
            let size = stream.read_u16().await? as usize;
            if size == 0 || size > MAX_WIRE {
                return Err(invalid("origin DNS frame exceeds bound"));
            }
            let mut wire = vec![0; size];
            stream.read_exact(&mut wire).await?;
            let response = answer(shared, &wire).await?;
            stream.write_u16(response.len() as u16).await?;
            stream.write_all(&response).await?;
            stream.flush().await
        };
        tokio::select! { _ = stopped(shared.stop.subscribe()) => return Ok(()), result = request => result? }
    }
}
fn get_wire(target: &str) -> io::Result<Vec<u8>> {
    let (path, query) = target
        .split_once('?')
        .ok_or_else(|| invalid("origin GET lacks DNS query"))?;
    if path != "/dns-query" {
        return Err(invalid("unexpected origin HTTP path"));
    }
    let mut values = form_urlencoded::parse(query.as_bytes()).filter(|(key, _)| key == "dns");
    let (_, value) = values
        .next()
        .ok_or_else(|| invalid("origin GET lacks DNS query"))?;
    if values.next().is_some() || value.len() > MAX_WIRE.div_ceil(3) * 4 {
        return Err(invalid("origin GET DNS parameter exceeds bound"));
    }
    let wire = URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| invalid("invalid origin GET DNS parameter"))?;
    if wire.len() > MAX_WIRE {
        return Err(invalid("origin GET DNS parameter exceeds bound"));
    }
    Ok(wire)
}
async fn serve_http1<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    shared: &Shared,
) -> io::Result<()> {
    let mut pending = Vec::new();
    loop {
        let request = async {
            let end = loop {
                if let Some(at) = pending.windows(4).position(|part| part == b"\r\n\r\n") {
                    break at + 4;
                }
                if pending.len() == MAX_HEADER {
                    return Err(invalid("origin HTTP header exceeds bound"));
                }
                let mut chunk = [0; 1024];
                let wanted = (MAX_HEADER - pending.len()).min(chunk.len());
                let read = stream.read(&mut chunk[..wanted]).await?;
                if read == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                pending.extend_from_slice(&chunk[..read]);
            };
            let mut headers = [httparse::EMPTY_HEADER; 32];
            let mut head = httparse::Request::new(&mut headers);
            if !head
                .parse(&pending[..end])
                .map_err(|_| invalid("invalid origin HTTP header"))?
                .is_complete()
                || head.method != Some("GET")
                || head.version != Some(1)
                || head.headers.iter().any(|header| {
                    header.name.eq_ignore_ascii_case("transfer-encoding")
                        || header.name.eq_ignore_ascii_case("content-length")
                            && header.value != b"0"
                })
            {
                return Err(invalid("origin requires a bounded bodyless GET"));
            }
            let wire = get_wire(
                head.path
                    .ok_or_else(|| invalid("origin HTTP path missing"))?,
            )?;
            pending.drain(..end);
            let response = answer(shared, &wire).await?;
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",response.len()).as_bytes()).await?;
            stream.write_all(&response).await?;
            stream.flush().await
        };
        tokio::select! { _ = stopped(shared.stop.subscribe()) => return Ok(()), result = request => result? }
    }
}
fn h2_error(error: h2::Error) -> io::Error {
    if error.is_reset() || error.reason() == Some(h2::Reason::NO_ERROR) {
        return io::Error::from(io::ErrorKind::ConnectionAborted);
    }
    let kind = error
        .get_io()
        .map_or(io::ErrorKind::InvalidData, io::Error::kind);
    io::Error::new(kind, "origin HTTP2 transport failed")
}
async fn serve_http2<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    shared: &Arc<Shared>,
) -> io::Result<()> {
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(MAX_H2_STREAMS as u32)
        .max_header_list_size(MAX_HEADER as u32)
        .max_send_buffer_size(MAX_WIRE);
    let mut connection = tokio::select! {
        _ = stopped(shared.stop.subscribe()) => return Ok(()),
        result = builder.handshake::<_, Bytes>(stream) => result.map_err(h2_error)?,
    };
    let mut jobs = JoinSet::new();
    let mut failure = None;
    loop {
        tokio::select! {
            biased;
            _ = stopped(shared.stop.subscribe()) => break,
            result=jobs.join_next(), if !jobs.is_empty() => {
                if let Some(Err(error))=result.map(job_result) { failure=Some(error); break; }
            }
            request=connection.accept(), if jobs.len()<MAX_H2_STREAMS => {
                let (request, mut response)=match request { Some(Ok(value))=>value, None=>break, Some(Err(error))=>{failure=Some(h2_error(error));break;} };
                if request.method() != "GET" || !request.body().is_end_stream() || request.headers().len()>32 { failure=Some(invalid("origin requires a bounded bodyless GET"));break; }
                let target=match request.uri().path_and_query() {
                    Some(target) if target.as_str().len()<=MAX_HEADER => target,
                    _ => { failure=Some(invalid("origin HTTP2 URI exceeds bound"));break; }
                };
                let wire=match get_wire(target.as_str()) { Ok(wire)=>wire, Err(error)=>{failure=Some(error);break;} };
                let shared=shared.clone();
                jobs.spawn(async move {
                    let reply=answer(&shared, &wire).await?;
                    let head=hyper::http::Response::builder().status(200).header("content-type","application/dns-message").header("content-length",reply.len()).body(()).map_err(|_| invalid("cannot prepare origin HTTP2 response"))?;
                    let mut body=response.send_response(head,false).map_err(h2_error)?;
                    body.send_data(Bytes::from(reply),true).map_err(h2_error)
                });
            }
        }
    }
    jobs.shutdown().await;
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{
        op::Query,
        rr::{Name, RecordType},
    };
    use mihomo_transport::dns_exchange::DnsStream;
    use tokio::net::TcpStream;
    use tokio::time::{timeout, Duration};

    const WAIT: Duration = Duration::from_secs(5);
    fn question(id: u16) -> Vec<u8> {
        let mut request = Message::query();
        request.metadata.id = id;
        request.add_query(Query::query(
            Name::from_ascii("owned.synthetic.test.").unwrap(),
            RecordType::A,
        ));
        request.to_vec().unwrap()
    }
    fn check(wire: &[u8], id: u16) {
        let response = decode_message(wire).unwrap();
        assert_eq!(response.id, id);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].ttl, 60);
    }
    async fn http1_response<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
            assert!(head.len() <= MAX_HEADER);
        }
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut response = httparse::Response::new(&mut headers);
        assert!(response.parse(&head).unwrap().is_complete());
        assert_eq!(response.code, Some(200));
        assert!(!response
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("connection")
                && h.value.eq_ignore_ascii_case(b"close")));
        let size = response
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-length"))
            .unwrap();
        let size: usize = std::str::from_utf8(size.value).unwrap().parse().unwrap();
        let mut body = vec![0; size];
        stream.read_exact(&mut body).await.unwrap();
        body
    }

    #[tokio::test]
    async fn tcp_dot_and_http1_can_answer_two_queries_on_one_connection() {
        timeout(WAIT, async {
            for protocol in [Protocol::Tcp, Protocol::Dot, Protocol::Doh1] {
                let origin = Origin::bind(protocol).await.unwrap();
                let address = origin.endpoint().literal_address().unwrap();
                let socket = TcpStream::connect(address).await.unwrap();
                let mut stream: Box<dyn DnsStream> = match protocol {
                    Protocol::Tcp => Box::new(socket),
                    Protocol::Dot => Box::new(origin.tls().unwrap().connect_stream(socket, "127.0.0.1").await.unwrap()),
                    Protocol::Doh1 => Box::new(origin.tls().unwrap().connect_http1_stream(socket, "127.0.0.1").await.unwrap()),
                    _ => unreachable!(),
                };
                for id in [11, 12] {
                    let wire = question(id);
                    if matches!(protocol, Protocol::Doh1) {
                        let encoded = URL_SAFE_NO_PAD.encode(&wire);
                        stream.write_all(format!("GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: {address}\r\nAccept: application/dns-message\r\n\r\n").as_bytes()).await.unwrap();
                        check(&http1_response(&mut stream).await, id);
                    } else {
                        stream.write_u16(wire.len() as u16).await.unwrap();
                        stream.write_all(&wire).await.unwrap();
                        let size = stream.read_u16().await.unwrap() as usize;
                        let mut body = vec![0; size];
                        stream.read_exact(&mut body).await.unwrap();
                        check(&body, id);
                    }
                }
                drop(stream);
                let counts = origin.shutdown().await.unwrap();
                assert_eq!(counts.accepted_tcp, 1);
                assert_eq!(counts.successful_tls, usize::from(!matches!(protocol, Protocol::Tcp)));
                assert_eq!(counts.queries, 2);
                assert_eq!(counts.active, 0);
                assert_eq!(counts.open_connections, 0);
            }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn http2_can_answer_two_streams_without_reconnecting() {
        timeout(WAIT, async {
            let origin = Origin::bind(Protocol::Doh2).await.unwrap();
            let address = origin.endpoint().literal_address().unwrap();
            let socket = TcpStream::connect(address).await.unwrap();
            let stream = origin
                .tls()
                .unwrap()
                .connect_http_stream(socket, "127.0.0.1")
                .await
                .unwrap();
            let (mut sender, connection) = h2::client::handshake(stream).await.unwrap();
            let mut jobs = JoinSet::new();
            jobs.spawn(async move {
                let _ = connection.await;
            });
            for id in [21, 22] {
                let encoded = URL_SAFE_NO_PAD.encode(question(id));
                let request = hyper::http::Request::builder()
                    .uri(format!("https://{address}/dns-query?dns={encoded}"))
                    .header("accept", "application/dns-message")
                    .body(())
                    .unwrap();
                let (response, _) = sender.send_request(request, true).unwrap();
                let mut body = response.await.unwrap().into_body();
                let mut wire = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    wire.extend_from_slice(&chunk);
                }
                check(&wire, id);
            }
            drop(sender);
            let counts = origin.shutdown().await.unwrap();
            jobs.shutdown().await;
            assert_eq!(counts.accepted_tcp, 1);
            assert_eq!(counts.successful_tls, 1);
            assert_eq!(counts.queries, 2);
            assert_eq!(counts.active, 0);
            assert_eq!(counts.open_connections, 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_releases_a_held_udp_request_and_its_socket() {
        timeout(WAIT, async {
            let origin = Origin::bind(Protocol::Udp).await.unwrap();
            origin.hold(true);
            let address = origin.endpoint().literal_address().unwrap();
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            peer.send_to(&question(31), address).await.unwrap();
            while origin.counts().queries != 1 {
                tokio::task::yield_now().await;
            }
            assert_eq!(origin.counts().active, 1);
            let counts = origin.shutdown().await.unwrap();
            assert_eq!(counts.queries, 1);
            assert_eq!(counts.active, 0);
            let _reclaimed = UdpSocket::bind(address).await.unwrap();
        })
        .await
        .unwrap();
    }
}
