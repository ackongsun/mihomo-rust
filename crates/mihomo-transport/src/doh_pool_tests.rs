//! Public DNS-client checks for owned HTTP sessions and route-aware idle reuse.
use crate::dns_exchange::{
    DnsBudget, DnsClient, DnsClientOptions, DnsDatagram, DnsDialTarget, DnsDialer, DnsEndpoint,
    DnsFuture, DnsPolicy, DnsStream, DohEndpoint, PreparedDnsTcp,
};
use crate::TlsClient;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hickory_resolver::proto::{
    op::{Message, Query, ResponseCode},
    rr::{rdata::A, Name, RData, Record, RecordType},
};
use hyper::body::Bytes;
use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore, ServerConfig};
use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, Weak,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsAcceptor;

const WAIT: Duration = Duration::from_secs(8);
#[derive(Clone, Copy)]
enum Protocol {
    H1,
    H2,
}
#[derive(Clone, Copy)]
enum Behavior {
    Normal,
    BadDns,
    BadStatus,
    Partial,
    ServFail,
}
#[derive(Clone)]
struct Material {
    client: Arc<TlsClient>,
    server: Arc<ServerConfig>,
}
fn material(protocol: Protocol) -> Material {
    let generated =
        rcgen::generate_simple_self_signed(vec!["resolver.http-pool.test".into()]).unwrap();
    let certificate = generated.cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let mut server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate],
                PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
            )
            .unwrap();
    server.alpn_protocols = vec![match protocol {
        Protocol::H1 => b"http/1.1".to_vec(),
        Protocol::H2 => b"h2".to_vec(),
    }];
    Material {
        client: Arc::new(TlsClient::from_roots(roots).unwrap()),
        server: Arc::new(server),
    }
}
#[derive(Default)]
struct Counts {
    accepted: AtomicUsize,
    handshakes: AtomicUsize,
    queries: AtomicUsize,
    open: AtomicUsize,
}
struct Open(Arc<Counts>);
impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}
struct Peer {
    address: SocketAddr,
    material: Material,
    counts: Arc<Counts>,
    close_idle: watch::Sender<u64>,
    task: JoinHandle<()>,
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Peer {
    async fn new(protocol: Protocol, behavior: Behavior, marker: u8) -> Self {
        Self::with_material(protocol, behavior, marker, material(protocol)).await
    }
    async fn with_material(
        protocol: Protocol,
        behavior: Behavior,
        marker: u8,
        material: Material,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let counts = Arc::new(Counts::default());
        let observed = counts.clone();
        let acceptor = TlsAcceptor::from(material.server.clone());
        let (close_idle, _) = watch::channel(0);
        let close = close_idle.clone();
        let task = tokio::spawn(async move {
            let mut children = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept(), if children.len() < 16 => {
                        let (socket, _) = accepted.unwrap();
                        assert!(observed.accepted.fetch_add(1, Ordering::SeqCst) < 32);
                        observed.open.fetch_add(1, Ordering::SeqCst);
                        let counts = observed.clone();
                        let acceptor = acceptor.clone();
                        let close = close.subscribe();
                        children.spawn(async move {
                            let _open = Open(counts.clone());
                            if let Ok(stream) = acceptor.accept(socket).await {
                                counts.handshakes.fetch_add(1, Ordering::SeqCst);
                                assert_eq!(stream.get_ref().1.server_name(), Some("resolver.http-pool.test"));
                                match protocol {
                                    Protocol::H1 => serve_h1(stream, counts, behavior, marker, close).await,
                                    Protocol::H2 => serve_h2(stream, counts, behavior, marker, close).await,
                                }
                            }
                        });
                    }
                    joined = children.join_next(), if !children.is_empty() => { joined.unwrap().unwrap(); }
                }
            }
        });
        Self {
            address,
            material,
            counts,
            close_idle,
            task,
        }
    }
    fn endpoint(&self, path: &str) -> DnsEndpoint {
        DnsEndpoint::Https(Arc::new(DohEndpoint {
            host: "resolver.http-pool.test".into(),
            port: self.address.port(),
            ip: Some(self.address.ip()),
            authority: format!("resolver.http-pool.test:{}", self.address.port()),
            path: path.into(),
        }))
    }
    fn client(&self, budget: Arc<DnsBudget>, dialer: Option<Arc<dyn DnsDialer>>) -> DnsClient {
        DnsClient::with_options(
            vec![self.endpoint("/dns-query")],
            None,
            budget,
            dialer,
            DnsClientOptions {
                tls: Some(self.material.client.clone()),
                ..Default::default()
            },
        )
        .unwrap()
    }
}
fn question(target: &str) -> Message {
    let (path, values) = target.split_once('?').unwrap();
    assert!(matches!(path, "/dns-query" | "/alternate-dns-query"));
    let parameters: Vec<_> = form_urlencoded::parse(values.as_bytes())
        .filter(|(key, _)| key == "dns")
        .collect();
    assert_eq!(parameters.len(), 1);
    let wire = URL_SAFE_NO_PAD.decode(parameters[0].1.as_bytes()).unwrap();
    assert!(wire.len() <= 4096);
    Message::from_vec(&wire).unwrap()
}
fn response(request: &Message, behavior: Behavior, marker: u8) -> Vec<u8> {
    let mut reply = Message::response(request.id, request.op_code);
    reply.queries = request.queries.clone();
    reply.metadata.recursion_available = true;
    if matches!(behavior, Behavior::ServFail) {
        reply.metadata.response_code = ResponseCode::ServFail;
    } else {
        reply.add_answer(Record::from_rdata(
            reply.queries[0].name().clone(),
            0,
            RData::A(A(Ipv4Addr::new(192, 0, 2, marker))),
        ));
    }
    if matches!(behavior, Behavior::BadDns) {
        reply.metadata.id ^= 1;
    }
    reply.to_vec().unwrap()
}
fn bad(request: &Message) -> bool {
    request.queries[0].name().to_ascii().starts_with("bad.")
}
fn held(request: &Message) -> bool {
    request.queries[0].name().to_ascii().starts_with("hold.")
}
async fn serve_h1<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    counts: Arc<Counts>,
    behavior: Behavior,
    marker: u8,
    mut close: watch::Receiver<u64>,
) {
    for _ in 0..32 {
        let incoming = async {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await?);
                assert!(head.len() <= 8192);
            }
            Ok::<_, io::Error>(head)
        };
        let head = tokio::select! { _ = close.changed() => return, result = incoming => match result { Ok(head) => head, Err(_) => return } };
        let mut fields = [httparse::EMPTY_HEADER; 32];
        let mut parsed = httparse::Request::new(&mut fields);
        assert!(parsed.parse(&head).unwrap().is_complete());
        assert_eq!(parsed.method, Some("GET"));
        let request = question(parsed.path.unwrap());
        counts.queries.fetch_add(1, Ordering::SeqCst);
        if held(&request) {
            let _ = stream.read(&mut [0; 1]).await;
            return;
        }
        let wire = response(&request, behavior, marker);
        let status = if matches!(behavior, Behavior::BadStatus) && bad(&request) {
            503
        } else {
            200
        };
        let partial = matches!(behavior, Behavior::Partial) && bad(&request);
        let head = format!("HTTP/1.1 {status} Synthetic\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n", wire.len());
        if stream.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        if stream
            .write_all(if partial { &wire[..5] } else { &wire })
            .await
            .is_err()
        {
            return;
        }
        if stream.flush().await.is_err() {
            return;
        }
        if partial {
            return;
        }
    }
    panic!("HTTP/1 fixture request bound exhausted");
}
async fn serve_h2<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    counts: Arc<Counts>,
    behavior: Behavior,
    marker: u8,
    mut close: watch::Receiver<u64>,
) {
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(1)
        .max_header_list_size(8192)
        .max_send_buffer_size(4096);
    let Ok(mut connection) = builder.handshake::<_, Bytes>(stream).await else {
        return;
    };
    let mut held_responses = Vec::with_capacity(1);
    for _ in 0..32 {
        let incoming = tokio::select! {
            _ = close.changed() => {
                connection.graceful_shutdown();
                while connection.accept().await.is_some() {}
                return;
            }
            incoming = connection.accept() => incoming,
        };
        let (request, mut response_sender) = match incoming {
            Some(Ok(pair)) => pair,
            _ => return,
        };
        assert_eq!(request.method(), "GET");
        assert!(request.body().is_end_stream());
        let request = question(request.uri().path_and_query().unwrap().as_str());
        counts.queries.fetch_add(1, Ordering::SeqCst);
        if held(&request) {
            assert!(held_responses.is_empty());
            held_responses.push(response_sender);
            continue;
        }
        let wire = response(&request, behavior, marker);
        let status = if matches!(behavior, Behavior::BadStatus) && bad(&request) {
            503
        } else {
            200
        };
        let partial = matches!(behavior, Behavior::Partial) && bad(&request);
        let head = hyper::http::Response::builder()
            .status(status)
            .header("content-type", "application/dns-message")
            .header("content-length", wire.len())
            .body(())
            .unwrap();
        let Ok(mut body) = response_sender.send_response(head, false) else {
            return;
        };
        if body
            .send_data(
                Bytes::copy_from_slice(if partial { &wire[..5] } else { &wire }),
                true,
            )
            .is_err()
        {
            return;
        }
        if partial {
            drop(body);
            connection.graceful_shutdown();
            while connection.accept().await.is_some() {}
            return;
        }
    }
    panic!("HTTP/2 fixture request bound exhausted");
}
fn query(name: &str, id: u16) -> Message {
    let mut request = Message::query();
    request.metadata.id = id;
    request.add_query(Query::query(
        Name::from_ascii(format!("{name}.http-pool.test.")).unwrap(),
        RecordType::A,
    ));
    request
}
async fn checked(client: &DnsClient, name: &str, id: u16, marker: u8) {
    let reply = client.exchange(query(name, id)).await.unwrap();
    assert_eq!(reply.id, id);
    assert_eq!(reply.answers.len(), 1);
    assert!(matches!(reply.answers[0].data, RData::A(A(ip)) if ip.octets()==[192,0,2,marker]));
}
fn count(value: &AtomicUsize) -> usize {
    value.load(Ordering::SeqCst)
}
async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("HTTP pool fixture deadline")
}
async fn until(mut predicate: impl FnMut() -> bool) {
    bounded(async {
        while !predicate() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

struct Plans {
    destinations: [SocketAddr; 2],
    route: AtomicU64,
    prepares: AtomicUsize,
    connects: Arc<AtomicUsize>,
    legacy: AtomicUsize,
    reject: AtomicBool,
    tokens: Mutex<Vec<Weak<()>>>,
}
impl Plans {
    fn new(first: SocketAddr, second: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            destinations: [first, second],
            route: AtomicU64::new(0),
            prepares: AtomicUsize::new(0),
            connects: Arc::new(AtomicUsize::new(0)),
            legacy: AtomicUsize::new(0),
            reject: AtomicBool::new(false),
            tokens: Mutex::new(Vec::new()),
        })
    }
}
impl DnsDialer for Plans {
    fn connect_tcp(&self, _: SocketAddr) -> DnsFuture<'_, Box<dyn DnsStream>> {
        self.legacy.fetch_add(1, Ordering::SeqCst);
        let address = self.destinations[self.route.load(Ordering::SeqCst) as usize];
        Box::pin(
            async move { Ok(Box::new(TcpStream::connect(address).await?) as Box<dyn DnsStream>) },
        )
    }
    fn connect_udp(&self, _: SocketAddr) -> DnsFuture<'_, Box<dyn DnsDatagram>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP-only synthetic dialer",
            ))
        })
    }
    fn prepare_tcp_target<'a>(
        &'a self,
        target: DnsDialTarget<'a>,
    ) -> DnsFuture<'a, Option<PreparedDnsTcp>> {
        self.prepares.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if self.reject.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "synthetic HTTP route rejected",
                ));
            }
            let route = self.route.load(Ordering::SeqCst);
            let address = self.destinations[route as usize];
            let connects = self.connects.clone();
            let token = Arc::new(());
            self.tokens.lock().unwrap().push(Arc::downgrade(&token));
            Ok(Some(PreparedDnsTcp {
                address: target.address,
                route,
                connect: Box::pin(async move {
                    let _token = token;
                    connects.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(TcpStream::connect(address).await?) as Box<dyn DnsStream>)
                }),
            }))
        })
    }
}
struct Legacy(AtomicUsize);
impl DnsDialer for Legacy {
    fn connect_tcp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsStream>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(
            async move { Ok(Box::new(TcpStream::connect(address).await?) as Box<dyn DnsStream>) },
        )
    }
    fn connect_udp(&self, _: SocketAddr) -> DnsFuture<'_, Box<dyn DnsDatagram>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP-only synthetic dialer",
            ))
        })
    }
}

async fn direct_reuse(protocol: Protocol) {
    let peer = Peer::new(protocol, Behavior::Normal, 7).await;
    let budget = Arc::new(DnsBudget::new());
    let client = peer.client(budget.clone(), None);
    checked(&client, "one", 1, 7).await;
    checked(&client, "two", 2, 7).await;
    assert_eq!(count(&peer.counts.handshakes), 1);
    assert_eq!(count(&peer.counts.queries), 2);
    assert_eq!(budget.available_work(), 16);
    client.shutdown().await;
    until(|| count(&peer.counts.open) == 0).await;
}
#[tokio::test]
async fn direct_http1_reuses_one_tls_session_for_distinct_questions() {
    bounded(direct_reuse(Protocol::H1)).await;
}
#[tokio::test]
async fn direct_http2_reuses_one_tls_session_for_distinct_streams() {
    bounded(direct_reuse(Protocol::H2)).await;
}
#[tokio::test]
async fn prepared_http_rechecks_route_but_drops_unpolled_connector_on_reuse() {
    bounded(async {
        for protocol in [Protocol::H1, Protocol::H2] {
            let peer = Peer::new(protocol, Behavior::Normal, 7).await;
            let plans = Plans::new(peer.address, peer.address);
            let client = peer.client(Arc::new(DnsBudget::new()), Some(plans.clone()));
            checked(&client, "one", 1, 7).await;
            checked(&client, "two", 2, 7).await;
            assert_eq!(count(&plans.prepares), 2);
            assert_eq!(count(&plans.connects), 1);
            assert_eq!(count(&plans.legacy), 0);
            {
                let tokens = plans.tokens.lock().unwrap();
                assert_eq!(tokens.len(), 2);
                assert!(tokens.iter().all(|token| token.upgrade().is_none()));
            }
            assert_eq!(count(&peer.counts.handshakes), 1);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn prepared_route_change_and_reject_cannot_borrow_the_old_http_path() {
    bounded(async {
        for protocol in [Protocol::H1, Protocol::H2] {
            let material = material(protocol);
            let first = Peer::with_material(protocol, Behavior::Normal, 7, material.clone()).await;
            let second = Peer::with_material(protocol, Behavior::Normal, 8, material).await;
            let plans = Plans::new(first.address, second.address);
            let client = first.client(Arc::new(DnsBudget::new()), Some(plans.clone()));
            checked(&client, "one", 1, 7).await;
            plans.route.store(1, Ordering::SeqCst);
            checked(&client, "two", 2, 8).await;
            plans.reject.store(true, Ordering::SeqCst);
            assert_eq!(
                client
                    .exchange(query("rejected", 3))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            plans.reject.store(false, Ordering::SeqCst);
            plans.route.store(0, Ordering::SeqCst);
            checked(&client, "four", 4, 7).await;
            assert_eq!(count(&plans.prepares), 4);
            assert_eq!(count(&plans.connects), 2);
            assert_eq!(count(&plans.legacy), 0);
            assert_eq!(count(&first.counts.handshakes), 1);
            assert_eq!(count(&first.counts.queries), 2);
            assert_eq!(count(&second.counts.handshakes), 1);
            assert_eq!(count(&second.counts.queries), 1);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn legacy_http_dialers_without_prepared_identity_remain_unpooled() {
    bounded(async {
        for protocol in [Protocol::H1, Protocol::H2] {
            let peer = Peer::new(protocol, Behavior::Normal, 7).await;
            let legacy = Arc::new(Legacy(AtomicUsize::new(0)));
            let client = peer.client(Arc::new(DnsBudget::new()), Some(legacy.clone()));
            checked(&client, "one", 1, 7).await;
            checked(&client, "two", 2, 7).await;
            assert_eq!(count(&legacy.0), 2);
            assert_eq!(count(&peer.counts.handshakes), 2);
            assert_eq!(count(&peer.counts.queries), 2);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn cancelling_a_leased_http_query_closes_the_session_and_releases_work() {
    bounded(async {
        for protocol in [Protocol::H1, Protocol::H2] {
            let peer = Peer::new(protocol, Behavior::Normal, 7).await;
            let budget = Arc::new(DnsBudget::new());
            let client = Arc::new(peer.client(budget.clone(), None));
            checked(&client, "warm", 1, 7).await;
            let owner = client.clone();
            let caller =
                tokio::spawn(async move { owner.exchange_in_current_task(query("hold", 2)).await });
            until(|| count(&peer.counts.queries) == 2).await;
            assert_eq!(count(&peer.counts.handshakes), 1);
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            until(|| count(&peer.counts.open) == 0 && budget.available_work() == 16).await;
            checked(&client, "after", 3, 7).await;
            assert_eq!(count(&peer.counts.handshakes), 2);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn idle_http_sessions_expire_after_thirty_seconds_without_another_query() {
    for protocol in [Protocol::H1, Protocol::H2] {
        let peer = Peer::new(protocol, Behavior::Normal, 7).await;
        let client = peer.client(Arc::new(DnsBudget::new()), None);
        bounded(checked(&client, "one", 1, 7)).await;
        assert_eq!(count(&peer.counts.open), 1);
        tokio::task::yield_now().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(29)).await;
        assert_eq!(count(&peer.counts.open), 1);
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::time::resume();
        until(|| count(&peer.counts.open) == 0).await;
        bounded(checked(&client, "two", 2, 7)).await;
        assert_eq!(count(&peer.counts.handshakes), 2);
        client.shutdown().await;
    }
}
#[tokio::test]
async fn idle_server_close_or_goaway_allows_a_fresh_http_session() {
    bounded(async {
        for protocol in [Protocol::H1, Protocol::H2] {
            let peer = Peer::new(protocol, Behavior::Normal, 7).await;
            let client = peer.client(Arc::new(DnsBudget::new()), None);
            checked(&client, "one", 1, 7).await;
            assert_eq!(count(&peer.counts.open), 1);
            peer.close_idle.send_modify(|epoch| *epoch += 1);
            until(|| count(&peer.counts.open) == 0).await;
            checked(&client, "two", 2, 7).await;
            assert_eq!(count(&peer.counts.handshakes), 2);
            assert_eq!(count(&peer.counts.queries), 2);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn invalid_dns_response_is_not_returned_to_the_http_pool() {
    bounded(async {
        for protocol in [Protocol::H1, Protocol::H2] {
            let peer = Peer::new(protocol, Behavior::BadDns, 7).await;
            let client = peer.client(Arc::new(DnsBudget::new()), None);
            for id in 1..=2 {
                assert!(client.exchange(query("bad", id)).await.is_err());
            }
            assert_eq!(count(&peer.counts.handshakes), 2);
            assert_eq!(count(&peer.counts.queries), 2);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn http_status_and_partial_response_are_not_retried_or_reused() {
    bounded(async {
        for protocol in [Protocol::H1, Protocol::H2] {
            for behavior in [Behavior::BadStatus, Behavior::Partial] {
                let peer = Peer::new(protocol, behavior, 7).await;
                let client = peer.client(Arc::new(DnsBudget::new()), None);
                checked(&client, "warm", 1, 7).await;
                assert!(client.exchange(query("bad", 2)).await.is_err());
                checked(&client, "after", 3, 7).await;
                assert_eq!(
                    count(&peer.counts.queries),
                    3,
                    "an HTTP error after response bytes cannot replay its question"
                );
                assert_eq!(count(&peer.counts.handshakes), 2);
                client.shutdown().await;
            }
        }
    })
    .await;
}
#[tokio::test]
async fn complete_dns_servfail_reuses_http_session_without_retrying_the_question() {
    bounded(async {
        for protocol in [Protocol::H1, Protocol::H2] {
            let peer = Peer::new(protocol, Behavior::ServFail, 7).await;
            let client = peer.client(Arc::new(DnsBudget::new()), None);
            for id in 1..=2 {
                assert_eq!(
                    client
                        .exchange(query("failure", id))
                        .await
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::Other
                );
            }
            assert_eq!(count(&peer.counts.handshakes), 1);
            assert_eq!(count(&peer.counts.queries), 2);
            client.shutdown().await;
        }
    })
    .await;
}
struct Paths {
    endpoints: [DnsEndpoint; 2],
    next: AtomicUsize,
}
impl DnsPolicy for Paths {
    fn select(&self, _: &str) -> io::Result<Option<Arc<[DnsEndpoint]>>> {
        Ok(Some(Arc::from([self.endpoints
            [self.next.fetch_add(1, Ordering::SeqCst) % 2]
            .clone()])))
    }
}
#[tokio::test]
async fn distinct_http_paths_do_not_share_the_same_idle_session_key() {
    bounded(async {
        for protocol in [Protocol::H1, Protocol::H2] {
            let peer = Peer::new(protocol, Behavior::Normal, 7).await;
            let paths = Arc::new(Paths {
                endpoints: [
                    peer.endpoint("/dns-query"),
                    peer.endpoint("/alternate-dns-query"),
                ],
                next: AtomicUsize::new(0),
            });
            let client = DnsClient::with_options(
                vec![peer.endpoint("/dns-query")],
                None,
                Arc::new(DnsBudget::new()),
                None,
                DnsClientOptions {
                    tls: Some(peer.material.client.clone()),
                    policy: Some(paths),
                    ..Default::default()
                },
            )
            .unwrap();
            checked(&client, "one", 1, 7).await;
            checked(&client, "two", 2, 7).await;
            checked(&client, "three", 3, 7).await;
            assert_eq!(count(&peer.counts.handshakes), 2);
            assert_eq!(count(&peer.counts.queries), 3);
            client.shutdown().await;
        }
    })
    .await;
}

#[tokio::test]
async fn leased_http1_stale_recovery_uses_the_already_prepared_leaf_once() {
    async fn read_question<S: AsyncRead + Unpin>(stream: &mut S) -> Message {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
            assert!(head.len() <= 8192);
        }
        let mut fields = [httparse::EMPTY_HEADER; 32];
        let mut parsed = httparse::Request::new(&mut fields);
        assert!(parsed.parse(&head).unwrap().is_complete());
        assert_eq!(parsed.method, Some("GET"));
        question(parsed.path.unwrap())
    }
    async fn answer<S: AsyncWrite + Unpin>(stream: &mut S, request: &Message) {
        let wire = response(request, Behavior::Normal, 7);
        stream
            .write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n", wire.len()).as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(&wire).await.unwrap();
        stream.flush().await.unwrap();
    }
    bounded(async {
        let material = material(Protocol::H1);
        let other = Peer::with_material(Protocol::H1, Behavior::Normal, 8, material.clone()).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let plans = Plans::new(address, other.address);
        let counts = Arc::new(Counts::default());
        let observed = counts.clone();
        let ledger = Arc::new(Mutex::new(Vec::new()));
        let observed_ledger = ledger.clone();
        let acceptor = TlsAcceptor::from(material.server.clone());
        let (second_seen, second_ready) = tokio::sync::oneshot::channel();
        let (close_old, release_old) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            observed.accepted.fetch_add(1, Ordering::SeqCst);
            observed.open.fetch_add(1, Ordering::SeqCst);
            let first_open = Open(observed.clone());
            let mut first = acceptor.accept(socket).await.unwrap();
            assert_eq!(
                first.get_ref().1.server_name(),
                Some("resolver.http-pool.test")
            );
            observed.handshakes.fetch_add(1, Ordering::SeqCst);
            let warm = read_question(&mut first).await;
            observed.queries.fetch_add(1, Ordering::SeqCst);
            observed_ledger
                .lock()
                .unwrap()
                .push(warm.queries[0].name().to_ascii());
            answer(&mut first, &warm).await;
            let second = read_question(&mut first).await;
            observed.queries.fetch_add(1, Ordering::SeqCst);
            observed_ledger
                .lock()
                .unwrap()
                .push(second.queries[0].name().to_ascii());
            // The second request has already leased this connection and sent
            // its full GET. Do not return any HTTP plaintext for this request.
            second_seen.send(()).unwrap();
            release_old.await.unwrap();
            first.shutdown().await.unwrap();
            drop(first);
            drop(first_open);

            let (socket, _) = listener.accept().await.unwrap();
            observed.accepted.fetch_add(1, Ordering::SeqCst);
            observed.open.fetch_add(1, Ordering::SeqCst);
            let _second_open = Open(observed.clone());
            let mut replacement = acceptor.accept(socket).await.unwrap();
            assert_eq!(
                replacement.get_ref().1.server_name(),
                Some("resolver.http-pool.test")
            );
            observed.handshakes.fetch_add(1, Ordering::SeqCst);
            let retried = read_question(&mut replacement).await;
            observed.queries.fetch_add(1, Ordering::SeqCst);
            observed_ledger
                .lock()
                .unwrap()
                .push(retried.queries[0].name().to_ascii());
            assert_eq!(retried.queries, second.queries);
            answer(&mut replacement, &retried).await;
            let closed = replacement.read(&mut [0; 1]).await;
            assert!(
                matches!(closed, Ok(0))
                    || closed.is_err_and(|error| matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ))
            );
        });
        let budget = Arc::new(DnsBudget::new());
        let client = Arc::new(
            DnsClient::with_options(
                vec![DnsEndpoint::Https(Arc::new(DohEndpoint {
                    host: "resolver.http-pool.test".into(),
                    port: address.port(),
                    ip: Some(address.ip()),
                    authority: format!("resolver.http-pool.test:{}", address.port()),
                    path: "/dns-query".into(),
                }))],
                None,
                budget.clone(),
                Some(plans.clone()),
                DnsClientOptions {
                    tls: Some(material.client),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        checked(&client, "warm", 1, 7).await;
        let owner = client.clone();
        let caller = tokio::spawn(async move {
            checked(&owner, "second", 2, 7).await;
        });
        second_ready.await.unwrap();
        assert_eq!(count(&plans.prepares), 2);
        assert_eq!(count(&plans.connects), 1);
        // A fresh decision now would select the other peer. Recovery must use
        // the original attempt's captured leaf rather than prepare again.
        plans.route.store(1, Ordering::SeqCst);
        close_old.send(()).unwrap();
        caller.await.unwrap();
        assert_eq!(count(&plans.prepares), 2);
        assert_eq!(count(&plans.connects), 2);
        assert_eq!(count(&plans.legacy), 0);
        assert_eq!(count(&other.counts.accepted), 0);
        assert_eq!(count(&counts.accepted), 2);
        assert_eq!(count(&counts.handshakes), 2);
        assert_eq!(count(&counts.queries), 3);
        assert_eq!(
            ledger.lock().unwrap().as_slice(),
            [
                "warm.http-pool.test.",
                "second.http-pool.test.",
                "second.http-pool.test."
            ]
        );
        assert_eq!(budget.available_work(), 16);
        client.shutdown().await;
        server.await.unwrap();
        assert_eq!(count(&counts.open), 0);
        assert_eq!(count(&other.counts.open), 0);
    })
    .await;
}
