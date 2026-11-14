//! A routed attempt must choose its identity before it can borrow an idle stream.
use super::{
    DnsBudget, DnsClient, DnsClientOptions, DnsDatagram, DnsDialTarget, DnsDialer, DnsEndpoint,
    DnsFuture, DnsProtocol, DnsStream, DotEndpoint, PreparedDnsTcp,
};
use crate::TlsClient;
use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{rdata::A, Name, RData, Record, RecordType},
};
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
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsAcceptor;

const WAIT: Duration = Duration::from_secs(8);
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
    counts: Arc<Counts>,
    tls: Option<Arc<TlsClient>>,
    task: JoinHandle<()>,
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
fn material() -> (Arc<TlsClient>, TlsAcceptor) {
    let generated =
        rcgen::generate_simple_self_signed(vec!["resolver.prepared.test".into()]).unwrap();
    let certificate = generated.cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate],
                PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
            )
            .unwrap();
    (
        Arc::new(TlsClient::from_roots(roots).unwrap()),
        TlsAcceptor::from(Arc::new(config)),
    )
}
impl Peer {
    async fn start(encrypted: bool, marker: u8, close_after_reply: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let counts = Arc::new(Counts::default());
        let (tls, acceptor) = if encrypted {
            let (tls, acceptor) = material();
            (Some(tls), Some(acceptor))
        } else {
            (None, None)
        };
        let observed = counts.clone();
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
                        children.spawn(async move {
                            let _open = Open(counts.clone());
                            if let Some(acceptor) = acceptor {
                                // Certificate rejection is an expected negative path.
                                if let Ok(stream) = acceptor.accept(socket).await {
                                    assert_eq!(stream.get_ref().1.server_name(), Some("resolver.prepared.test"));
                                    assert!(stream.get_ref().1.alpn_protocol().is_none());
                                    counts.handshakes.fetch_add(1, Ordering::SeqCst);
                                    serve(stream, counts, marker, close_after_reply).await;
                                }
                            } else {
                                serve(socket, counts, marker, close_after_reply).await;
                            }
                        });
                    }
                    joined = children.join_next(), if !children.is_empty() => {
                        joined.unwrap().unwrap();
                    }
                }
            }
        });
        Self {
            address,
            counts,
            tls,
            task,
        }
    }
    fn endpoint(&self) -> DnsEndpoint {
        match &self.tls {
            Some(_) => DnsEndpoint::Tls(Arc::new(DotEndpoint {
                host: "resolver.prepared.test".into(),
                port: self.address.port(),
                ip: Some(self.address.ip()),
            })),
            None => DnsEndpoint::new(self.address, DnsProtocol::Tcp).unwrap(),
        }
    }
    fn client(&self, budget: Arc<DnsBudget>, dialer: Arc<dyn DnsDialer>) -> DnsClient {
        DnsClient::with_options(
            vec![self.endpoint()],
            None,
            budget,
            Some(dialer),
            DnsClientOptions {
                tls: self.tls.clone(),
                ..Default::default()
            },
        )
        .unwrap()
    }
}
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    counts: Arc<Counts>,
    marker: u8,
    close_after_reply: bool,
) {
    for _ in 0..32 {
        let length = match stream.read_u16().await {
            Ok(length) => usize::from(length),
            Err(_) => return,
        };
        assert!((12..=4096).contains(&length));
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await.unwrap();
        let request = Message::from_vec(&bytes).unwrap();
        counts.queries.fetch_add(1, Ordering::SeqCst);
        if request.queries[0].name().to_ascii().starts_with("hold.") {
            let result = stream.read(&mut [0; 1]).await;
            assert!(
                matches!(result, Ok(0))
                    || result.is_err_and(|error| matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ))
            );
            return;
        }
        let mut reply = Message::response(request.id, request.op_code);
        reply.queries = request.queries;
        reply.metadata.recursion_available = true;
        reply.add_answer(Record::from_rdata(
            reply.queries[0].name().clone(),
            0,
            RData::A(A(Ipv4Addr::new(192, 0, 2, marker))),
        ));
        let wire = reply.to_vec().unwrap();
        stream.write_u16(wire.len() as u16).await.unwrap();
        for chunk in wire.chunks(3) {
            stream.write_all(chunk).await.unwrap();
        }
        stream.flush().await.unwrap();
        if close_after_reply {
            return;
        }
    }
    panic!("prepared DNS fixture request limit exhausted");
}
fn query(name: &str, id: u16) -> Message {
    let mut query = Message::query();
    query.metadata.id = id;
    query.add_query(Query::query(
        Name::from_ascii(format!("{name}.prepared.test.")).unwrap(),
        RecordType::A,
    ));
    query
}
async fn checked(client: &DnsClient, name: &str, id: u16, marker: u8) {
    let answer = client.exchange(query(name, id)).await.unwrap();
    assert_eq!(answer.id, id);
    assert_eq!(answer.answers.len(), 1);
    assert!(matches!(answer.answers[0].data, RData::A(A(ip)) if ip.octets()==[192,0,2,marker]));
}
async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("prepared DNS fixture deadline")
}
async fn until(mut ready: impl FnMut() -> bool) {
    bounded(async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}
fn count(value: &AtomicUsize) -> usize {
    value.load(Ordering::SeqCst)
}

struct Plans {
    destinations: [SocketAddr; 2],
    route: Arc<AtomicU64>,
    prepared: AtomicUsize,
    connected: Arc<AtomicUsize>,
    legacy: AtomicUsize,
    reject: AtomicBool,
    fail_connect: Arc<AtomicBool>,
    flip_when_connecting: Arc<AtomicBool>,
    tokens: Mutex<Vec<Weak<()>>>,
}
impl Plans {
    fn new(first: SocketAddr, second: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            destinations: [first, second],
            route: Arc::new(AtomicU64::new(0)),
            prepared: AtomicUsize::new(0),
            connected: Arc::new(AtomicUsize::new(0)),
            legacy: AtomicUsize::new(0),
            reject: AtomicBool::new(false),
            fail_connect: Arc::new(AtomicBool::new(false)),
            flip_when_connecting: Arc::new(AtomicBool::new(false)),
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
                "synthetic TCP-only dialer",
            ))
        })
    }
    fn prepare_tcp_target<'a>(
        &'a self,
        target: DnsDialTarget<'a>,
    ) -> DnsFuture<'a, Option<PreparedDnsTcp>> {
        self.prepared.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if self.reject.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "synthetic route rejected",
                ));
            }
            let route = self.route.load(Ordering::SeqCst);
            let destination = self.destinations[route as usize];
            let connected = self.connected.clone();
            let fail = self.fail_connect.clone();
            let flip = self.flip_when_connecting.clone();
            let selection = self.route.clone();
            let token = Arc::new(());
            self.tokens.lock().unwrap().push(Arc::downgrade(&token));
            Ok(Some(PreparedDnsTcp {
                address: target.address,
                route,
                connect: Box::pin(async move {
                    let _token = token;
                    connected.fetch_add(1, Ordering::SeqCst);
                    if flip.load(Ordering::SeqCst) {
                        selection.store(1, Ordering::SeqCst);
                    }
                    if fail.load(Ordering::SeqCst) {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "synthetic prepared connection failure",
                        ));
                    }
                    Ok(Box::new(TcpStream::connect(destination).await?) as Box<dyn DnsStream>)
                }),
            }))
        })
    }
}

#[tokio::test]
async fn prepared_tcp_decides_each_attempt_but_connects_only_once() {
    bounded(async {
        let peer = Peer::start(false, 7, false).await;
        let plans = Plans::new(peer.address, peer.address);
        let budget = Arc::new(DnsBudget::new());
        let client = peer.client(budget.clone(), plans.clone());
        checked(&client, "one", 1, 7).await;
        checked(&client, "two", 2, 7).await;
        assert_eq!(count(&plans.prepared), 2);
        assert_eq!(count(&plans.connected), 1);
        assert_eq!(count(&plans.legacy), 0);
        assert_eq!(count(&peer.counts.accepted), 1);
        assert_eq!(count(&peer.counts.queries), 2);
        assert_eq!(budget.available_work(), 16);
        client.shutdown().await;
        until(|| count(&peer.counts.open) == 0).await;
    })
    .await;
}
#[tokio::test]
async fn prepared_dot_decides_each_attempt_but_authenticates_only_once() {
    bounded(async {
        let peer = Peer::start(true, 7, false).await;
        let plans = Plans::new(peer.address, peer.address);
        let client = peer.client(Arc::new(DnsBudget::new()), plans.clone());
        checked(&client, "one", 1, 7).await;
        checked(&client, "two", 2, 7).await;
        assert_eq!(count(&plans.prepared), 2);
        assert_eq!(count(&plans.connected), 1);
        assert_eq!(count(&plans.legacy), 0);
        assert_eq!(count(&peer.counts.handshakes), 1);
        assert_eq!(count(&peer.counts.queries), 2);
        client.shutdown().await;
        until(|| count(&peer.counts.open) == 0).await;
    })
    .await;
}
#[tokio::test]
async fn route_identity_separates_tunnels_to_the_same_dns_endpoint() {
    bounded(async {
        let first = Peer::start(false, 7, false).await;
        let second = Peer::start(false, 8, false).await;
        let plans = Plans::new(first.address, second.address);
        let client = first.client(Arc::new(DnsBudget::new()), plans.clone());
        checked(&client, "one", 1, 7).await;
        plans.route.store(1, Ordering::SeqCst);
        checked(&client, "two", 2, 8).await;
        plans.route.store(0, Ordering::SeqCst);
        checked(&client, "three", 3, 7).await;
        assert_eq!(count(&plans.prepared), 3);
        assert_eq!(count(&plans.connected), 2);
        assert_eq!(count(&plans.legacy), 0);
        assert_eq!(count(&first.counts.accepted), 1);
        assert_eq!(count(&first.counts.queries), 2);
        assert_eq!(count(&second.counts.accepted), 1);
        assert_eq!(count(&second.counts.queries), 1);
        client.shutdown().await;
        until(|| count(&first.counts.open) == 0 && count(&second.counts.open) == 0).await;
    })
    .await;
}
#[tokio::test]
async fn prepare_error_cannot_borrow_idle_or_fall_back_to_legacy_connect() {
    bounded(async {
        for encrypted in [false, true] {
            let peer = Peer::start(encrypted, 7, false).await;
            let plans = Plans::new(peer.address, peer.address);
            let client = peer.client(Arc::new(DnsBudget::new()), plans.clone());
            checked(&client, "one", 1, 7).await;
            plans.reject.store(true, Ordering::SeqCst);
            assert_eq!(
                client
                    .exchange(query("rejected", 2))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(count(&plans.prepared), 2);
            assert_eq!(count(&plans.connected), 1);
            assert_eq!(count(&plans.legacy), 0);
            assert_eq!(count(&peer.counts.queries), 1);
            plans.reject.store(false, Ordering::SeqCst);
            checked(&client, "after", 3, 7).await;
            assert_eq!(count(&plans.prepared), 3);
            assert_eq!(count(&plans.connected), 1);
            client.shutdown().await;
        }
    })
    .await;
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
                "synthetic TCP-only dialer",
            ))
        })
    }
}
#[tokio::test]
async fn default_none_preparation_preserves_legacy_nonpooled_dialers() {
    bounded(async {
        for encrypted in [false, true] {
            let peer = Peer::start(encrypted, 7, false).await;
            let dialer = Arc::new(Legacy(AtomicUsize::new(0)));
            let client = peer.client(Arc::new(DnsBudget::new()), dialer.clone());
            checked(&client, "one", 1, 7).await;
            checked(&client, "two", 2, 7).await;
            assert_eq!(count(&dialer.0), 2);
            assert_eq!(count(&peer.counts.accepted), 2);
            assert_eq!(count(&peer.counts.queries), 2);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn stale_recovery_consumes_the_existing_plan_without_selecting_again() {
    bounded(async {
        for encrypted in [false, true] {
            let first = Peer::start(encrypted, 7, true).await;
            let second = Peer::start(encrypted, 8, false).await;
            let plans = Plans::new(first.address, second.address);
            let client = first.client(Arc::new(DnsBudget::new()), plans.clone());
            checked(&client, "one", 1, 7).await;
            until(|| count(&first.counts.open) == 0).await;
            plans.flip_when_connecting.store(true, Ordering::SeqCst);
            checked(&client, "two", 2, 7).await;
            assert_eq!(plans.route.load(Ordering::SeqCst), 1);
            assert_eq!(count(&plans.prepared), 2);
            assert_eq!(count(&plans.connected), 2);
            assert_eq!(count(&plans.legacy), 0);
            assert_eq!(count(&first.counts.accepted), 2);
            assert_eq!(count(&first.counts.queries), 2);
            assert_eq!(count(&second.counts.accepted), 0);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn idle_stream_does_not_retain_an_unpolled_prepared_connector() {
    bounded(async {
        for encrypted in [false, true] {
            let peer = Peer::start(encrypted, 7, false).await;
            let plans = Plans::new(peer.address, peer.address);
            let client = peer.client(Arc::new(DnsBudget::new()), plans.clone());
            checked(&client, "one", 1, 7).await;
            checked(&client, "two", 2, 7).await;
            {
                let tokens = plans.tokens.lock().unwrap();
                assert_eq!(tokens.len(), 2);
                assert!(
                    tokens.iter().all(|token| token.upgrade().is_none()),
                    "idle stream cannot retain a query plan or its owner"
                );
            }
            assert_eq!(count(&plans.connected), 1);
            assert_eq!(count(&peer.counts.open), 1);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn a_fresh_prepared_connect_failure_is_not_retried_or_failed_open() {
    bounded(async {
        let peer = Peer::start(false, 7, false).await;
        let plans = Plans::new(peer.address, peer.address);
        let budget = Arc::new(DnsBudget::new());
        let client = peer.client(budget.clone(), plans.clone());
        plans.fail_connect.store(true, Ordering::SeqCst);
        assert_eq!(
            client
                .exchange(query("failed", 1))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(count(&plans.prepared), 1);
        assert_eq!(count(&plans.connected), 1);
        assert_eq!(count(&plans.legacy), 0);
        assert_eq!(count(&peer.counts.accepted), 0);
        assert_eq!(budget.available_work(), 16);
        plans.fail_connect.store(false, Ordering::SeqCst);
        checked(&client, "after", 2, 7).await;
        assert_eq!(count(&plans.prepared), 2);
        assert_eq!(count(&plans.connected), 2);
        client.shutdown().await;
    })
    .await;
}
#[tokio::test]
async fn cancelling_a_leased_prepared_stream_releases_capacity_and_discards_it() {
    bounded(async {
        for encrypted in [false, true] {
            let peer = Peer::start(encrypted, 7, false).await;
            let plans = Plans::new(peer.address, peer.address);
            let budget = Arc::new(DnsBudget::new());
            let client = Arc::new(peer.client(budget.clone(), plans.clone()));
            checked(&client, "warm", 1, 7).await;
            let owner = client.clone();
            let caller =
                tokio::spawn(async move { owner.exchange_in_current_task(query("hold", 2)).await });
            until(|| count(&peer.counts.queries) == 2).await;
            assert_eq!(count(&plans.prepared), 2);
            assert_eq!(count(&plans.connected), 1);
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            until(|| count(&peer.counts.open) == 0 && budget.available_work() == 16).await;
            checked(&client, "after", 3, 7).await;
            assert_eq!(count(&plans.prepared), 3);
            assert_eq!(count(&plans.connected), 2);
            assert_eq!(count(&plans.legacy), 0);
            client.shutdown().await;
        }
    })
    .await;
}
#[tokio::test]
async fn prepared_dot_certificate_failure_never_falls_back_or_sends_dns() {
    bounded(async {
        let peer = Peer::start(true, 7, false).await;
        let plans = Plans::new(peer.address, peer.address);
        let budget = Arc::new(DnsBudget::new());
        let client = DnsClient::with_options(
            vec![peer.endpoint()],
            None,
            budget.clone(),
            Some(plans.clone()),
            DnsClientOptions {
                tls: Some(Arc::new(
                    TlsClient::from_roots(RootCertStore::empty()).unwrap(),
                )),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(client.exchange(query("untrusted", 1)).await.is_err());
        assert_eq!(count(&plans.prepared), 1);
        assert_eq!(count(&plans.connected), 1);
        assert_eq!(count(&plans.legacy), 0);
        assert_eq!(count(&peer.counts.accepted), 1);
        assert_eq!(count(&peer.counts.queries), 0);
        assert_eq!(budget.available_work(), 16);
        client.shutdown().await;
        until(|| count(&peer.counts.open) == 0).await;
    })
    .await;
}
