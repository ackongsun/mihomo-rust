//! Public-API lifecycle checks for bounded, direct DNS stream reuse.
use super::{
    DnsBudget, DnsClient, DnsClientOptions, DnsDatagram, DnsDialer, DnsEndpoint, DnsFuture,
    DnsPolicy, DnsProtocol, DnsStream, DotEndpoint,
};
use crate::TlsClient;
use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{rdata::A, Name, RData, Record, RecordType};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Copy)]
enum Behavior {
    Normal,
    ServFail,
    Discard,
    Truncated,
    HalfResponse,
    CloseAfterResponse,
}
#[derive(Default)]
struct Counts {
    accepted: AtomicUsize,
    handshakes: AtomicUsize,
    queries: AtomicUsize,
    open: AtomicUsize,
    eof: AtomicUsize,
    sni: Mutex<Vec<Option<String>>>,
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
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![
        "first.pool.test".into(),
        "second.pool.test".into(),
        "127.0.0.1".into(),
    ])
    .unwrap()
    .self_signed(&key)
    .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    let server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
    (
        Arc::new(TlsClient::from_roots(roots).unwrap()),
        TlsAcceptor::from(Arc::new(server)),
    )
}
impl Peer {
    async fn start(encrypted: bool, behavior: Behavior) -> Self {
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
                    accepted = listener.accept() => {
                        let (socket, _) = accepted.unwrap();
                        observed.accepted.fetch_add(1, Ordering::SeqCst);
                        observed.open.fetch_add(1, Ordering::SeqCst);
                        let counts = observed.clone();
                        let acceptor = acceptor.clone();
                        children.spawn(async move {
                            let _open = Open(counts.clone());
                            if let Some(acceptor) = acceptor {
                                // A rejected synthetic CA is an expected fixture outcome.
                                if let Ok(stream) = acceptor.accept(socket).await {
                                    counts.handshakes.fetch_add(1, Ordering::SeqCst);
                                    counts.sni.lock().unwrap().push(stream.get_ref().1.server_name().map(str::to_owned));
                                    serve(stream, counts, behavior).await;
                                }
                            } else {
                                serve(socket, counts, behavior).await;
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
    fn endpoint(&self, host: &str) -> DnsEndpoint {
        if self.tls.is_some() {
            DnsEndpoint::Tls(Arc::new(DotEndpoint {
                host: host.into(),
                port: self.address.port(),
                ip: Some(self.address.ip()),
            }))
        } else {
            DnsEndpoint::new(self.address, DnsProtocol::Tcp).unwrap()
        }
    }
    fn client(&self, budget: Arc<DnsBudget>) -> DnsClient {
        DnsClient::with_options(
            vec![self.endpoint("first.pool.test")],
            None,
            budget,
            None,
            DnsClientOptions {
                tls: self.tls.clone(),
                ..Default::default()
            },
        )
        .unwrap()
    }
}
fn query(name: &str, id: u16) -> Message {
    let mut request = Message::query();
    request.metadata.id = id;
    request.add_query(Query::query(
        Name::from_ascii(format!("{name}.pool.test.")).unwrap(),
        RecordType::A,
    ));
    request
}
fn answer(request: &Message, behavior: Behavior) -> Message {
    let mut reply = Message::response(request.id, request.op_code);
    reply.queries = request.queries.clone();
    reply.metadata.recursion_available = true;
    if matches!(behavior, Behavior::ServFail) {
        reply.metadata.response_code = ResponseCode::ServFail;
    } else {
        reply.add_answer(Record::from_rdata(
            request.queries[0].name().clone(),
            0,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 8))),
        ));
    }
    reply.metadata.truncation = matches!(behavior, Behavior::Truncated);
    reply
}
fn frame(message: &Message) -> Vec<u8> {
    let wire = message.to_vec().unwrap();
    let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
    framed.extend(wire);
    framed
}
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    counts: Arc<Counts>,
    behavior: Behavior,
) {
    loop {
        let length = match stream.read_u16().await {
            Ok(length) => usize::from(length),
            Err(_) => {
                counts.eof.fetch_add(1, Ordering::SeqCst);
                return;
            }
        };
        assert!((12..=4096).contains(&length));
        let mut wire = vec![0; length];
        if stream.read_exact(&mut wire).await.is_err() {
            return;
        }
        let request = Message::from_vec(&wire).unwrap();
        counts.queries.fetch_add(1, Ordering::SeqCst);
        if request.queries[0].name().to_ascii().starts_with("hold.") {
            // Holding the answer makes cancellation and leased socket ownership observable.
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap_or(0), 0);
            counts.eof.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let response = answer(&request, behavior);
        if matches!(behavior, Behavior::HalfResponse)
            && !request.queries[0].name().to_ascii().starts_with("warm.")
        {
            // One response byte makes a reused-stream retry unsafe.
            stream.write_all(&frame(&response)[..1]).await.unwrap();
            stream.flush().await.unwrap();
            return;
        }
        let mut framed = Vec::new();
        if matches!(behavior, Behavior::Discard) {
            let mut wrong = response.clone();
            wrong.metadata.id ^= 1;
            framed.extend(frame(&wrong));
        }
        framed.extend(frame(&response));
        // Exercise split prefixes/bodies on both fresh and reused streams.
        for chunk in framed.chunks(3) {
            if stream.write_all(chunk).await.is_err() {
                return;
            }
        }
        if stream.flush().await.is_err() {
            return;
        }
        if matches!(behavior, Behavior::CloseAfterResponse) {
            return;
        }
    }
}
async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(8), future)
        .await
        .expect("DNS pool fixture deadline")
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
async fn checked(client: &DnsClient, name: &str, id: u16) {
    let reply = client.exchange(query(name, id)).await.unwrap();
    assert_eq!(reply.id, id);
    assert_eq!(reply.answers.len(), 1);
}

#[tokio::test]
async fn tcp_reuses_one_connection_for_distinct_fragmented_responses() {
    bounded(async {
        let peer = Peer::start(false, Behavior::Normal).await;
        let budget = Arc::new(DnsBudget::new());
        let client = peer.client(budget.clone());
        checked(&client, "one", 11).await;
        checked(&client, "two", 22).await;
        assert_eq!(count(&peer.counts.accepted), 1);
        assert_eq!(count(&peer.counts.queries), 2);
        assert_eq!(
            budget.available_work(),
            16,
            "idle streams must not retain network work"
        );
        client.shutdown().await;
        until(|| count(&peer.counts.open) == 0).await;
    })
    .await;
}

#[tokio::test]
async fn dot_reuses_one_verified_handshake_for_distinct_questions() {
    bounded(async {
        let peer = Peer::start(true, Behavior::Normal).await;
        let client = peer.client(Arc::new(DnsBudget::new()));
        checked(&client, "one", 11).await;
        checked(&client, "two", 22).await;
        assert_eq!(count(&peer.counts.accepted), 1);
        assert_eq!(count(&peer.counts.handshakes), 1);
        assert_eq!(count(&peer.counts.queries), 2);
        client.shutdown().await;
        until(|| count(&peer.counts.open) == 0).await;
    })
    .await;
}

struct Alternate {
    endpoints: [DnsEndpoint; 2],
    next: AtomicUsize,
}
impl DnsPolicy for Alternate {
    fn select(&self, _: &str) -> io::Result<Option<Arc<[DnsEndpoint]>>> {
        Ok(Some(Arc::from([self.endpoints
            [self.next.fetch_add(1, Ordering::SeqCst) % 2]
            .clone()])))
    }
}
#[tokio::test]
async fn pools_isolate_clients_sni_and_verified_trust_even_with_shared_budget() {
    bounded(async {
        let peer = Peer::start(true, Behavior::Normal).await;
        let budget = Arc::new(DnsBudget::new());
        let first = peer.client(budget.clone());
        let second = peer.client(budget.clone());
        checked(&first, "first", 1).await;
        checked(&second, "second", 2).await;
        assert_eq!(
            count(&peer.counts.accepted),
            2,
            "clients cannot borrow one another's authenticated streams"
        );
        let policy = Arc::new(Alternate {
            endpoints: [
                peer.endpoint("first.pool.test"),
                peer.endpoint("second.pool.test"),
            ],
            next: AtomicUsize::new(0),
        });
        let selected = DnsClient::with_options(
            vec![peer.endpoint("first.pool.test")],
            None,
            budget.clone(),
            None,
            DnsClientOptions {
                tls: peer.tls.clone(),
                policy: Some(policy),
                ..Default::default()
            },
        )
        .unwrap();
        checked(&selected, "third", 3).await;
        checked(&selected, "fourth", 4).await;
        checked(&selected, "fifth", 5).await;
        assert_eq!(
            count(&peer.counts.accepted),
            4,
            "SNI is part of the per-client connection identity"
        );
        assert_eq!(
            peer.counts.sni.lock().unwrap().as_slice(),
            &[
                Some("first.pool.test".into()),
                Some("first.pool.test".into()),
                Some("first.pool.test".into()),
                Some("second.pool.test".into()),
            ]
        );
        let untrusted = DnsClient::with_options(
            vec![peer.endpoint("first.pool.test")],
            None,
            budget,
            None,
            DnsClientOptions {
                tls: Some(Arc::new(
                    TlsClient::from_roots(RootCertStore::empty()).unwrap(),
                )),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(untrusted.exchange(query("untrusted", 6)).await.is_err());
        assert_eq!(
            count(&peer.counts.queries),
            5,
            "new trust policy must be verified before DNS bytes"
        );
        first.shutdown().await;
        second.shutdown().await;
        selected.shutdown().await;
        untrusted.shutdown().await;
        until(|| count(&peer.counts.open) == 0).await;
    })
    .await;
}

#[tokio::test]
async fn complete_servfail_reuses_stream_without_retrying_the_answer() {
    bounded(async {
        for encrypted in [false, true] {
            let peer = Peer::start(encrypted, Behavior::ServFail).await;
            let client = peer.client(Arc::new(DnsBudget::new()));
            assert!(client.exchange(query("one", 1)).await.is_err());
            assert!(client.exchange(query("two", 2)).await.is_err());
            assert_eq!(
                count(&peer.counts.queries),
                2,
                "SERVFAIL is not a transport retry"
            );
            assert_eq!(count(&peer.counts.accepted), 1);
            client.shutdown().await;
        }
    })
    .await;
}

#[tokio::test]
async fn discarded_or_truncated_responses_do_not_return_streams_to_idle_pool() {
    bounded(async {
        for encrypted in [false, true] {
            for behavior in [Behavior::Discard, Behavior::Truncated] {
                let peer = Peer::start(encrypted, behavior).await;
                let client = peer.client(Arc::new(DnsBudget::new()));
                checked(&client, "one", 1).await;
                checked(&client, "two", 2).await;
                assert_eq!(count(&peer.counts.accepted), 2);
                assert_eq!(count(&peer.counts.queries), 2);
                until(|| count(&peer.counts.open) == 0).await;
                client.shutdown().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn cancelling_current_task_closes_a_leased_stream_and_redials_next_time() {
    bounded(async {
        for encrypted in [false, true] {
            let peer = Peer::start(encrypted, Behavior::Normal).await;
            let budget = Arc::new(DnsBudget::new());
            let client = Arc::new(peer.client(budget.clone()));
            checked(&client, "warm", 1).await;
            let owner = client.clone();
            let caller =
                tokio::spawn(async move { owner.exchange_in_current_task(query("hold", 2)).await });
            until(|| count(&peer.counts.queries) == 2).await;
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            until(|| count(&peer.counts.open) == 0 && budget.available_work() == 16).await;
            checked(&client, "after", 3).await;
            assert_eq!(count(&peer.counts.accepted), 2);
            client.shutdown().await;
        }
    })
    .await;
}

#[tokio::test]
async fn cancelling_public_caller_keeps_owned_stream_and_capacity_until_shutdown() {
    bounded(async {
        let peer = Peer::start(false, Behavior::Normal).await;
        let budget = Arc::new(DnsBudget::new());
        let client = Arc::new(peer.client(budget.clone()));
        checked(&client, "warm", 1).await;
        let owner = client.clone();
        let caller = tokio::spawn(async move { owner.exchange(query("hold", 2)).await });
        until(|| count(&peer.counts.queries) == 2).await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_eq!(budget.available_work(), 15);
        assert_eq!(count(&peer.counts.open), 1);
        assert_eq!(count(&peer.counts.accepted), 1);
        client.shutdown().await;
        until(|| count(&peer.counts.open) == 0 && budget.available_work() == 16).await;
    })
    .await;
}

#[tokio::test]
async fn remote_idle_close_recovers_once_with_one_new_connection() {
    bounded(async {
        for encrypted in [false, true] {
            let peer = Peer::start(encrypted, Behavior::CloseAfterResponse).await;
            let client = peer.client(Arc::new(DnsBudget::new()));
            checked(&client, "one", 1).await;
            until(|| count(&peer.counts.open) == 0).await;
            checked(&client, "two", 2).await;
            assert_eq!(count(&peer.counts.accepted), 2);
            assert_eq!(count(&peer.counts.queries), 2);
            client.shutdown().await;
        }
    })
    .await;
}

#[tokio::test]
async fn partial_response_on_a_leased_stream_is_never_replayed() {
    bounded(async {
        for encrypted in [false, true] {
            let peer = Peer::start(encrypted, Behavior::HalfResponse).await;
            let budget = Arc::new(DnsBudget::new());
            let client = peer.client(budget.clone());
            checked(&client, "warm", 1).await;
            assert!(client.exchange(query("partial", 2)).await.is_err());
            assert_eq!(
                count(&peer.counts.accepted),
                1,
                "a partial response on a leased stream cannot be replayed"
            );
            assert_eq!(count(&peer.counts.queries), 2);
            assert_eq!(budget.available_work(), 16);
            client.shutdown().await;
        }
    })
    .await;
}

#[tokio::test]
async fn idle_streams_expire_actively_after_thirty_seconds_without_new_queries() {
    for encrypted in [false, true] {
        let peer = Peer::start(encrypted, Behavior::Normal).await;
        let client = peer.client(Arc::new(DnsBudget::new()));
        checked(&client, "one", 1).await;
        assert_eq!(count(&peer.counts.open), 1);
        tokio::task::yield_now().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(29)).await;
        assert_eq!(count(&peer.counts.open), 1);
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::time::resume();
        until(|| count(&peer.counts.open) == 0).await;
        checked(&client, "two", 2).await;
        assert_eq!(count(&peer.counts.accepted), 2);
        client.shutdown().await;
    }
}

#[tokio::test]
async fn shutdown_and_drop_close_idle_and_in_use_streams_without_closing_shared_budget() {
    bounded(async {
        for encrypted in [false, true] {
            for drop_owner in [false, true] {
                let peer = Peer::start(encrypted, Behavior::Normal).await;
                let budget = Arc::new(DnsBudget::new());
                let idle = peer.client(budget.clone());
                let busy = Arc::new(peer.client(budget.clone()));
                checked(&idle, "idle", 1).await;
                let owner = busy.clone();
                let caller = tokio::spawn(async move { owner.exchange(query("hold", 2)).await });
                until(|| count(&peer.counts.queries) == 2).await;
                assert_eq!(count(&peer.counts.open), 2);
                caller.abort();
                let _ = caller.await;
                if !drop_owner {
                    idle.shutdown().await;
                    busy.shutdown().await;
                }
                drop(idle);
                drop(busy);
                until(|| count(&peer.counts.open) == 0 && budget.available_work() == 16).await;
                let survivor = peer.client(budget);
                checked(&survivor, "survivor", 3).await;
                survivor.shutdown().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn independent_roles_share_eight_idle_slots_and_keep_all_network_slots_available() {
    bounded(async {
        let peer = Peer::start(false, Behavior::Normal).await;
        let budget = Arc::new(DnsBudget::new());
        let mut clients = Vec::new();
        for id in 0..10 {
            let client = peer.client(budget.clone());
            checked(&client, &format!("role{id}"), id).await;
            clients.push(client);
        }
        until(|| count(&peer.counts.open) <= 8).await;
        assert_eq!(count(&peer.counts.open), 8);
        assert_eq!(budget.available_work(), 16);
        for client in clients {
            client.shutdown().await;
        }
        until(|| count(&peer.counts.open) == 0).await;
        assert_eq!(budget.available_work(), 16);
    })
    .await;
}

struct Routed(AtomicUsize);
impl DnsDialer for Routed {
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
async fn routed_tcp_queries_reenter_dialer_instead_of_reusing_an_old_routing_decision() {
    bounded(async {
        let peer = Peer::start(false, Behavior::Normal).await;
        let dialer = Arc::new(Routed(AtomicUsize::new(0)));
        let client = DnsClient::with_dialer(
            vec![peer.endpoint("first.pool.test")],
            None,
            Arc::new(DnsBudget::new()),
            dialer.clone(),
        )
        .unwrap();
        checked(&client, "one", 1).await;
        checked(&client, "two", 2).await;
        assert_eq!(count(&dialer.0), 2);
        assert_eq!(count(&peer.counts.accepted), 2);
        until(|| count(&peer.counts.open) == 0).await;
        client.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn concurrent_queries_to_one_key_retain_only_one_idle_stream() {
    bounded(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let counts = Arc::new(Counts::default());
        let ready = Arc::new(tokio::sync::Barrier::new(5));
        let release = Arc::new(tokio::sync::Barrier::new(5));
        let observed = counts.clone();
        let server_ready = ready.clone();
        let server_release = release.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().await.unwrap();
                observed.accepted.fetch_add(1, Ordering::SeqCst);
                observed.open.fetch_add(1, Ordering::SeqCst);
                let counts = observed.clone();
                let ready = server_ready.clone();
                let release = server_release.clone();
                connections.spawn(async move {
                    let _open = Open(counts.clone());
                    let length = usize::from(stream.read_u16().await.unwrap());
                    assert!((12..=4096).contains(&length));
                    let mut wire = vec![0; length];
                    stream.read_exact(&mut wire).await.unwrap();
                    let request = Message::from_vec(&wire).unwrap();
                    counts.queries.fetch_add(1, Ordering::SeqCst);
                    // Every request must have its own leased connection before
                    // any answer can complete and populate the idle slot.
                    ready.wait().await;
                    release.wait().await;
                    stream
                        .write_all(&frame(&answer(&request, Behavior::Normal)))
                        .await
                        .unwrap();
                    stream.flush().await.unwrap();
                    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
                    counts.eof.fetch_add(1, Ordering::SeqCst);
                });
            }
            while let Some(result) = connections.join_next().await {
                result.unwrap();
            }
        });
        let mut peer = Peer {
            address,
            counts,
            tls: None,
            task,
        };
        let budget = Arc::new(DnsBudget::new());
        let client = Arc::new(peer.client(budget.clone()));
        let mut callers = JoinSet::new();
        for id in 0..4 {
            let client = client.clone();
            callers.spawn(async move {
                checked(&client, &format!("concurrent{id}"), id).await;
            });
        }
        ready.wait().await;
        assert_eq!(count(&peer.counts.accepted), 4);
        assert_eq!(count(&peer.counts.queries), 4);
        assert_eq!(count(&peer.counts.open), 4);
        assert_eq!(budget.available_work(), 12);
        release.wait().await;
        while let Some(result) = callers.join_next().await {
            result.unwrap();
        }
        until(|| count(&peer.counts.eof) == 3 && count(&peer.counts.open) == 1).await;
        assert_eq!(budget.available_work(), 16);
        client.shutdown().await;
        (&mut peer.task).await.unwrap();
        assert_eq!(count(&peer.counts.eof), 4);
        assert_eq!(count(&peer.counts.open), 0);
        assert_eq!(budget.available_work(), 16);
    })
    .await;
}
