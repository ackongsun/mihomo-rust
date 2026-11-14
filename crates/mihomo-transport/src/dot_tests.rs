use super::*;
use hickory_resolver::proto::op::Edns;
use hickory_resolver::proto::rr::{rdata::A, RData, Record};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, SupportedProtocolVersion};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn query() -> Message {
    let mut request = Message::query();
    request.metadata.id = 0x4123;
    request.metadata.recursion_desired = true;
    request.queries.push(Query::query(
        Name::from_ascii("dot-query.test.").unwrap(),
        RecordType::A,
    ));
    request
}
fn response(request: &Message) -> Message {
    let mut answer = Message::response(request.id, request.op_code);
    answer.queries = request.queries.clone();
    answer.metadata.recursion_available = true;
    answer.metadata.authoritative = true;
    answer.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        123,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 9))),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232).set_dnssec_ok(true);
    answer.edns = Some(edns);
    answer
}
fn material(
    version: &'static SupportedProtocolVersion,
) -> (Arc<crate::TlsClient>, Arc<ServerConfig>) {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec!["resolver.test".into(), "127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
    (
        Arc::new(crate::TlsClient::from_roots(roots).unwrap()),
        Arc::new(config),
    )
}
fn endpoint(host: &str, address: SocketAddr) -> DnsEndpoint {
    DnsEndpoint::Tls(Arc::new(DotEndpoint {
        host: host.into(),
        port: address.port(),
        ip: Some(address.ip()),
    }))
}
fn client(
    endpoint: DnsEndpoint,
    tls: Arc<crate::TlsClient>,
    budget: Arc<DnsBudget>,
    dialer: Option<Arc<dyn DnsDialer>>,
    bootstrap: Option<Arc<crate::AddressResolver>>,
) -> DnsClient {
    DnsClient::with_options(
        vec![endpoint],
        None,
        budget,
        dialer,
        DnsClientOptions {
            tls: Some(tls),
            bootstrap,
            ..Default::default()
        },
    )
    .unwrap()
}
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Message {
    let size = stream.read_u16().await.unwrap() as usize;
    let mut wire = vec![0; size];
    stream.read_exact(&mut wire).await.unwrap();
    decode_message(&wire).unwrap()
}
fn frame(bytes: &[u8]) -> Vec<u8> {
    let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(bytes);
    framed
}
async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), future)
        .await
        .expect("DoT fixture deadline")
}

#[test]
fn tls_clients_require_tls_resources_and_named_bootstrap() {
    let (tls, _) = material(&rustls::version::TLS13);
    let literal = DnsEndpoint::parse("tls://127.0.0.1").unwrap();
    let named = DnsEndpoint::parse("tls://resolver.test").unwrap();
    let budget = Arc::new(DnsBudget::new());
    assert!(DnsClient::new(vec![literal.clone()], budget.clone()).is_err());
    assert!(DnsClient::with_options(
        vec![named],
        None,
        budget.clone(),
        None,
        DnsClientOptions {
            tls: Some(tls.clone()),
            ..Default::default()
        }
    )
    .is_err());
    assert!(DnsClient::with_options(
        vec![literal],
        None,
        budget,
        None,
        DnsClientOptions {
            tls: Some(tls),
            ..Default::default()
        }
    )
    .is_ok());
}

#[tokio::test]
async fn tls12_and_tls13_verify_dns_sni_and_ip_san_without_alpn_and_preserve_full_message() {
    bounded(async {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            for host in ["resolver.test", "127.0.0.1"] {
                let (tls, config) = material(version);
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
                    assert_eq!(
                        stream.get_ref().1.server_name(),
                        (host == "resolver.test").then_some(host)
                    );
                    assert!(stream.get_ref().1.alpn_protocol().is_none());
                    let request = read_request(&mut stream).await;
                    assert!(request.recursion_desired);
                    let mut wrong_id = response(&request);
                    wrong_id.metadata.id = request.id.wrapping_add(1);
                    let mut wrong_question = response(&request);
                    wrong_question.queries[0] =
                        Query::query(Name::from_ascii("wrong.test.").unwrap(), RecordType::A);
                    // Merged frames and then byte fragments exercise both TLS and DNS framing.
                    let mut bytes = frame(&wrong_id.to_vec().unwrap());
                    bytes.extend(frame(&wrong_question.to_vec().unwrap()));
                    bytes.extend(frame(&[0; 11]));
                    bytes.extend(frame(&response(&request).to_vec().unwrap()));
                    for chunk in bytes.chunks(3) {
                        stream.write_all(chunk).await.unwrap();
                        stream.flush().await.unwrap();
                    }
                });
                let budget = Arc::new(DnsBudget::new());
                let owner = client(endpoint(host, address), tls, budget.clone(), None, None);
                let answer = owner.exchange(query()).await.unwrap();
                assert_eq!(answer.id, 0x4123);
                assert_eq!(answer.answers[0].ttl, 123);
                assert_eq!(
                    answer.answers[0].data.ip_addr(),
                    Some("192.0.2.9".parse().unwrap())
                );
                assert!(answer.authoritative && answer.recursion_available);
                assert!(answer.edns.unwrap().flags().dnssec_ok);
                server.await.unwrap();
                owner.shutdown().await;
                assert_eq!(budget.available_work(), MAX_WORK);
            }
        }
    })
    .await;
}

#[tokio::test]
async fn tls_untrusted_chain_and_name_mismatch_send_no_application_dns() {
    bounded(async {
        for untrusted in [true, false] {
            let (trusted, config) = material(&rustls::version::TLS13);
            let tls = if untrusted {
                Arc::new(crate::TlsClient::from_roots(RootCertStore::empty()).unwrap())
            } else {
                trusted
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                if let Ok(mut stream) = TlsAcceptor::from(config).accept(socket).await {
                    let mut bytes = [0; 512];
                    assert!(!matches!(stream.read(&mut bytes).await, Ok(count) if count > 0));
                }
            });
            let owner = client(
                endpoint(
                    if untrusted {
                        "resolver.test"
                    } else {
                        "mismatch.test"
                    },
                    address,
                ),
                tls,
                Arc::new(DnsBudget::new()),
                None,
                None,
            );
            let error = owner.exchange(query()).await.unwrap_err();
            assert!(!format!("{error:?}").contains("mismatch.test"));
            assert!(!format!("{error:?}").contains("resolver.test"));
            assert_eq!(error.to_string(), "DNS upstream transport failed");
            server.await.unwrap();
            owner.shutdown().await;
        }
    })
    .await;
}

#[tokio::test]
async fn tls_stream_short_frames_and_discard_exhaustion_fail_but_complete_tc_is_preserved() {
    bounded(async {
        for case in 0..5 {
            let (tls, config) = material(&rustls::version::TLS13);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
                let request = read_request(&mut stream).await;
                let bytes = match case {
                    0 => vec![0],
                    1 => vec![0, 50, 0, 1],
                    2 => frame(&[0; 11]).repeat(MAX_DISCARDS),
                    3 => {
                        let mut answer = response(&request);
                        answer.metadata.truncation = true;
                        frame(&answer.to_vec().unwrap())
                    }
                    _ => {
                        let mut answer = response(&request).to_vec().unwrap();
                        answer[2] |= 2;
                        answer.truncate(answer.len() - 1);
                        frame(&answer)
                    }
                };
                stream.write_all(&bytes).await.unwrap();
                let _ = stream.shutdown().await;
            });
            let budget = Arc::new(DnsBudget::new());
            let owner = client(
                endpoint("127.0.0.1", address),
                tls,
                budget.clone(),
                None,
                None,
            );
            let result = owner.exchange(query()).await;
            if case == 3 {
                assert!(result.unwrap().truncation);
            } else {
                assert!(result.is_err());
            }
            server.await.unwrap();
            owner.shutdown().await;
            assert_eq!(budget.available_work(), MAX_WORK);
        }
    })
    .await;
}

struct DuplexDialer {
    stream: StdMutex<Option<tokio::io::DuplexStream>>,
    seen: StdMutex<Vec<(SocketAddr, Option<String>)>>,
    budget: Arc<DnsBudget>,
}
impl DnsDialer for DuplexDialer {
    fn connect_tcp(&self, _: SocketAddr) -> DnsFuture<'_, Box<dyn DnsStream>> {
        panic!("DoT must retain routing identity")
    }
    fn connect_udp(&self, _: SocketAddr) -> DnsFuture<'_, Box<dyn DnsDatagram>> {
        panic!("DoT must not use UDP")
    }
    fn connect_tcp_target<'a>(
        &'a self,
        target: DnsDialTarget<'a>,
    ) -> DnsFuture<'a, Box<dyn DnsStream>> {
        assert_eq!(
            self.budget.bootstrap.available_permits(),
            MAX_BOOTSTRAP_WORK
        );
        self.seen
            .lock()
            .unwrap()
            .push((target.address, target.host.map(str::to_owned)));
        Box::pin(async {
            self.stream
                .lock()
                .unwrap()
                .take()
                .map(|stream| Box::new(stream) as Box<dyn DnsStream>)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "synthetic routed failure")
                })
        })
    }
    fn connect_tcp_hostname<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        bootstrap: &'a DnsBootstrap<'_>,
    ) -> DnsFuture<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let (first, second) = tokio::join!(bootstrap.lookup(host), bootstrap.lookup(host));
            assert_eq!(first.as_ref().unwrap(), second.as_ref().unwrap());
            self.connect_tcp_target(DnsDialTarget {
                address: SocketAddr::new(first?, port),
                host: Some(host),
            })
            .await
        })
    }
}

#[tokio::test]
async fn named_routed_tls_uses_independent_bootstrap_once_releases_slot_and_never_falls_back() {
    bounded(async {
        let (tls, config) = material(&rustls::version::TLS13);
        let budget = Arc::new(DnsBudget::new());
        let root_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let root_address = root_socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let root_server = tokio::spawn(async move {
            let mut bytes = vec![0; MAX_DNS_MESSAGE_BYTES];
            loop {
                let (size, source) = root_socket.recv_from(&mut bytes).await.unwrap();
                observed.fetch_add(1, Ordering::SeqCst);
                let request = decode_message(&bytes[..size]).unwrap();
                assert_eq!(request.queries[0].name().to_ascii(), "resolver.test.");
                let mut answer = response(&request);
                answer.answers[0] = Record::from_rdata(
                    request.queries[0].name().clone(),
                    0,
                    RData::A(A(Ipv4Addr::LOCALHOST)),
                );
                root_socket
                    .send_to(&answer.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
        });
        let root = Arc::new(
            DnsClient::new(
                vec![DnsEndpoint::new(root_address, DnsProtocol::Udp).unwrap()],
                budget.clone(),
            )
            .unwrap(),
        );
        let bootstrap = Arc::new(
            crate::AddressResolver::from_dns_client_with_hosts(
                root.clone(),
                Arc::new(hickory_resolver::Hosts::default()),
                false,
            )
            .unwrap(),
        );
        let (local, remote) = tokio::io::duplex(128);
        let routed_config = config.clone();
        let server = tokio::spawn(async move {
            let mut stream = TlsAcceptor::from(routed_config)
                .accept(remote)
                .await
                .unwrap();
            let request = read_request(&mut stream).await;
            stream
                .write_all(&frame(&response(&request).to_vec().unwrap()))
                .await
                .unwrap();
            // TLS write_all can finish with ciphertext buffered under backpressure.
            stream.flush().await.unwrap();
        });
        // A native listener proves the second routed failure cannot dial directly.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let dialer = Arc::new(DuplexDialer {
            stream: StdMutex::new(Some(local)),
            seen: StdMutex::new(Vec::new()),
            budget: budget.clone(),
        });
        let owner = client(
            DnsEndpoint::parse(&format!("tls://resolver.test:{}", address.port())).unwrap(),
            tls.clone(),
            budget.clone(),
            Some(dialer.clone()),
            Some(bootstrap.clone()),
        );
        assert_eq!(owner.exchange(query()).await.unwrap().id, 0x4123);
        server.await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(owner.exchange(query()).await.is_err());
        assert_eq!(
            count.load(Ordering::SeqCst),
            2,
            "bootstrap result is per endpoint attempt"
        );
        assert_eq!(
            *dialer.seen.lock().unwrap(),
            vec![(address, Some("resolver.test".into())); 2]
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
        owner.shutdown().await;
        let direct_config = config.clone();
        let direct_server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(direct_config)
                .accept(socket)
                .await
                .unwrap();
            assert_eq!(stream.get_ref().1.server_name(), Some("resolver.test"));
            let request = read_request(&mut stream).await;
            stream
                .write_all(&frame(&response(&request).to_vec().unwrap()))
                .await
                .unwrap();
            // TLS write_all can finish with ciphertext buffered under backpressure.
            stream.flush().await.unwrap();
        });
        let direct = client(
            DnsEndpoint::parse(&format!("tls://resolver.test:{}", address.port())).unwrap(),
            tls.clone(),
            budget.clone(),
            None,
            Some(bootstrap.clone()),
        );
        assert_eq!(direct.exchange(query()).await.unwrap().id, 0x4123);
        direct_server.await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 3);
        direct.shutdown().await;

        let (local, remote) = tokio::io::duplex(128);
        let literal_server = tokio::spawn(async move {
            let mut stream = TlsAcceptor::from(config).accept(remote).await.unwrap();
            assert!(stream.get_ref().1.server_name().is_none());
            let request = read_request(&mut stream).await;
            stream
                .write_all(&frame(&response(&request).to_vec().unwrap()))
                .await
                .unwrap();
            // TLS write_all can finish with ciphertext buffered under backpressure.
            stream.flush().await.unwrap();
        });
        let literal_dialer = Arc::new(DuplexDialer {
            stream: StdMutex::new(Some(local)),
            seen: StdMutex::new(Vec::new()),
            budget: budget.clone(),
        });
        let literal = client(
            endpoint("127.0.0.1", address),
            tls,
            budget.clone(),
            Some(literal_dialer.clone()),
            None,
        );
        assert_eq!(literal.exchange(query()).await.unwrap().id, 0x4123);
        literal_server.await.unwrap();
        assert_eq!(*literal_dialer.seen.lock().unwrap(), vec![(address, None)]);
        assert_eq!(
            count.load(Ordering::SeqCst),
            3,
            "literal route must not bootstrap"
        );
        literal.shutdown().await;
        bootstrap.shutdown().await;
        root.shutdown().await;
        root_server.abort();
        let _ = root_server.await;
        assert_eq!(budget.available_work(), MAX_WORK);
        assert_eq!(budget.bootstrap.available_permits(), MAX_BOOTSTRAP_WORK);
    })
    .await;
}

#[tokio::test]
async fn tls_handshake_deadline_shutdown_and_caller_cancellation_release_work_and_socket() {
    bounded(async {
        for action in 0..3 {
            let (tls, _) = material(&rustls::version::TLS13);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (ready, received) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = [0; 4096];
                assert!(socket.read(&mut bytes).await.unwrap() > 0);
                let _ = ready.send(());
                loop {
                    match socket.read(&mut bytes).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
            let budget = Arc::new(DnsBudget::new());
            let owner = Arc::new(client(
                endpoint("127.0.0.1", address),
                tls,
                budget.clone(),
                None,
                None,
            ));
            let cloned = owner.clone();
            let query = tokio::spawn(async move {
                if action == 2 {
                    cloned.exchange_in_current_task(query()).await
                } else {
                    cloned.exchange(query()).await
                }
            });
            received.await.unwrap();
            assert_eq!(budget.available_work(), MAX_WORK - 1);
            match action {
                0 => {
                    tokio::time::pause();
                    tokio::time::advance(DEADLINE).await;
                    assert_eq!(
                        query.await.unwrap().unwrap_err().kind(),
                        io::ErrorKind::TimedOut
                    );
                    tokio::time::resume();
                }
                1 => {
                    owner.shutdown().await;
                    assert!(query.await.unwrap().is_err());
                }
                _ => {
                    query.abort();
                    let _ = query.await;
                }
            }
            server.await.unwrap();
            owner.shutdown().await;
            assert_eq!(budget.available_work(), MAX_WORK);
        }
    })
    .await;
}

#[tokio::test]
async fn named_direct_stream_rechecks_bootstrap_before_using_an_idle_tls_connection() {
    bounded(async {
        let (tls, config) = material(&rustls::version::TLS13);
        let budget = Arc::new(DnsBudget::new());
        let root_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let root_address = root_socket.local_addr().unwrap();
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bootstrap_count = Arc::new(AtomicUsize::new(0));
        let root_fail = fail.clone();
        let root_count = bootstrap_count.clone();
        let root_server = tokio::spawn(async move {
            let mut wire = [0; 4096];
            loop {
                let (size, peer) = root_socket.recv_from(&mut wire).await.unwrap();
                root_count.fetch_add(1, Ordering::SeqCst);
                let request = decode_message(&wire[..size]).unwrap();
                assert_eq!(request.queries[0].name().to_ascii(), "resolver.test.");
                let mut reply = response(&request);
                reply.answers.clear();
                if root_fail.load(Ordering::SeqCst) {
                    reply.metadata.response_code = ResponseCode::ServFail;
                } else {
                    reply.add_answer(Record::from_rdata(
                        request.queries[0].name().clone(),
                        0,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
                root_socket
                    .send_to(&reply.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let root = Arc::new(
            DnsClient::new(
                vec![DnsEndpoint::new(root_address, DnsProtocol::Udp).unwrap()],
                budget.clone(),
            )
            .unwrap(),
        );
        let bootstrap = Arc::new(
            crate::AddressResolver::from_dns_client_with_hosts(
                root.clone(),
                Arc::new(hickory_resolver::Hosts::default()),
                false,
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let dot_count = Arc::new(AtomicUsize::new(0));
        let server_count = dot_count.clone();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
            assert_eq!(stream.get_ref().1.server_name(), Some("resolver.test"));
            for _ in 0..2 {
                let request = read_request(&mut stream).await;
                server_count.fetch_add(1, Ordering::SeqCst);
                stream
                    .write_all(&frame(&response(&request).to_vec().unwrap()))
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
            }
            // shutdown releases the single TLS connection, even while both
            // client objects and the bootstrap owner remain alive.
            let closed = stream.read(&mut [0; 1]).await;
            assert!(
                matches!(closed, Ok(0))
                    || closed.is_err_and(|e| e.kind() == io::ErrorKind::UnexpectedEof)
            );
        });
        let owner = client(
            DnsEndpoint::parse(&format!("tls://resolver.test:{}", address.port())).unwrap(),
            tls,
            budget.clone(),
            None,
            Some(bootstrap.clone()),
        );
        owner.exchange(query()).await.unwrap();
        fail.store(true, Ordering::SeqCst);
        assert!(owner.exchange(query()).await.is_err());
        assert_eq!(bootstrap_count.load(Ordering::SeqCst), 2);
        assert_eq!(dot_count.load(Ordering::SeqCst), 1);
        fail.store(false, Ordering::SeqCst);
        owner.exchange(query()).await.unwrap();
        assert_eq!(bootstrap_count.load(Ordering::SeqCst), 3);
        assert_eq!(dot_count.load(Ordering::SeqCst), 2);
        owner.shutdown().await;
        server.await.unwrap();
        bootstrap.shutdown().await;
        root.shutdown().await;
        assert_eq!(budget.available_work(), 16);
        root_server.abort();
        assert!(root_server.await.unwrap_err().is_cancelled());
    })
    .await;
}
