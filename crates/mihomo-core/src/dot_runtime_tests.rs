use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use mihomo_config::{parse_config_str, Config};
use mihomo_dns::{DnsRuntime, DnsRuntimeResources};
use mihomo_transport::TlsClient;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::{RuntimeGenerations, RuntimeSnapshot};

const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 71);
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 72);

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("DoT runtime fixture deadline")
}

fn material() -> (Arc<TlsClient>, TlsAcceptor) {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec!["resolver.test".into(), "127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
    (
        Arc::new(TlsClient::from_roots(roots).unwrap()),
        TlsAcceptor::from(Arc::new(config)),
    )
}

fn response(request: &Message, answer: Ipv4Addr) -> Message {
    let mut response = Message::response(request.id, request.op_code);
    response.metadata.recursion_desired = request.recursion_desired;
    response.metadata.recursion_available = true;
    response.queries = request.queries.clone();
    assert_eq!(request.queries.len(), 1);
    assert_eq!(request.queries[0].query_type(), RecordType::A);
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        60,
        RData::A(answer.into()),
    ));
    response
}

async fn serve_tls(
    socket: TcpStream,
    acceptor: &TlsAcceptor,
    answer: Ipv4Addr,
    sni: Option<&str>,
    queries: &Mutex<Vec<String>>,
) {
    let mut stream = acceptor.accept(socket).await.unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), None);
    assert_eq!(stream.get_ref().1.server_name(), sni);
    let length = usize::from(stream.read_u16().await.unwrap());
    assert!((12..=4096).contains(&length));
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await.unwrap();
    let request = Message::from_vec(&bytes).unwrap();
    queries
        .lock()
        .unwrap()
        .push(request.queries[0].name().to_ascii());
    let bytes = response(&request, answer).to_vec().unwrap();
    let prefix = u16::try_from(bytes.len()).unwrap().to_be_bytes();
    // Split both the length prefix and message to exercise the runtime's full
    // framing path rather than relying on one socket read per DNS message.
    stream.write_all(&prefix[..1]).await.unwrap();
    stream.flush().await.unwrap();
    tokio::task::yield_now().await;
    stream.write_all(&prefix[1..]).await.unwrap();
    for chunk in bytes.chunks(7) {
        stream.write_all(chunk).await.unwrap();
    }
    stream.shutdown().await.unwrap();
}

struct DotPeer {
    address: SocketAddr,
    tls: Arc<TlsClient>,
    queries: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl DotPeer {
    async fn start(answer: Ipv4Addr) -> Self {
        let (tls, acceptor) = material();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let observed = queries.clone();
        let task = tokio::spawn(async move {
            for _ in 0..32 {
                let (socket, _) = listener.accept().await.unwrap();
                serve_tls(socket, &acceptor, answer, None, &observed).await;
            }
            panic!("DoT fixture connection budget exhausted");
        });
        Self {
            address,
            tls,
            queries,
            task,
        }
    }

    fn endpoint(&self) -> String {
        format!("tls://{}", self.address)
    }

    fn assert_queries(&self, names: &[&str]) {
        assert_eq!(*self.queries.lock().unwrap(), names);
    }

    async fn stop(mut self) {
        self.task.abort();
        if let Err(error) = (&mut self.task).await {
            assert!(error.is_cancelled(), "DoT peer failed: {error}");
        }
    }
}

impl Drop for DotPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct UdpPeer {
    address: SocketAddr,
    queries: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl UdpPeer {
    async fn start(answer: Ipv4Addr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let observed = queries.clone();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 4096];
            for _ in 0..32 {
                let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..length]).unwrap();
                observed
                    .lock()
                    .unwrap()
                    .push(request.queries[0].name().to_ascii());
                socket
                    .send_to(&response(&request, answer).to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
            panic!("bootstrap fixture query budget exhausted");
        });
        Self {
            address,
            queries,
            task,
        }
    }

    fn assert_queries(&self, names: &[&str]) {
        assert_eq!(*self.queries.lock().unwrap(), names);
    }

    async fn stop(mut self) {
        self.task.abort();
        if let Err(error) = (&mut self.task).await {
            assert!(error.is_cancelled(), "UDP peer failed: {error}");
        }
    }
}

impl Drop for UdpPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn configuration(main: &str, extra: &str) -> Config {
    parse_config_str(&format!(
        "dns: {{enable: true, enhanced-mode: normal, ipv6: false, nameserver: ['{main}'], use-hosts: false, use-system-hosts: false{extra}}}\nrules: ['MATCH,DIRECT']"
    )).unwrap()
}

fn runtime(config: &Config, tls: Arc<TlsClient>) -> Arc<DnsRuntime> {
    DnsRuntime::from_config_with_resources(
        &config.dns,
        &config.profile,
        Path::new("."),
        DnsRuntimeResources {
            tls: Some(tls),
            ..Default::default()
        },
    )
    .unwrap()
}

fn request(name: &str, id: u16) -> Message {
    let mut request = Message::query();
    request.metadata.id = id;
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    request
}

fn assert_answer(answer: Message, id: u16, expected: Ipv4Addr) {
    assert_eq!(answer.id, id);
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.answers[0].data, RData::A(expected.into()));
}

#[tokio::test]
async fn dot_service_and_internal_clients_share_cache_but_new_generation_uses_new_upstream() {
    bounded(async {
        let old_peer = DotPeer::start(ANSWER).await;
        let new_peer = DotPeer::start(OTHER).await;
        let old_config = configuration(&old_peer.endpoint(), "");
        let generations = RuntimeGenerations::from_config(&old_config).unwrap();
        let old = generations.pin().unwrap();
        let old_runtime = runtime(&old_config, old_peer.tls.clone());
        assert!(old.snapshot().dns.set(Ok(old_runtime.clone())).is_ok());
        assert_answer(
            old_runtime
                .answer(request("cached.dot.test.", 0x1234))
                .await
                .unwrap(),
            0x1234,
            ANSWER,
        );
        assert_eq!(
            old_runtime
                .route_resolver()
                .lookup_ip("cached.dot.test")
                .await
                .unwrap(),
            vec![IpAddr::V4(ANSWER)]
        );
        assert_answer(
            old_runtime
                .answer(request("cached.dot.test.", 0x5678))
                .await
                .unwrap(),
            0x5678,
            ANSWER,
        );
        old_peer.assert_queries(&["cached.dot.test."]);

        let new_config = configuration(&new_peer.endpoint(), "");
        let candidate = generations.compile_candidate(&new_config).unwrap();
        let new_runtime = runtime(&new_config, new_peer.tls.clone());
        assert!(candidate
            .snapshot()
            .dns
            .set(Ok(new_runtime.clone()))
            .is_ok());
        drop(generations.try_commit(&old, candidate.clone()).unwrap());
        assert_answer(
            generations
                .pin()
                .unwrap()
                .snapshot()
                .dns_runtime()
                .unwrap()
                .unwrap()
                .answer(request("cached.dot.test.", 0xabcd))
                .await
                .unwrap(),
            0xabcd,
            OTHER,
        );
        assert_eq!(
            new_runtime
                .route_resolver()
                .lookup_ip("cached.dot.test")
                .await
                .unwrap(),
            vec![IpAddr::V4(OTHER)]
        );
        assert_answer(
            old_runtime
                .answer(request("cached.dot.test.", 0x9999))
                .await
                .unwrap(),
            0x9999,
            ANSWER,
        );
        old_peer.assert_queries(&["cached.dot.test."]);
        new_peer.assert_queries(&["cached.dot.test."]);
        old.snapshot().shutdown_resolver().await;
        candidate.snapshot().shutdown_resolver().await;
        old_peer.stop().await;
        new_peer.stop().await;
    })
    .await;
}

#[tokio::test]
async fn tls_resources_are_initialized_for_policy_proxy_direct_and_fallback_roles() {
    bounded(async {
        for role in ["nameserver-policy", "proxy-server-nameserver", "proxy-server-nameserver-policy", "direct-nameserver", "fallback"] {
            let plain = UdpPeer::start(OTHER).await;
            let dot = DotPeer::start(ANSWER).await;
            let endpoint = dot.endpoint();
            let extra = match role {
                "nameserver-policy" => format!(", nameserver-policy: {{selected.dot.test: '{endpoint}'}}"),
                "proxy-server-nameserver-policy" => format!(", proxy-server-nameserver: ['{}'], proxy-server-nameserver-policy: {{selected.dot.test: '{endpoint}'}}", plain.address),
                "fallback" => format!(", fallback: ['{endpoint}'], fallback-filter: {{geoip: false, domain: [selected.dot.test]}}"),
                _ => format!(", {role}: ['{endpoint}']"),
            };
            let config = configuration(&plain.address.to_string(), &extra);
            let runtime = runtime(&config, dot.tls.clone());
            let resolver = match role {
                "proxy-server-nameserver" | "proxy-server-nameserver-policy" => runtime.proxy_resolver(),
                "direct-nameserver" => runtime.direct_resolver(),
                _ => runtime.route_resolver(),
            };
            assert_eq!(resolver.lookup_ip("selected.dot.test").await.unwrap(), vec![IpAddr::V4(ANSWER)], "{role}");
            if matches!(role, "nameserver-policy" | "fallback") {
                assert_answer(runtime.answer(request("selected.dot.test.", 0x3333)).await.unwrap(), 0x3333, ANSWER);
            }
            dot.assert_queries(&["selected.dot.test."]);
            plain.assert_queries(&[]);
            runtime.shutdown().await;
            dot.stop().await;
            plain.stop().await;
        }
    }).await;
}

#[tokio::test]
async fn named_dot_routes_over_socks_with_bootstrapped_ip_and_original_verified_sni() {
    bounded(async {
        let bootstrap = UdpPeer::start(Ipv4Addr::LOCALHOST).await;
        let (tls, acceptor) = material();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let queries = observed.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            socket.write_all(&[5, 0]).await.unwrap();
            let mut destination = [0; 10];
            socket.read_exact(&mut destination).await.unwrap();
            assert_eq!(destination, [5, 1, 0, 1, 127, 0, 0, 1, 3, 85]);
            socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
            serve_tls(socket, &acceptor, ANSWER, Some("resolver.test"), &queries).await;
        });
        let config = parse_config_str(&format!(
            "proxies: [{{name: tunnel, type: socks5, server: 127.0.0.1, port: {}}}]\ndns: {{enable: true, enhanced-mode: normal, ipv6: false, respect-rules: true, nameserver: ['tls://resolver.test'], proxy-server-nameserver: ['{}'], default-nameserver: ['{}'], use-hosts: false, use-system-hosts: false}}\nrules: ['DOMAIN,resolver.test,tunnel', 'MATCH,REJECT']",
            proxy.port(), bootstrap.address, bootstrap.address
        )).unwrap();
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let runtime = DnsRuntime::from_config_with_resources(&config.dns, &config.profile, Path::new("."), DnsRuntimeResources {
            tls: Some(tls),
            dialer: Some(Arc::new(crate::dns_routing::RuleDnsDialer(Arc::downgrade(&snapshot)))),
            ..Default::default()
        }).unwrap();
        assert!(snapshot.dns.set(Ok(runtime.clone())).is_ok());
        assert_answer(runtime.answer(request("proxied.dot.test.", 0x4567)).await.unwrap(), 0x4567, ANSWER);
        assert_eq!(runtime.route_resolver().lookup_ip("proxied.dot.test").await.unwrap(), vec![IpAddr::V4(ANSWER)]);
        server.await.unwrap();
        assert_eq!(*observed.lock().unwrap(), ["proxied.dot.test."]);
        bootstrap.assert_queries(&["resolver.test."]);
        snapshot.shutdown_resolver().await;
        bootstrap.stop().await;
    }).await;
}

#[tokio::test]
async fn rejected_named_dot_never_bootstraps_or_connects_or_retains_snapshot() {
    bounded(async {
        for target in ["REJECT", "block"] {
            let bootstrap = UdpPeer::start(Ipv4Addr::LOCALHOST).await;
            let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            origin.set_nonblocking(true).unwrap();
            let config = parse_config_str(&format!(
                "proxies: [{{name: block, type: reject}}]\ndns: {{enable: true, ipv6: false, respect-rules: true, nameserver: ['tls://resolver.test:{}'], proxy-server-nameserver: ['{}'], default-nameserver: ['{}'], use-hosts: false, use-system-hosts: false}}\nrules: ['DOMAIN,resolver.test,{target}', 'MATCH,DIRECT']",
                origin.local_addr().unwrap().port(), bootstrap.address, bootstrap.address
            )).unwrap();
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            let weak = Arc::downgrade(&snapshot);
            let runtime = DnsRuntime::from_config_with_resources(&config.dns, &config.profile, Path::new("."), DnsRuntimeResources {
                tls: Some(Arc::new(TlsClient::from_roots(RootCertStore::empty()).unwrap())),
                dialer: Some(Arc::new(crate::dns_routing::RuleDnsDialer(Arc::downgrade(&snapshot)))),
                ..Default::default()
            }).unwrap();
            assert!(snapshot.dns.set(Ok(runtime.clone())).is_ok());
            assert!(runtime.answer(request("rejected.dot.test.", 0x4444)).await.is_err());
            bootstrap.assert_queries(&[]);
            assert_eq!(origin.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
            drop(snapshot);
            assert!(weak.upgrade().is_none());
            assert!(runtime.answer(request("retired.dot.test.", 0x4445)).await.is_err());
            runtime.shutdown().await;
            bootstrap.assert_queries(&[]);
            assert_eq!(origin.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
            bootstrap.stop().await;
        }
    }).await;
}

#[path = "shared_tls_tests.rs"]
mod shared_tls_tests;
