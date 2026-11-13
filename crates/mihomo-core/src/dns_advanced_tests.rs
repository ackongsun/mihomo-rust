use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use mihomo_config::{parse_config_str, Config, NameserverPolicy};
use mihomo_dns::{DnsRuntime, DnsRuntimeResources};
use mihomo_rule_provider::{compile_inline, Behavior, Limits};
use mihomo_transport::TlsClient;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use crate::RuntimeSnapshot;

const DEADLINE: Duration = Duration::from_secs(5);
const MAIN_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
const POLICY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 12);
const MEMBER: &str = "member.policy.test";

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("core advanced DNS fixture deadline")
}

struct Peer {
    address: SocketAddr,
    queries: Arc<Mutex<Vec<String>>>,
    gates: mpsc::Receiver<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl Peer {
    async fn start(answer: Ipv4Addr, gate_at: Option<usize>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let observed = queries.clone();
        let (sender, gates) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            let mut bytes = [0; 2048];
            for index in 1..=32 {
                let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..length]).unwrap();
                assert_eq!(request.queries.len(), 1);
                let query = &request.queries[0];
                assert_eq!(query.query_class(), DNSClass::IN);
                assert_eq!(query.query_type(), RecordType::A);
                observed.lock().unwrap().push(query.name().to_ascii());
                if gate_at == Some(index) {
                    let (release, released) = oneshot::channel();
                    bounded(sender.send(release)).await.unwrap();
                    bounded(released).await.unwrap();
                }
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.metadata.recursion_desired = request.recursion_desired;
                response.metadata.recursion_available = true;
                // A nonzero TTL makes stale AddressResolver caches observable.
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(answer.into()),
                ));
                socket
                    .send_to(&response.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
            panic!("core advanced DNS fixture query budget exhausted");
        });
        Self {
            address,
            queries,
            gates,
            task,
        }
    }

    async fn gate(&mut self) -> oneshot::Sender<()> {
        bounded(self.gates.recv()).await.unwrap()
    }

    fn assert_queries(&self, names: &[&str]) {
        let expected = names
            .iter()
            .map(|name| format!("{name}."))
            .collect::<Vec<_>>();
        assert_eq!(
            *self.queries.lock().unwrap(),
            expected,
            "peer {}",
            self.address
        );
    }

    async fn stop(mut self) {
        self.task.abort();
        if let Err(error) = (&mut self.task).await {
            assert!(error.is_cancelled(), "DNS peer failed: {error}");
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn configuration(main: SocketAddr, behavior: &str, payload: &[&str]) -> Config {
    let mut config = parse_config_str(&format!(
        "dns: {{enable: true, ipv6: false, nameserver: ['{main}'], use-hosts: false, use-system-hosts: false}}\nrules: ['MATCH,DIRECT']"
    )).unwrap();
    // Keep the core contract independent of the app's resource feature gate.
    config.rule_providers = serde_yaml::from_str(&format!(
        "p: {{type: inline, behavior: {behavior}, payload: [{}]}}",
        payload
            .iter()
            .map(|entry| format!("'{entry}'"))
            .collect::<Vec<_>>()
            .join(",")
    ))
    .unwrap();
    config
}

fn policy(name: &str, address: SocketAddr) -> NameserverPolicy {
    NameserverPolicy(vec![(
        format!("rule-set:{name}"),
        vec![address.to_string()],
    )])
}

fn request() -> Message {
    let mut message = Message::query();
    message.metadata.id = 0x6789;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(format!("{MEMBER}.")).unwrap(),
        RecordType::A,
    ));
    message
}

fn assert_answer(response: Message, expected: Ipv4Addr) {
    assert_eq!(response.id, 0x6789);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].data, RData::A(expected.into()));
}

fn assert_addresses(addresses: Vec<IpAddr>, expected: Ipv4Addr) {
    assert_eq!(addresses, vec![IpAddr::V4(expected)]);
}

#[test]
fn policy_rule_set_references_validate_without_initializing_dns_or_reading_resources() {
    let main = "127.0.0.1:1053".parse().unwrap();
    let selected = "127.0.0.1:2053".parse().unwrap();
    for proxy in [false, true] {
        for (behavior, payload, reference, valid) in [
            ("domain", vec![MEMBER], "private-unknown-provider", false),
            ("ipcidr", vec!["192.0.2.0/24"], "p", false),
            ("domain", vec![MEMBER], "p", true),
            ("classical", vec!["DOMAIN,member.policy.test"], "p", true),
        ] {
            let mut config = configuration(main, behavior, &payload);
            if proxy {
                config.dns.proxy_server_nameserver = vec![main.to_string()];
                config.dns.proxy_server_nameserver_policy = policy(reference, selected);
            } else {
                config.dns.nameserver_policy = policy(reference, selected);
            }
            let result = RuntimeSnapshot::from_config(&config);
            if valid {
                let snapshot = result.unwrap();
                assert!(snapshot.dns.get().is_none());
                assert!(snapshot.resolver.get().is_none());
            } else {
                let error = result.unwrap_err();
                assert!(!format!("{error:?}").contains("private-unknown-provider"));
            }
        }
    }
}

#[tokio::test]
async fn rule_set_policy_updates_change_service_and_resolver_without_migrating_pending_queries() {
    bounded(async {
        for (name, behavior, initial) in [
            ("domain", Behavior::Domain, MEMBER),
            (
                "classical",
                Behavior::Classical,
                "DOMAIN,member.policy.test",
            ),
        ] {
            for pending_address in [false, true] {
                let main = Peer::start(MAIN_IP, None).await;
                let mut selected = Peer::start(POLICY_IP, Some(1)).await;
                let mut config = configuration(main.address, name, &[initial]);
                config.dns.nameserver_policy = policy("p", selected.address);
                let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
                snapshot.initialize_dns_with_router(Path::new(".")).unwrap();
                let runtime = snapshot.dns_runtime().unwrap().unwrap().clone();
                let mut writer = snapshot.take_rule_provider_writer().unwrap();
                let mut queries = JoinSet::new();
                let pending_runtime = runtime.clone();
                queries.spawn(async move {
                    if pending_address {
                        assert_addresses(
                            pending_runtime
                                .route_resolver()
                                .lookup_ip(MEMBER)
                                .await
                                .unwrap(),
                            POLICY_IP,
                        );
                    } else {
                        assert_answer(pending_runtime.answer(request()).await.unwrap(), POLICY_IP);
                    }
                });
                let release = selected.gate().await;
                let empty = compile_inline(behavior, &[], &Limits::default()).unwrap();
                writer
                    .prepare_update(0, empty, SystemTime::now())
                    .unwrap()
                    .commit();
                // New same-name service AND address requests must finish before
                // releasing the old generation, rather than joining its future.
                assert_answer(runtime.answer(request()).await.unwrap(), MAIN_IP);
                assert_addresses(
                    runtime.route_resolver().lookup_ip(MEMBER).await.unwrap(),
                    MAIN_IP,
                );
                release.send(()).unwrap();
                queries.join_next().await.unwrap().unwrap();

                let restored =
                    compile_inline(behavior, &[initial.to_owned()], &Limits::default()).unwrap();
                writer
                    .prepare_update(0, restored, SystemTime::now())
                    .unwrap()
                    .commit();
                assert_addresses(
                    runtime.route_resolver().lookup_ip(MEMBER).await.unwrap(),
                    POLICY_IP,
                );
                assert_answer(runtime.answer(request()).await.unwrap(), POLICY_IP);
                snapshot.shutdown_resolver().await;
                // Each published generation gets its own answer; within a
                // generation the service and address paths share that answer.
                selected.assert_queries(&[MEMBER, MEMBER]);
                main.assert_queries(&[MEMBER]);
                selected.stop().await;
                main.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn classical_policy_queries_have_only_host_tcp_and_zero_port_metadata() {
    bounded(async {
        for (entry, matched) in [
            ("DOMAIN,member.policy.test", true),
            ("NETWORK,tcp", true),
            ("NETWORK,udp", false),
            ("DST-PORT,0", true),
            ("DST-PORT,443", false),
            ("SRC-PORT,0", true),
            ("IP-CIDR,192.0.2.0/24", false),
            ("SRC-IP-CIDR,127.0.0.0/8", false),
            ("PROCESS-NAME,synthetic-process", false),
        ] {
            let main = Peer::start(MAIN_IP, None).await;
            let selected = Peer::start(POLICY_IP, None).await;
            let mut config = configuration(main.address, "classical", &[entry]);
            config.dns.nameserver_policy = policy("p", selected.address);
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            snapshot.initialize_dns_with_router(Path::new(".")).unwrap();
            let runtime = snapshot.dns_runtime().unwrap().unwrap();
            assert_answer(
                runtime.answer(request()).await.unwrap(),
                if matched { POLICY_IP } else { MAIN_IP },
            );
            snapshot.shutdown_resolver().await;
            if matched {
                selected.assert_queries(&[MEMBER]);
                main.assert_queries(&[]);
            } else {
                selected.assert_queries(&[]);
                main.assert_queries(&[MEMBER]);
            }
            selected.stop().await;
            main.stop().await;
        }
    })
    .await;
}

#[tokio::test]
async fn rejected_named_https_upstream_never_bootstraps_or_connects_and_owns_no_snapshot() {
    bounded(async {
      for target in ["REJECT", "block"] {
        let bootstrap = Peer::start(Ipv4Addr::LOCALHOST, None).await;
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let config = parse_config_str(&format!(
            "proxies: [{{name: block, type: reject}}]\ndns: {{enable: true, ipv6: false, respect-rules: true, nameserver: ['https://endpoint.route.test:{}/dns-query'], proxy-server-nameserver: ['{}'], default-nameserver: ['{}'], use-hosts: false, use-system-hosts: false}}\nrules: ['DOMAIN,endpoint.route.test,{target}', 'MATCH,DIRECT']",
            origin.local_addr().unwrap().port(), bootstrap.address, bootstrap.address
        )).unwrap();
        let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        let weak = Arc::downgrade(&snapshot);
        let tls = Arc::new(TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap());
        let runtime = DnsRuntime::from_config_with_resources(
            &config.dns, &config.profile, Path::new("."),
            DnsRuntimeResources {
                geoip: None,
                dialer: Some(Arc::new(crate::dns_routing::RuleDnsDialer(Arc::downgrade(&snapshot)))),
                rule_sets: None,
                tls: Some(tls),
                ..Default::default()
            },
        ).unwrap();
        assert!(snapshot.dns.set(Ok(runtime.clone())).is_ok());
        assert!(runtime.answer(request()).await.is_err());
        bootstrap.assert_queries(&[]);
        assert_eq!(origin.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        drop(snapshot);
        assert!(weak.upgrade().is_none());
        assert!(runtime.answer(request()).await.is_err());
        runtime.shutdown().await;
        bootstrap.assert_queries(&[]);
        assert_eq!(origin.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        bootstrap.stop().await;
      }
    }).await;
}
