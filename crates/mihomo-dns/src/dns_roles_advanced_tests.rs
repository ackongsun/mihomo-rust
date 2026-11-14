use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{
    rdata::{CNAME, TXT},
    DNSClass, Name, RData, Record, RecordType,
};
use mihomo_config::{Dns, DnsFallbackFilter, NameserverPolicy, Profile};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};

use crate::DnsRuntime;

const DEADLINE: Duration = Duration::from_secs(5);
const MAIN_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const POLICY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const PROXY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("DNS role fixture deadline")
}

#[derive(Clone, Copy)]
enum Reply {
    Answer(Ipv4Addr),
    Refused,
    Hold,
}

struct Peer {
    address: SocketAddr,
    queries: Arc<Mutex<Vec<(String, RecordType)>>>,
    received: Arc<Notify>,
    task: JoinHandle<()>,
}

impl Peer {
    async fn start(reply: Reply) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let observed = queries.clone();
        let received = Arc::new(Notify::new());
        let signal = received.clone();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 2048];
            for _ in 0..64 {
                let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..length]).unwrap();
                assert_eq!(request.queries.len(), 1);
                let query = &request.queries[0];
                assert_eq!(query.query_class(), DNSClass::IN);
                assert!(matches!(
                    query.query_type(),
                    RecordType::A | RecordType::TXT | RecordType::CNAME
                ));
                observed
                    .lock()
                    .unwrap()
                    .push((query.name().to_ascii(), query.query_type()));
                signal.notify_one();
                if matches!(reply, Reply::Hold) {
                    continue;
                }
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.metadata.recursion_desired = request.recursion_desired;
                response.metadata.recursion_available = true;
                if let Reply::Answer(ip) = reply {
                    let data = match query.query_type() {
                        RecordType::A => RData::A(ip.into()),
                        RecordType::TXT => RData::TXT(TXT::new(vec!["policy-payload".into()])),
                        RecordType::CNAME => {
                            RData::CNAME(CNAME(Name::from_ascii("canonical.roles.test.").unwrap()))
                        }
                        _ => unreachable!(),
                    };
                    response.add_answer(Record::from_rdata(query.name().clone(), 0, data));
                } else {
                    response.metadata.response_code = ResponseCode::Refused;
                }
                socket
                    .send_to(&response.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
            panic!("DNS role fixture query budget exhausted");
        });
        Self {
            address,
            queries,
            received,
            task,
        }
    }

    fn assert_queries(&self, expected: &[(&str, RecordType)]) {
        let expected = expected
            .iter()
            .map(|(name, kind)| ((*name).to_owned(), *kind))
            .collect::<Vec<_>>();
        assert_eq!(
            *self.queries.lock().unwrap(),
            expected,
            "peer {}",
            self.address
        );
    }

    async fn wait_for(&self, count: usize) {
        bounded(async {
            while self.queries.lock().unwrap().len() < count {
                self.received.notified().await;
            }
        })
        .await;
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

fn options(main: SocketAddr, bootstrap: SocketAddr) -> Dns {
    Dns {
        enable: true,
        enhanced_mode: Some("normal".into()),
        ipv6: false,
        use_hosts: false,
        use_system_hosts: false,
        nameserver: vec![main.to_string()],
        default_nameserver: vec![bootstrap.to_string()],
        ..Dns::default()
    }
}

fn policy(pattern: &str, peer: &Peer) -> NameserverPolicy {
    NameserverPolicy(vec![(pattern.into(), vec![peer.address.to_string()])])
}

fn runtime(options: &Dns) -> Arc<DnsRuntime> {
    DnsRuntime::from_config(options, &Profile::default(), Path::new(".")).unwrap()
}

fn request(name: &str, kind: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.id = 0x3456;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    message
}

fn assert_address(addresses: Vec<IpAddr>, expected: Ipv4Addr) {
    assert_eq!(addresses, vec![IpAddr::V4(expected)]);
}

#[tokio::test]
async fn domain_policy_replaces_main_and_fallback_for_messages_and_address_resolution() {
    bounded(async {
        for refused in [false, true] {
            let main = Peer::start(Reply::Answer(MAIN_IP)).await;
            let fallback = Peer::start(Reply::Answer(MAIN_IP)).await;
            let selected = Peer::start(if refused {
                Reply::Refused
            } else {
                Reply::Answer(POLICY_IP)
            })
            .await;
            let bootstrap = Peer::start(Reply::Answer(MAIN_IP)).await;
            let mut config = options(main.address, bootstrap.address);
            config.nameserver_policy = policy("+.policy.roles.test", &selected);
            config.fallback = vec![fallback.address.to_string()];
            config.fallback_filter = DnsFallbackFilter {
                geoip: false,
                domain: vec!["+.policy.roles.test".into()],
                ..DnsFallbackFilter::default()
            };
            let runtime = runtime(&config);
            for kind in [RecordType::A, RecordType::TXT, RecordType::CNAME] {
                let result = runtime
                    .answer(request("selected.policy.roles.test.", kind))
                    .await;
                if refused {
                    assert!(result.is_err(), "REFUSED policy must not use another group");
                } else {
                    let response = result.unwrap();
                    assert_eq!(response.id, 0x3456);
                    assert_eq!(response.response_code, ResponseCode::NoError);
                    assert_eq!(response.answers.len(), 1);
                    let expected = match kind {
                        RecordType::A => RData::A(POLICY_IP.into()),
                        RecordType::TXT => RData::TXT(TXT::new(vec!["policy-payload".into()])),
                        RecordType::CNAME => {
                            RData::CNAME(CNAME(Name::from_ascii("canonical.roles.test.").unwrap()))
                        }
                        _ => unreachable!(),
                    };
                    assert_eq!(response.answers[0].data, expected);
                }
            }
            let resolved = runtime
                .route_resolver()
                .lookup_ip("resolved.policy.roles.test")
                .await;
            if refused {
                assert!(resolved.is_err());
            } else {
                assert_address(resolved.unwrap(), POLICY_IP);
            }
            runtime.shutdown().await;
            selected.assert_queries(&[
                ("selected.policy.roles.test.", RecordType::A),
                ("selected.policy.roles.test.", RecordType::TXT),
                ("selected.policy.roles.test.", RecordType::CNAME),
                ("resolved.policy.roles.test.", RecordType::A),
            ]);
            main.assert_queries(&[]);
            fallback.assert_queries(&[]);
            bootstrap.assert_queries(&[]);
            for peer in [main, fallback, selected, bootstrap] {
                peer.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn equal_endpoint_lists_do_not_merge_main_proxy_and_direct_policies() {
    bounded(async {
        for proxy_policy in [false, true] {
            let shared = Peer::start(Reply::Answer(MAIN_IP)).await;
            let selected = Peer::start(Reply::Answer(POLICY_IP)).await;
            let proxy = Peer::start(Reply::Answer(PROXY_IP)).await;
            let bootstrap = Peer::start(Reply::Answer(MAIN_IP)).await;
            let mut config = options(shared.address, bootstrap.address);
            config.proxy_server_nameserver = config.nameserver.clone();
            config.direct_nameserver = config.nameserver.clone();
            config.nameserver_policy = policy("shared.roles.test", &selected);
            if proxy_policy {
                config.proxy_server_nameserver_policy = policy("shared.roles.test", &proxy);
            }
            let runtime = runtime(&config);
            assert!(runtime.direct_overrides_main());
            assert_address(
                runtime
                    .route_resolver()
                    .lookup_ip("shared.roles.test")
                    .await
                    .unwrap(),
                POLICY_IP,
            );
            assert_address(
                runtime
                    .proxy_resolver()
                    .lookup_ip("shared.roles.test")
                    .await
                    .unwrap(),
                if proxy_policy { PROXY_IP } else { MAIN_IP },
            );
            assert_address(
                runtime
                    .direct_resolver()
                    .lookup_ip("shared.roles.test")
                    .await
                    .unwrap(),
                MAIN_IP,
            );
            runtime.shutdown().await;
            selected.assert_queries(&[("shared.roles.test.", RecordType::A)]);
            if proxy_policy {
                proxy.assert_queries(&[("shared.roles.test.", RecordType::A)]);
                shared.assert_queries(&[("shared.roles.test.", RecordType::A)]);
            } else {
                proxy.assert_queries(&[]);
                shared.assert_queries(&[
                    ("shared.roles.test.", RecordType::A),
                    ("shared.roles.test.", RecordType::A),
                ]);
            }
            bootstrap.assert_queries(&[]);
            for peer in [shared, selected, proxy, bootstrap] {
                peer.stop().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn explicit_direct_follows_policy_only_when_enabled_and_omitted_direct_inherits_main() {
    bounded(async {
        for explicit in [false, true] {
            for follow in [false, true] {
                let shared = Peer::start(Reply::Answer(MAIN_IP)).await;
                let selected = Peer::start(Reply::Answer(POLICY_IP)).await;
                let bootstrap = Peer::start(Reply::Answer(MAIN_IP)).await;
                let mut config = options(shared.address, bootstrap.address);
                config.nameserver_policy = policy("follow.roles.test", &selected);
                config.proxy_server_nameserver = config.nameserver.clone();
                config.direct_nameserver_follow_policy = follow;
                if explicit {
                    config.direct_nameserver = config.nameserver.clone();
                }
                let runtime = runtime(&config);
                let uses_policy = !explicit || follow;
                assert_address(
                    runtime
                        .route_resolver()
                        .lookup_ip("follow.roles.test")
                        .await
                        .unwrap(),
                    POLICY_IP,
                );
                assert_address(
                    runtime
                        .direct_resolver()
                        .lookup_ip("follow.roles.test")
                        .await
                        .unwrap(),
                    if uses_policy { POLICY_IP } else { MAIN_IP },
                );
                assert_address(
                    runtime
                        .proxy_resolver()
                        .lookup_ip("follow.roles.test")
                        .await
                        .unwrap(),
                    MAIN_IP,
                );
                runtime.shutdown().await;
                let query = ("follow.roles.test.", RecordType::A);
                if uses_policy {
                    selected.assert_queries(&[query, query]);
                    shared.assert_queries(&[query]);
                } else {
                    selected.assert_queries(&[query]);
                    shared.assert_queries(&[query, query]);
                }
                bootstrap.assert_queries(&[]);
                for peer in [shared, selected, bootstrap] {
                    peer.stop().await;
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn shutdown_drains_pending_role_lookups_and_admits_no_more_queries() {
    bounded(async {
        let main = Peer::start(Reply::Answer(MAIN_IP)).await;
        let policy_pending = Peer::start(Reply::Hold).await;
        let proxy_pending = Peer::start(Reply::Hold).await;
        let direct_pending = Peer::start(Reply::Hold).await;
        let bootstrap = Peer::start(Reply::Answer(MAIN_IP)).await;
        let mut config = options(main.address, bootstrap.address);
        config.nameserver_policy = policy("pending.roles.test", &policy_pending);
        config.proxy_server_nameserver = vec![proxy_pending.address.to_string()];
        config.direct_nameserver = vec![direct_pending.address.to_string()];
        let runtime = runtime(&config);
        let mut lookups = JoinSet::new();
        for role in 0..3 {
            let runtime = runtime.clone();
            lookups.spawn(async move {
                let resolver = match role {
                    0 => runtime.route_resolver(),
                    1 => runtime.proxy_resolver(),
                    _ => runtime.direct_resolver(),
                };
                resolver.lookup_ip("pending.roles.test").await
            });
        }
        // Separate endpoint lists make these three independent resolver jobs;
        // equal lists may share a resolver and coalesce equal-name lookups.
        policy_pending.wait_for(1).await;
        proxy_pending.wait_for(1).await;
        direct_pending.wait_for(1).await;
        runtime.shutdown().await;
        while let Some(result) = lookups.join_next().await {
            assert!(result.unwrap().is_err());
        }
        assert_eq!(
            runtime
                .answer(request("closed.roles.test.", RecordType::A))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        for resolver in [
            runtime.route_resolver(),
            runtime.proxy_resolver(),
            runtime.direct_resolver(),
        ] {
            assert_eq!(
                resolver
                    .lookup_ip("closed.roles.test")
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotConnected
            );
        }
        for peer in [&policy_pending, &proxy_pending, &direct_pending] {
            peer.assert_queries(&[("pending.roles.test.", RecordType::A)]);
        }
        main.assert_queries(&[]);
        bootstrap.assert_queries(&[]);
        for peer in [
            main,
            policy_pending,
            proxy_pending,
            direct_pending,
            bootstrap,
        ] {
            peer.stop().await;
        }
    })
    .await;
}

#[test]
fn policy_and_default_upstreams_cannot_refer_to_the_dns_listener() {
    for (listen, endpoint) in [
        ("127.0.0.1:5353", "127.0.0.1:5353"),
        ("0.0.0.0:5353", "127.0.0.1:5353"),
        ("[::]:5353", "[::1]:5353"),
    ] {
        for role in ["main-policy", "proxy-policy", "default"] {
            for prefix in ["udp://", "tcp://"] {
                let mut config = options(
                    "127.0.0.2:53".parse().unwrap(),
                    "127.0.0.3:53".parse().unwrap(),
                );
                config.listen = listen.into();
                let endpoints = vec![format!("{prefix}{endpoint}")];
                match role {
                    "main-policy" => {
                        config.nameserver_policy =
                            NameserverPolicy(vec![("self.roles.test".into(), endpoints)])
                    }
                    "proxy-policy" => {
                        config.proxy_server_nameserver = vec!["127.0.0.4:53".into()];
                        config.proxy_server_nameserver_policy =
                            NameserverPolicy(vec![("self.roles.test".into(), endpoints)])
                    }
                    _ => config.default_nameserver = endpoints,
                }
                let error = DnsRuntime::validate(&config).unwrap_err();
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::InvalidInput,
                    "{role}/{listen}/{prefix}"
                );
                let diagnostic = crate::compile_diagnostic(&error).expect("typed listener loop");
                assert_eq!(
                    diagnostic.field(),
                    match role {
                        "main-policy" => "dns.nameserver-policy",
                        "proxy-policy" => "dns.proxy-server-nameserver-policy",
                        _ => "dns.default-nameserver",
                    }
                );
                assert_eq!(diagnostic.reason(), crate::CompileReason::ListenerLoop);
                assert_eq!(diagnostic.code(), "listener-loop");
            }
        }
    }
}
