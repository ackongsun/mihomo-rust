use super::*;
use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use mihomo_config::parse_config_str;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

fn snapshot(yaml: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap()
}

fn domain(host: &str) -> FlowMetadata {
    FlowMetadata::new(Network::Udp, Destination::Domain(host.into()), 5353)
}

fn literal(ip: IpAddr) -> FlowMetadata {
    FlowMetadata::new(Network::Udp, Destination::Ip(ip), 5353)
}

#[tokio::test]
async fn udp_direct_literals_default_and_direct_mode_need_no_resolver() {
    for yaml in [
        "{}",
        "rules: ['MATCH,DIRECT']",
        "mode: direct\nrules: ['MATCH,REJECT']",
    ] {
        let state = snapshot(yaml);
        for ip in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
            assert_eq!(
                state.udp_destination(&literal(ip)).await.unwrap(),
                Some(SocketAddr::new(ip, 5353))
            );
        }
        assert!(state.resolver.get().is_none());
    }
}

#[tokio::test]
async fn udp_builtin_localhost_retains_domain_matching_and_ipv4_hosts_value() {
    for option in ["", ",no-resolve"] {
        let state = snapshot(&format!(
            "rules: ['IP-CIDR,127.0.0.0/8,DIRECT{option}', 'MATCH,REJECT']"
        ));
        for host in ["localhost", "LOCALHOST", "LocalHost"] {
            assert_eq!(
                state.udp_destination(&domain(host)).await.unwrap(),
                Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353)))
            );
        }
        assert!(state.resolver.get().is_none());
    }
    let state = snapshot(
        "rules: ['DOMAIN,localhost,REJECT', 'IP-CIDR6,::1/128,REJECT-DROP', 'MATCH,DIRECT']",
    );
    assert_eq!(
        state.udp_destination(&domain("LOCALHOST")).await.unwrap(),
        None
    );
    assert_eq!(
        state
            .udp_destination(&literal(Ipv6Addr::LOCALHOST.into()))
            .await
            .unwrap(),
        None
    );
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn udp_domain_source_and_no_resolve_rules_reject_without_dns() {
    let state = snapshot("rules: ['DOMAIN,exact.invalid,REJECT', 'DOMAIN-SUFFIX,suffix.invalid,REJECT-DROP', 'SRC-IP-CIDR,192.0.2.0/24,REJECT', 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'MATCH,REJECT-DROP']");
    for flow in [
        domain("exact.invalid"),
        domain("a.suffix.invalid"),
        domain("other.invalid").with_source_ip(Ipv4Addr::new(192, 0, 2, 7).into()),
        domain("unresolved.invalid"),
    ] {
        assert_eq!(state.udp_destination(&flow).await.unwrap(), None);
    }
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn udp_source_ip_rules_use_the_datagram_source() {
    let state = snapshot("rules: ['SRC-IP-CIDR,192.0.2.0/24,DIRECT', 'MATCH,REJECT']");
    let flow = literal(Ipv4Addr::LOCALHOST.into());
    assert_eq!(state.udp_destination(&flow).await.unwrap(), None);
    assert!(state
        .udp_destination(
            &flow
                .clone()
                .with_source_ip(Ipv4Addr::new(192, 0, 2, 7).into())
        )
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        state
            .udp_destination(&flow.with_source_ip(Ipv4Addr::new(198, 51, 100, 7).into()))
            .await
            .unwrap(),
        None
    );
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn udp_nested_select_is_rechecked_for_each_datagram() {
    let state = snapshot("proxy-groups:\n- {name: outer, type: select, proxies: [inner, REJECT-DROP]}\n- {name: inner, type: select, proxies: [DIRECT, REJECT]}\nrules: ['MATCH,outer']");
    let flow = literal(Ipv4Addr::LOCALHOST.into());
    assert!(state.udp_destination(&flow).await.unwrap().is_some());
    assert!(state.select_group("inner", "REJECT"));
    assert_eq!(state.udp_destination(&flow).await.unwrap(), None);
    assert!(state.select_group("outer", "REJECT-DROP"));
    assert!(state.select_group("inner", "DIRECT"));
    assert_eq!(state.udp_destination(&flow).await.unwrap(), None);
    assert!(state.select_group("outer", "inner"));
    assert!(state.udp_destination(&flow).await.unwrap().is_some());
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn udp_supported_builtin_aliases_advertise_and_apply_udp_capabilities() {
    for option in ["", ", udp: false"] {
        let state = snapshot(&format!("proxies: [{{name: pass, type: direct{option}}}, {{name: stop, type: reject{option}}}]\nproxy-groups: [{{name: choice, type: select, proxies: [pass, stop]}}]\nrules: ['MATCH,choice']"));
        for name in ["pass", "stop"] {
            let route = state.registry.resolve_name(name).unwrap();
            assert!(state.registry.describe(route).udp);
            assert_eq!(
                state.registry.decide(route, Network::Udp).kind,
                Kind::Adapter
            );
        }
        assert_eq!(
            state.udp_destination(&domain("localhost")).await.unwrap(),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353)))
        );
        assert!(state.select_group("choice", "stop"));
        assert_eq!(
            state
                .udp_destination(&domain("must-not-resolve.invalid"))
                .await
                .unwrap(),
            None
        );
        assert!(state.resolver.get().is_none());
    }
}

#[tokio::test]
async fn udp_proxy_or_isolated_target_never_falls_through_to_direct() {
    for node in [
        "{name: proxy, type: http, server: proxy.invalid, port: 8080}",
        "{name: proxy, type: socks5, server: proxy.invalid, port: 1080}",
        "{name: proxy, type: ss, server: proxy.invalid, port: 8388}",
        "{name: proxy, type: http, server: proxy.invalid, port: 8080, tls: true}",
        "{name: proxy, type: http, server: proxy.invalid, port: 8080, udp: true}",
        "{name: proxy, type: socks5, server: proxy.invalid, port: 1080, udp: true, tls: true, fingerprint: synthetic-pin}",
        "{name: proxy, type: socks5, server: proxy.invalid, port: 1080, udp: true, dialer-proxy: secret}",
        "{name: proxy, type: direct, password: secret}",
        "{name: proxy, type: reject, udp: true}",
    ] {
        for target in ["proxy", "choice"] {
            let state = snapshot(&format!("proxies: [{node}]\nproxy-groups: [{{name: choice, type: select, proxies: [proxy, DIRECT]}}]\nrules: ['DOMAIN,private.invalid,{target}', 'MATCH,DIRECT']"));
            let flow = domain("private.invalid");
            assert_eq!(state.resolve_route(&flow, None, None).unwrap(), Some(target));
            let error = state.udp_destination(&flow).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(!error.to_string().contains("secret"));
            assert!(state.resolver.get().is_none());
            assert!(
                !state
                    .registry
                    .describe(state.registry.resolve_name("proxy").unwrap())
                    .udp
            );
        }
    }
}

#[tokio::test]
async fn udp_enabled_socks5_has_tcp_and_udp_capabilities_and_a_direct_only_facade() {
    let state = snapshot("proxies: [{name: proxy, type: socks5, server: proxy.invalid, port: 1080, udp: true}]\nrules: ['MATCH,proxy', 'MATCH,DIRECT']");
    let route = state.registry.resolve_name("proxy").unwrap();
    assert!(state.unsupported_proxies().is_empty());
    let descriptor = state.registry.describe(route);
    assert!(descriptor.tcp && descriptor.udp);
    assert_eq!(
        state.registry.decide(route, Network::Udp).kind,
        Kind::Adapter
    );
    let flow = literal(Ipv4Addr::LOCALHOST.into());
    assert_eq!(
        state.udp_route(&flow).await.unwrap(),
        UdpRoute::Socks5 {
            route,
            target: SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))
        }
    );
    assert_eq!(
        state.udp_destination(&flow).await.unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    let mut tcp = flow.clone();
    tcp.network = Network::Tcp;
    assert_eq!(state.tcp_route(&tcp).await.unwrap(), route);
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn udp_socks5_select_plan_is_rebuilt_for_each_datagram() {
    let state = snapshot("proxies: [{name: proxy, type: socks5, server: proxy.invalid, port: 1080, udp: true}, {name: disabled, type: socks5, server: proxy.invalid, port: 1080, udp: false}]\nproxy-groups: [{name: choice, type: select, proxies: [proxy, DIRECT, REJECT, disabled]}]\nrules: ['MATCH,choice', 'MATCH,DIRECT']");
    let route = state.registry.resolve_name("proxy").unwrap();
    let flow = literal(Ipv6Addr::LOCALHOST.into());
    let target = SocketAddr::from((Ipv6Addr::LOCALHOST, 5353));
    assert_eq!(
        state.udp_route(&flow).await.unwrap(),
        UdpRoute::Socks5 { route, target }
    );
    assert!(state.select_group("choice", "DIRECT"));
    assert_eq!(
        state.udp_route(&flow).await.unwrap(),
        UdpRoute::Direct(target)
    );
    assert!(state.select_group("choice", "REJECT"));
    assert_eq!(state.udp_route(&flow).await.unwrap(), UdpRoute::Drop);
    assert!(state.select_group("choice", "disabled"));
    assert_eq!(
        state.udp_route(&flow).await.unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert!(state.select_group("choice", "proxy"));
    assert_eq!(
        state.udp_route(&flow).await.unwrap(),
        UdpRoute::Socks5 { route, target }
    );
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn udp_wrong_network_and_zero_port_fail_before_routing_or_dns() {
    let state = snapshot("rules: ['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT']");
    let mut flow = domain("must-not-resolve.invalid");
    flow.network = Network::Tcp;
    assert_eq!(
        state.udp_destination(&flow).await.unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    flow.network = Network::Udp;
    flow.destination_port = 0;
    assert_eq!(
        state.udp_destination(&flow).await.unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(state.resolver.get().is_none());
}

#[derive(Clone, Copy)]
enum DnsReply {
    Address(Ipv4Addr),
    Missing,
    Silent,
}

struct LocalDns {
    address: SocketAddr,
    reply: Arc<Mutex<DnsReply>>,
    queries: Arc<Mutex<Vec<String>>>,
    observed: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl LocalDns {
    async fn start(reply: DnsReply) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let reply = Arc::new(Mutex::new(reply));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::new(Notify::new());
        let mode = reply.clone();
        let received = queries.clone();
        let ready = observed.clone();
        let task = tokio::spawn(async move {
            let mut packet = [0; 2048];
            loop {
                let (length, source) = socket.recv_from(&mut packet).await.unwrap();
                let request = Message::from_vec(&packet[..length]).unwrap();
                for query in &request.queries {
                    let mut queries = received.lock().unwrap();
                    assert!(queries.len() < 128, "fixture query budget exceeded");
                    queries.push(query.name().to_ascii().to_ascii_lowercase());
                }
                ready.notify_one();
                let reply = *mode.lock().unwrap();
                if matches!(reply, DnsReply::Silent) {
                    continue;
                }
                let mut response = Message::response(request.id, request.op_code);
                response.metadata.recursion_desired = request.recursion_desired;
                response.metadata.recursion_available = true;
                response.metadata.response_code = if matches!(reply, DnsReply::Missing) {
                    ResponseCode::NXDomain
                } else {
                    ResponseCode::NoError
                };
                response.add_queries(request.queries.clone());
                if let DnsReply::Address(ip) = reply {
                    for query in &request.queries {
                        if query.query_type() == RecordType::A {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                0,
                                RData::A(ip.into()),
                            ));
                        }
                    }
                }
                socket
                    .send_to(&response.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            reply,
            queries,
            observed,
            task,
        }
    }

    fn install(&self, state: &RuntimeSnapshot) {
        assert!(state
            .resolver
            .set(AddressResolver::from_nameserver(self.address))
            .is_ok());
    }
}

impl Drop for LocalDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn udp_ip_rule_and_direct_share_one_result_but_next_datagram_resolves_again() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let dns = LocalDns::start(DnsReply::Address(Ipv4Addr::LOCALHOST)).await;
        let state = snapshot("rules: ['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT']");
        dns.install(&state);
        let flow = domain("origin.integration.test.");
        assert_eq!(
            state.udp_destination(&flow).await.unwrap(),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353)))
        );
        *dns.reply.lock().unwrap() = DnsReply::Address(Ipv4Addr::new(127, 0, 0, 2));
        assert_eq!(
            state.udp_destination(&flow).await.unwrap(),
            Some(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 5353)))
        );
        assert_eq!(
            *dns.queries.lock().unwrap(),
            ["origin.integration.test.", "origin.integration.test."]
        );
        state.shutdown_resolver().await;
    })
    .await
    .expect("one local DNS lookup per datagram");
}

#[tokio::test]
async fn udp_final_direct_resolves_only_after_matching() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let dns = LocalDns::start(DnsReply::Address(Ipv4Addr::LOCALHOST)).await;
        let state = snapshot("rules: ['IP-CIDR,127.0.0.0/8,REJECT,no-resolve', 'DOMAIN-SUFFIX,integration.test,DIRECT', 'MATCH,REJECT']");
        dns.install(&state);
        assert_eq!(state.udp_destination(&domain("origin.integration.test")).await.unwrap(), Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))));
        assert_eq!(*dns.queries.lock().unwrap(), ["origin.integration.test."]);
        state.shutdown_resolver().await;
    }).await.expect("DIRECT must resolve its domain once");
}

#[tokio::test]
async fn udp_socks5_plan_reuses_ip_rule_lookup_and_keeps_a_stable_leaf() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let dns = LocalDns::start(DnsReply::Address(Ipv4Addr::LOCALHOST)).await;
        let state = snapshot("proxies: [{name: proxy, type: socks5, server: proxy.integration.test, port: 1080, udp: true}]\nrules: ['IP-CIDR,127.0.0.0/8,proxy', 'MATCH,DIRECT']");
        dns.install(&state);
        let route = state.registry.resolve_name("proxy").unwrap();
        assert_eq!(state.udp_route(&domain("origin.integration.test.")).await.unwrap(), UdpRoute::Socks5 {route, target: SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))});
        assert_eq!(*dns.queries.lock().unwrap(), ["origin.integration.test."]);
        state.shutdown_resolver().await;
    }).await.expect("UDP planning must not resolve the proxy endpoint or repeat destination DNS");
}

#[path = "udp_proxy_tests.rs"]
mod proxy_tests;

#[tokio::test]
async fn udp_dns_failure_is_memoized_within_datagram_and_retryable_next_time() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let dns = LocalDns::start(DnsReply::Missing).await;
        let state = snapshot(
            "rules: ['IP-CIDR,127.0.0.0/8,REJECT', 'IP-CIDR,192.0.2.0/24,REJECT', 'MATCH,DIRECT']",
        );
        dns.install(&state);
        assert_eq!(
            state
                .udp_destination(&domain("missing.integration.test."))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let failed_queries = dns.queries.lock().unwrap().len();
        assert!(
            (1..=2).contains(&failed_queries),
            "one lookup can query A and AAAA, not restart per rule or DIRECT"
        );
        *dns.reply.lock().unwrap() = DnsReply::Address(Ipv4Addr::new(198, 51, 100, 2));
        assert_eq!(
            state
                .udp_destination(&domain("missing.integration.test."))
                .await
                .unwrap(),
            Some(SocketAddr::from((Ipv4Addr::new(198, 51, 100, 2), 5353)))
        );
        assert_eq!(dns.queries.lock().unwrap().len(), failed_queries + 1);
        state.shutdown_resolver().await;
    })
    .await
    .expect("a failed datagram must not poison the next lookup");
}

#[tokio::test]
async fn udp_failed_ip_rule_resolution_can_still_reach_a_reject_policy() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let dns = LocalDns::start(DnsReply::Missing).await;
        let state = snapshot("rules: ['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT-DROP']");
        dns.install(&state);
        assert_eq!(
            state
                .udp_destination(&domain("missing.integration.test."))
                .await
                .unwrap(),
            None
        );
        assert!((1..=2).contains(&dns.queries.lock().unwrap().len()));
        state.shutdown_resolver().await;
    })
    .await
    .expect("an earlier DNS failure must not bypass later rejection");
}

#[tokio::test]
async fn udp_rule_dns_initialization_failures_propagate() {
    let state = snapshot("rules: ['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT']");
    assert!(state
        .resolver
        .set(Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "synthetic resolver init failure"
        )))
        .is_ok());
    let error = state
        .udp_destination(&domain("origin.integration.test"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "synthetic resolver init failure");
}

#[tokio::test]
async fn udp_cancellation_then_shutdown_drains_owned_dns_work() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let dns = LocalDns::start(DnsReply::Silent).await;
        let state = Arc::new(snapshot(
            "rules: ['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,DIRECT']",
        ));
        dns.install(&state);
        let pending = state.clone();
        let task = tokio::spawn(async move {
            pending
                .udp_destination(&domain("slow.integration.test."))
                .await
        });
        dns.observed.notified().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        state.shutdown_resolver().await;
        assert_eq!(
            state
                .udp_destination(&domain("after-shutdown.integration.test."))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        // A shut-down DNS subsystem still permits literal DIRECT routing.
        assert!(state
            .udp_destination(&literal(Ipv4Addr::LOCALHOST.into()))
            .await
            .unwrap()
            .is_some());
    })
    .await
    .expect("cancelled UDP callers must not block resolver shutdown");
}

#[tokio::test]
async fn udp_dns_timeout_is_bounded_without_same_datagram_retry() {
    let dns = LocalDns::start(DnsReply::Silent).await;
    let state = Arc::new(snapshot(
        "rules: ['IP-CIDR,127.0.0.0/8,REJECT', 'MATCH,DIRECT']",
    ));
    dns.install(&state);
    let pending = state.clone();
    let task = tokio::spawn(async move {
        pending
            .udp_destination(&domain("deadline.integration.test."))
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), dns.observed.notified())
        .await
        .expect("local DNS must observe the first query");
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(6)).await;
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(started.elapsed() < Duration::from_secs(7));
    tokio::time::resume();
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn geoip_udp_resolution_retains_one_result_and_retries_next_datagram() {
    let dns = LocalDns::start(DnsReply::Address(Ipv4Addr::LOCALHOST)).await;
    let state =
        snapshot("rules: ['GEOIP,missing,REJECT', 'GEOIP,zz,DIRECT,no-resolve', 'MATCH,REJECT']");
    dns.install(&state);
    assert!(state
        .geoip
        .set(
            mihomo_geodata::CountryMatcher::from_bytes(
                include_bytes!("../../mihomo-geodata/tests/data/meta.mmdb").to_vec(),
            )
            .map(std::sync::Arc::new),
        )
        .is_ok());
    let mut request = domain("geoip.test");
    request.destination_port = 443;
    assert_eq!(
        state.udp_route(&request).await.unwrap(),
        UdpRoute::Direct("127.0.0.1:443".parse().unwrap())
    );
    assert_eq!(
        dns.queries
            .lock()
            .unwrap()
            .iter()
            .filter(|name| name.as_str() == "geoip.test.")
            .count(),
        1
    );
    *dns.reply.lock().unwrap() = DnsReply::Missing;
    assert_eq!(state.udp_route(&request).await.unwrap(), UdpRoute::Drop);
    assert!(dns.queries.lock().unwrap().len() > 1);
}
