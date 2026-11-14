use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hickory_resolver::proto::{
    op::Message,
    rr::{RData, Record, RecordType},
};
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::{parse_config_str, Config};
use mihomo_outbound::{DIRECT_ROUTE, REJECT_DROP_ROUTE, REJECT_ROUTE};
use mihomo_rule_provider::{compile_inline, Behavior, Limits, ProviderData};
use mihomo_transport::AddressResolver;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::{RoutingMode, RuntimeSnapshot, UdpRoute};

const DEADLINE: Duration = Duration::from_secs(5);
const META: &[u8] = include_bytes!("../../mihomo-geodata/tests/data/meta.mmdb");

fn configuration(base: &str, providers: &str) -> Config {
    let mut config = parse_config_str(base).unwrap();
    // Keep core contracts independent of the app's top-level feature gate.
    config.rule_providers = serde_yaml::from_str(providers).unwrap();
    config
}

fn snapshot(base: &str, providers: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&configuration(base, providers)).unwrap()
}

fn data(behavior: Behavior, payload: &[&str]) -> ProviderData {
    let payload = payload
        .iter()
        .map(|entry| (*entry).to_string())
        .collect::<Vec<_>>();
    compile_inline(behavior, &payload, &Limits::default()).unwrap()
}

fn domain(network: Network, name: &str) -> FlowMetadata {
    FlowMetadata::new(network, Destination::Domain(name.into()), 443)
}

fn ip(network: Network, address: &str) -> FlowMetadata {
    FlowMetadata::new(network, Destination::Ip(address.parse().unwrap()), 443)
}

struct PendingQuery {
    name: String,
    respond: oneshot::Sender<Ipv4Addr>,
}

/// The only resolver used by these tests. An unexpected lookup waits here,
/// rather than reaching a host resolver or an external endpoint.
struct ControlledDns {
    address: SocketAddr,
    requests: mpsc::Receiver<PendingQuery>,
    task: JoinHandle<()>,
}

impl ControlledDns {
    async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let (sender, requests) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            let mut bytes = [0; 2048];
            for _ in 0..32 {
                let Ok(Ok((length, source))) =
                    timeout(DEADLINE, socket.recv_from(&mut bytes)).await
                else {
                    return;
                };
                let query = Message::from_vec(&bytes[..length]).unwrap();
                assert_eq!(query.queries.len(), 1);
                let (respond, response) = oneshot::channel();
                let pending = PendingQuery {
                    name: query.queries[0].name().to_ascii(),
                    respond,
                };
                if !matches!(timeout(DEADLINE, sender.send(pending)).await, Ok(Ok(()))) {
                    return;
                }
                let Ok(Ok(answer)) = timeout(DEADLINE, response).await else {
                    return;
                };
                let mut reply = Message::response(query.id, query.op_code);
                reply.metadata.recursion_desired = query.recursion_desired;
                reply.metadata.recursion_available = true;
                reply.add_queries(query.queries.clone());
                if query.queries[0].query_type() == RecordType::A {
                    reply.add_answer(Record::from_rdata(
                        query.queries[0].name().clone(),
                        0,
                        RData::A(answer.into()),
                    ));
                }
                let encoded = reply.to_vec().unwrap();
                if !matches!(
                    timeout(DEADLINE, socket.send_to(&encoded, source)).await,
                    Ok(Ok(_))
                ) {
                    return;
                }
            }
        });
        Self {
            address,
            requests,
            task,
        }
    }

    fn install(&self, state: &RuntimeSnapshot) {
        assert!(state
            .resolver
            .set(AddressResolver::from_nameserver(self.address))
            .is_ok());
    }

    async fn next(&mut self) -> PendingQuery {
        timeout(DEADLINE, self.requests.recv())
            .await
            .unwrap()
            .unwrap()
    }

    fn assert_no_query(&mut self) {
        assert!(matches!(
            self.requests.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
}

impl Drop for ControlledDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-provider-core-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn provider_references_remain_one_ordered_outer_rule_and_unknown_names_have_fixed_errors() {
    let state = snapshot("proxy-groups: [{name: outer, type: select, proxies: [REJECT, DIRECT]}]\nrules: ['RULE-SET,p,outer', 'MATCH,DIRECT']", "p: {type: inline, behavior: classical, payload: ['DOMAIN,a.test', 'DST-PORT,443']}");
    assert_eq!(state.rules().len(), 2);
    assert!(
        matches!(&state.rules()[0], mihomo_rules::Rule::RuleSet { provider, target, .. } if provider == "p" && target == "outer")
    );
    assert_eq!(state.rule_count(), 2);
    assert_eq!(
        state
            .resolve_route(&domain(Network::Tcp, "a.test"), None, None)
            .unwrap(),
        Some("outer")
    );
    let mut errors = Vec::new();
    for name in ["private-sentinel-one", "private-sentinel-two"] {
        let config = configuration(&format!("rules: ['RULE-SET,{name},REJECT']"), "{}");
        let error = RuntimeSnapshot::from_config(&config)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("private-sentinel"));
        errors.push(error);
    }
    assert_eq!(errors[0], errors[1]);
}

#[test]
fn empty_inline_provider_is_ready_but_invalid_inline_or_fallback_content_fails_compilation() {
    let state = snapshot(
        "rules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
        "p: {type: inline, behavior: domain, payload: []}",
    );
    let pin = state.rule_provider_reader().pin_serving().unwrap();
    assert_eq!(pin.version(0).unwrap().data().rule_count(), 0);
    assert_eq!(
        state
            .resolve_route(&ip(Network::Tcp, "192.0.2.1"), None, None)
            .unwrap(),
        Some("DIRECT")
    );
    for providers in [
        "p: {type: inline, behavior: ipcidr, payload: ['private-sentinel/33']}",
        "p: {type: file, behavior: domain, path: never-read.yaml, payload: ['private-sentinel/invalid']}",
        "p: {type: inline, behavior: classical, payload: ['GEOSITE,private-sentinel']}",
    ] {
        let config = configuration("rules: ['RULE-SET,p,REJECT']", providers);
        let error = RuntimeSnapshot::from_config(&config).unwrap_err().to_string();
        assert!(!error.contains("private-sentinel"));
        assert!(!error.contains("never-read.yaml"));
    }
}

#[tokio::test]
async fn inline_domain_ip_and_classical_providers_route_tcp_udp_and_pure_queries() {
    timeout(DEADLINE, async {
        for (providers, matched) in [
            ("p: {type: inline, behavior: domain, payload: ['target.test']}", domain(Network::Tcp, "target.test")),
            ("p: {type: inline, behavior: ipcidr, payload: ['192.0.2.0/24']}", ip(Network::Tcp, "192.0.2.1")),
            ("p: {type: inline, behavior: classical, payload: ['DST-PORT,443']}", domain(Network::Tcp, "target.test")),
        ] {
            let state = snapshot("proxy-groups: [{name: outer, type: select, proxies: [REJECT, DIRECT]}]\nrules: ['RULE-SET,p,outer', 'MATCH,DIRECT']", providers);
            let mut dns = ControlledDns::start().await;
            dns.install(&state);
            assert!(state.rule_provider_reader().pin_serving().unwrap().is_ready());
            assert_eq!(state.resolve_route(&matched, None, None).unwrap(), Some("outer"));
            assert_eq!(state.tcp_route(&matched).await.unwrap(), REJECT_ROUTE);
            let mut udp = matched.clone();
            udp.network = Network::Udp;
            assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
            let mut unmatched = ip(Network::Tcp, "198.51.100.1");
            unmatched.destination_port = 80;
            assert_eq!(state.resolve_route(&unmatched, None, None).unwrap(), Some("DIRECT"));
            assert_eq!(state.tcp_route(&unmatched).await.unwrap(), DIRECT_ROUTE);
            unmatched.network = Network::Udp;
            assert_eq!(state.udp_route(&unmatched).await.unwrap(), UdpRoute::Direct("198.51.100.1:80".parse().unwrap()));
            dns.assert_no_query();
            state.shutdown_resolver().await;
        }
    }).await.unwrap();
}

#[tokio::test]
async fn classical_domain_match_precedes_later_ip_dns_and_outer_no_resolve_disables_it() {
    timeout(DEADLINE, async {
        for (rule, payload, expected) in [
            (
                "RULE-SET,p,REJECT",
                "['DOMAIN,target.test', 'IP-CIDR,192.0.2.0/24']",
                REJECT_ROUTE,
            ),
            (
                "RULE-SET,p,REJECT,no-resolve",
                "['IP-CIDR,192.0.2.0/24']",
                REJECT_DROP_ROUTE,
            ),
        ] {
            let state = snapshot(
                &format!("rules: ['{rule}', 'MATCH,REJECT-DROP']"),
                &format!("p: {{type: inline, behavior: classical, payload: {payload}}}"),
            );
            let mut dns = ControlledDns::start().await;
            dns.install(&state);
            assert_eq!(
                state
                    .tcp_route(&domain(Network::Tcp, "target.test"))
                    .await
                    .unwrap(),
                expected
            );
            assert_eq!(
                state
                    .udp_route(&domain(Network::Udp, "target.test"))
                    .await
                    .unwrap(),
                UdpRoute::Drop
            );
            dns.assert_no_query();
            state.shutdown_resolver().await;
        }
        let state = snapshot(
            "rules: ['RULE-SET,p,REJECT,no-resolve', 'MATCH,DIRECT']",
            "p: {type: inline, behavior: ipcidr, payload: ['192.0.2.0/24']}",
        );
        assert_eq!(
            state
                .resolve_route(
                    &domain(Network::Tcp, "target.test"),
                    None,
                    Some("192.0.2.1".parse().unwrap())
                )
                .unwrap(),
            Some("REJECT")
        );
        assert_eq!(
            state
                .tcp_route(&ip(Network::Tcp, "192.0.2.1"))
                .await
                .unwrap(),
            REJECT_ROUTE
        );
        assert_eq!(
            state
                .udp_route(&ip(Network::Udp, "192.0.2.1"))
                .await
                .unwrap(),
            UdpRoute::Drop
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn classical_reached_ip_rule_resolves_before_later_domain_rule() {
    timeout(DEADLINE, async {
        let state = Arc::new(snapshot("rules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']", "p: {type: inline, behavior: classical, payload: ['DOMAIN,earlier.test', 'IP-CIDR,192.0.2.0/24', 'DOMAIN,later.test']}"));
        let mut dns = ControlledDns::start().await;
        dns.install(&state);
        assert_eq!(state.tcp_route(&domain(Network::Tcp, "earlier.test")).await.unwrap(), REJECT_ROUTE);
        dns.assert_no_query();
        let mut jobs = JoinSet::new();
        let owned = state.clone();
        jobs.spawn(async move { owned.tcp_route(&domain(Network::Tcp, "later.test")).await });
        let query = dns.next().await;
        assert_eq!(query.name, "later.test.");
        query.respond.send(Ipv4Addr::new(198, 51, 100, 1)).unwrap();
        assert_eq!(jobs.join_next().await.unwrap().unwrap().unwrap(), REJECT_ROUTE);
        state.shutdown_resolver().await;
    }).await.unwrap();
}

#[tokio::test]
async fn source_provider_swaps_ip_and_ports_but_keeps_domain_and_inbound_identity() {
    timeout(DEADLINE, async {
        for providers in [
            "p: {type: inline, behavior: ipcidr, payload: ['192.0.2.0/24']}",
            "p: {type: inline, behavior: classical, payload: ['DST-PORT,12345']}",
            "p: {type: inline, behavior: classical, payload: ['SRC-PORT,443']}",
            "p: {type: inline, behavior: classical, payload: ['IN-PORT,7890']}",
            "p: {type: inline, behavior: classical, payload: ['DOMAIN,kept.test']}",
            "p: {type: inline, behavior: domain, payload: ['kept.test']}",
        ] {
            let state = snapshot(
                "rules: ['RULE-SET,p,REJECT,src', 'MATCH,REJECT-DROP']",
                providers,
            );
            let mut dns = ControlledDns::start().await;
            dns.install(&state);
            let request = domain(Network::Tcp, "kept.test")
                .with_source_addr("192.0.2.7:12345".parse().unwrap())
                .with_inbound_port(7890);
            assert_eq!(
                state.resolve_route(&request, None, None).unwrap(),
                Some("REJECT")
            );
            assert_eq!(state.tcp_route(&request).await.unwrap(), REJECT_ROUTE);
            let mut udp = request.clone();
            udp.network = Network::Udp;
            assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
            dns.assert_no_query();
            state.shutdown_resolver().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn missing_source_ip_does_not_become_unspecified_or_borrow_the_resolved_destination() {
    timeout(DEADLINE, async {
        let state = snapshot(
            "rules: ['RULE-SET,p,REJECT,src', 'MATCH,REJECT-DROP']",
            "p: {type: inline, behavior: ipcidr, payload: ['0.0.0.0/0', '::/0']}",
        );
        let mut dns = ControlledDns::start().await;
        dns.install(&state);
        let request = domain(Network::Tcp, "source-missing.test");
        assert_eq!(
            state
                .resolve_route(&request, None, Some("192.0.2.1".parse().unwrap()))
                .unwrap(),
            Some("REJECT-DROP")
        );
        assert_eq!(state.tcp_route(&request).await.unwrap(), REJECT_DROP_ROUTE);
        assert_eq!(
            state
                .udp_route(&domain(Network::Udp, "source-missing.test"))
                .await
                .unwrap(),
            UdpRoute::Drop
        );
        dns.assert_no_query();
        state.shutdown_resolver().await;
        let state = snapshot(
            "rules: ['RULE-SET,p,REJECT,src', 'MATCH,REJECT-DROP']",
            "p: {type: inline, behavior: domain, payload: ['kept.test']}",
        );
        assert_eq!(
            state
                .resolve_route(&domain(Network::Tcp, "kept.test"), None, None)
                .unwrap(),
            Some("REJECT")
        );
        let state = snapshot(
            "rules: ['RULE-SET,p,REJECT,src', 'MATCH,REJECT-DROP']",
            "p: {type: inline, behavior: classical, payload: ['SRC-IP-CIDR,198.51.100.0/24']}",
        );
        assert_eq!(
            state
                .resolve_route(&ip(Network::Tcp, "198.51.100.1"), None, None)
                .unwrap(),
            Some("REJECT")
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn missing_or_only_fallback_external_slots_block_all_ordinary_modes_until_ready() {
    timeout(DEADLINE, async {
        for payload in ["", ", payload: ['target.test']"] {
            let state = snapshot(
                "rules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
                &format!("p: {{type: file, behavior: domain, path: fixture.yaml{payload}}}"),
            );
            let reader = state.rule_provider_reader();
            let initial = reader.pin();
            assert_eq!(initial.version(0).is_some(), !payload.is_empty());
            assert!(!initial.is_ready());
            for mode in [RoutingMode::Rule, RoutingMode::Direct, RoutingMode::Global] {
                state.set_mode(mode);
                assert_eq!(
                    state
                        .resolve_route(&ip(Network::Tcp, "192.0.2.1"), None, None)
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::NotConnected
                );
                assert_eq!(
                    state
                        .tcp_route(&ip(Network::Tcp, "192.0.2.1"))
                        .await
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::NotConnected
                );
                assert_eq!(
                    state
                        .udp_route(&ip(Network::Udp, "192.0.2.1"))
                        .await
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::NotConnected
                );
            }
            let mut writer = state.take_rule_provider_writer().unwrap();
            assert!(state.take_rule_provider_writer().is_err());
            writer
                .prepare_update(
                    0,
                    data(Behavior::Domain, &["target.test"]),
                    SystemTime::UNIX_EPOCH,
                )
                .unwrap()
                .commit();
            writer.mark_ready().unwrap();
            state.set_mode(RoutingMode::Direct);
            assert_eq!(
                state
                    .tcp_route(&ip(Network::Tcp, "192.0.2.1"))
                    .await
                    .unwrap(),
                DIRECT_ROUTE
            );
            assert!(!initial.is_ready());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn provider_process_flags_follow_updates_while_old_pins_and_timestamps_stay_stable() {
    timeout(DEADLINE, async {
        let state = snapshot(
            "rules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
            "p: {type: inline, behavior: classical, payload: ['DOMAIN,old.test']}",
        );
        let reader = state.rule_provider_reader();
        let old = reader.pin_serving().unwrap();
        let original_time = old.version(0).unwrap().updated_at();
        let mut writer = state.take_rule_provider_writer().unwrap();
        let updated_at = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        writer
            .prepare_update(
                0,
                data(Behavior::Classical, &["PROCESS-NAME,worker"]),
                updated_at,
            )
            .unwrap()
            .commit();
        let process = reader.pin_serving().unwrap();
        assert!(process.needs_process());
        assert!(!old.needs_process());
        assert_eq!(old.version(0).unwrap().updated_at(), original_time);
        assert_eq!(process.version(0).unwrap().updated_at(), updated_at);
        let tcp = ip(Network::Tcp, "192.0.2.1").with_process_name("worker");
        assert_eq!(
            state.resolve_route(&tcp, None, None).unwrap(),
            Some("REJECT")
        );
        assert_eq!(state.tcp_route(&tcp).await.unwrap(), REJECT_ROUTE);
        let mut udp = tcp;
        udp.network = Network::Udp;
        assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
        writer
            .prepare_update(
                0,
                data(Behavior::Domain, &["next.test"]),
                updated_at + Duration::from_secs(1),
            )
            .unwrap()
            .commit();
        assert!(!reader.pin_serving().unwrap().needs_process());
        assert!(process.needs_process());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_and_udp_pin_one_provider_generation_across_pending_dns() {
    timeout(DEADLINE, async {
        for network in [Network::Tcp, Network::Udp] {
            let state = Arc::new(snapshot("rules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']", "p: {type: inline, behavior: classical, payload: ['IP-CIDR,192.0.2.0/24', 'PROCESS-NAME,worker']}"));
            let mut dns = ControlledDns::start().await;
            dns.install(&state);
            let reader = state.rule_provider_reader();
            let old = reader.pin_serving().unwrap();
            let mut writer = state.take_rule_provider_writer().unwrap();
            let mut jobs = JoinSet::new();
            let owned = state.clone();
            jobs.spawn(async move {
                match network {
                    Network::Tcp => owned.tcp_route(&domain(network, "await.test")).await.map(|route| route == REJECT_ROUTE),
                    Network::Udp => owned.udp_route(&domain(network, "await.test")).await.map(|route| route == UdpRoute::Drop),
                }
            });
            let query = dns.next().await;
            assert_eq!(query.name, "await.test.");
            writer.prepare_update(0, data(Behavior::Domain, &["next.test"]), SystemTime::UNIX_EPOCH + Duration::from_secs(20)).unwrap().commit();
            assert!(!reader.pin_serving().unwrap().needs_process());
            assert!(old.needs_process());
            query.respond.send(Ipv4Addr::new(192, 0, 2, 1)).unwrap();
            assert!(jobs.join_next().await.unwrap().unwrap().unwrap());
            let next = ip(network, "192.0.2.1");
            match network {
                Network::Tcp => assert_eq!(state.tcp_route(&next).await.unwrap(), DIRECT_ROUTE),
                Network::Udp => assert_eq!(state.udp_route(&next).await.unwrap(), UdpRoute::Direct("192.0.2.1:443".parse().unwrap())),
            }
            dns.assert_no_query();
            state.shutdown_resolver().await;
        }
    }).await.unwrap();
}

#[test]
fn provider_geoip_preflight_failure_does_not_publish_or_poison_retry() {
    let state = snapshot(
        "rules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']",
        "p: {type: inline, behavior: domain, payload: ['old.test']}",
    );
    let reader = state.rule_provider_reader();
    let old = reader.pin_serving().unwrap();
    let original_time = old.version(0).unwrap().updated_at();
    let mut writer = state.take_rule_provider_writer().unwrap();
    let candidate = data(Behavior::Classical, &["GEOIP,zz"]);
    let directory = Directory::new();
    assert_eq!(
        state
            .preflight_rule_provider(&candidate, &directory.0)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(state.geoip.get().is_none());
    assert!(Arc::ptr_eq(&old, &reader.pin_serving().unwrap()));
    std::fs::write(
        directory.0.join("geoip.metadb"),
        b"invalid synthetic database",
    )
    .unwrap();
    assert_eq!(
        state
            .preflight_rule_provider(&candidate, &directory.0)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert!(state.geoip.get().is_none());
    assert!(!reader.pin_serving().unwrap().needs_geoip());
    assert_eq!(
        reader
            .pin_serving()
            .unwrap()
            .version(0)
            .unwrap()
            .updated_at(),
        original_time
    );
    std::fs::write(directory.0.join("geoip.metadb"), META).unwrap();
    state
        .preflight_rule_provider(&candidate, &directory.0)
        .unwrap();
    assert!(Arc::ptr_eq(&old, &reader.pin_serving().unwrap()));
    assert!(state.geoip.get().is_some_and(Result::is_ok));
    let updated_at = SystemTime::UNIX_EPOCH + Duration::from_secs(30);
    writer
        .prepare_update(0, candidate, updated_at)
        .unwrap()
        .commit();
    let published = reader.pin_serving().unwrap();
    assert!(published.needs_geoip());
    assert!(!old.needs_geoip());
    assert_eq!(published.version(0).unwrap().updated_at(), updated_at);
    assert_eq!(old.version(0).unwrap().updated_at(), original_time);
    assert_eq!(
        state
            .resolve_route(&ip(Network::Tcp, "127.0.0.1"), None, None)
            .unwrap(),
        Some("REJECT")
    );
}

#[path = "ip_suffix_provider_tests.rs"]
mod ip_suffix_tests;
