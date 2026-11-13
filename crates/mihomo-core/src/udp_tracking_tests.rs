use crate::{ConnectionContext, RuntimeSnapshot, UdpRoute};
use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

fn snapshot(extra: &str) -> Arc<RuntimeSnapshot> {
    Arc::new(RuntimeSnapshot::from_config(&parse_config_str(extra).unwrap()).unwrap())
}

fn flow(source: &str, port: u16) -> FlowMetadata {
    FlowMetadata::new(
        Network::Udp,
        Destination::Ip("127.0.0.1".parse().unwrap()),
        port,
    )
    .with_source_addr(source.parse().unwrap())
}

struct AbortTask(tokio::task::JoinHandle<()>);
impl Drop for AbortTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[tokio::test]
async fn plan_captures_the_existing_source_before_dns_and_cannot_revive_it_after_close() {
    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::{RData, Record};
    tokio::time::timeout(Duration::from_secs(3), async {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let (seen, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let mut dns = AbortTask(tokio::spawn(async move {
            let mut bytes = [0; 2048];
            let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
            let request = Message::from_vec(&bytes[..length]).unwrap();
            assert_eq!(request.queries[0].name().to_ascii(), "blocked.udp.test.");
            seen.send(()).unwrap();
            released.await.unwrap();
            let mut response = Message::response(request.id, request.op_code);
            response.queries = request.queries.clone();
            response.metadata.recursion_available = true;
            response.add_answer(Record::from_rdata(request.queries[0].name().clone(), 60, RData::A(std::net::Ipv4Addr::LOCALHOST.into())));
            socket.send_to(&response.to_vec().unwrap(), source).await.unwrap();
        }));
        let snapshot = snapshot(&format!("dns: {{enable: true, ipv6: false, nameserver: ['{address}'], use-hosts: false, use-system-hosts: false}}\nrules: ['MATCH,DIRECT']"));
        snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
        let old = snapshot.udp_route_tracked(&flow("127.0.0.1:23001", 5001), ConnectionContext::new("Socks5", None)).await.unwrap().register().unwrap();
        let id = snapshot.connections().snapshot().connections[0].id.clone();
        let owned = snapshot.clone();
        let pending = tokio::spawn(async move {
            let flow = FlowMetadata::new(Network::Udp, Destination::Domain("blocked.udp.test".into()), 5002).with_source_addr("127.0.0.1:23001".parse().unwrap());
            owned.udp_route_tracked(&flow, ConnectionContext::new("Tun", None)).await
        });
        observed.await.unwrap();
        assert!(snapshot.connections().close(&id));
        let current = snapshot.udp_route_tracked(&flow("127.0.0.1:23001", 5003), ConnectionContext::new("Tun", None)).await.unwrap().register().unwrap();
        release.send(()).unwrap();
        let stale = pending.await.unwrap().unwrap();
        assert_eq!(stale.register().unwrap_err().kind(), io::ErrorKind::Interrupted);
        drop(old);
        assert_eq!(snapshot.connections().snapshot().connections.len(), 1);
        assert_eq!(snapshot.connections().snapshot().connections[0].metadata.destination_port, "5003");
        assert!(snapshot.udp_connection("127.0.0.1:23001".parse().unwrap()).is_some());
        drop(current);
        snapshot.shutdown_resolver().await;
        (&mut dns.0).await.unwrap();
    }).await.expect("UDP plan generation deadline");
}

#[tokio::test]
async fn udp_proxy_metadata_uses_the_selected_server_host_without_resolving_or_dialing_it() {
    for kind in ["socks5", "ss", "vmess", "vless", "trojan"] {
        let options = match kind {
            "ss" => ", cipher: aes-128-gcm, password: synthetic-udp-secret",
            "trojan" => ", password: synthetic-udp-secret",
            "vmess" | "vless" => ", uuid: b831381d-6324-4d53-ad4f-8cda48b30811",
            _ => "",
        };
        for server in ["127.0.0.2", "proxy-server.synthetic.test", "::1"] {
            let snapshot = snapshot(&format!(
                "proxies: [{{name: proxy, type: {kind}, server: '{server}', port: 8388, udp: true{options}}}]\nproxy-groups: [{{name: choice, type: select, proxies: [proxy]}}]\nrules: ['MATCH,choice']"
            ));
            assert!(snapshot.unsupported_proxies().is_empty());
            let plan = snapshot
                .udp_route_tracked(
                    &flow("127.0.0.1:23001", 5001),
                    ConnectionContext::new("Socks5", None),
                )
                .await
                .unwrap();
            assert!(plan.route.proxy_route_id().is_some());
            // The registry metadata is independent of the protocol handshake;
            // this core-only fixture marks the channel ready without opening it.
            let guard = plan.register().unwrap();
            let view = snapshot.connections().snapshot();
            let info = &view.connections[0];
            assert_eq!(info.metadata.remote_destination, server, "{kind}/{server}");
            assert_eq!(
                info.metadata.destination_ip,
                Some("127.0.0.1".parse().unwrap())
            );
            assert_eq!(info.chains, ["proxy", "choice"]);
            assert!(
                snapshot.resolver.get().is_none(),
                "metadata must not initialize a resolver"
            );
            assert!(snapshot.dns.get().is_none());
            assert!(snapshot.tls.get().is_none());
            assert!(snapshot.ss.get().is_none());
            drop(guard);
        }
    }
}

#[tokio::test]
async fn canonical_source_joins_targets_and_keeps_first_metadata_until_last_owner_drops() {
    let snapshot = snapshot("rules: ['DST-PORT,5001,DIRECT', 'MATCH,DIRECT']");
    let first = snapshot
        .udp_route_tracked(
            &flow("127.0.0.1:23001", 5001),
            ConnectionContext::new("Socks5", None),
        )
        .await
        .unwrap();
    let second = snapshot
        .udp_route_tracked(
            &flow("[::ffff:127.0.0.1]:23001", 5002),
            ConnectionContext::new("Tun", None),
        )
        .await
        .unwrap();
    assert!(
        snapshot.connections().snapshot().connections.is_empty(),
        "planning is not registration"
    );
    let first = first.register().unwrap();
    let second = second.register().unwrap();
    first.record_upload(3);
    second.record_upload(2);
    second.record_download(7);
    let view = snapshot.connections().snapshot();
    assert_eq!(view.connections.len(), 1);
    let info = &view.connections[0];
    assert_eq!(info.metadata.network, "udp");
    assert_eq!(info.metadata.inbound_type, "Socks5");
    assert_eq!(info.metadata.destination_port, "5001");
    assert_eq!(info.rule, "DstPort");
    assert_eq!(info.rule_payload, "5001");
    assert_eq!(info.chains, ["DIRECT"]);
    assert!(info.metadata.remote_destination.is_empty());
    assert_eq!((info.upload, info.download), (5, 7));
    assert_eq!((view.upload_total, view.download_total), (5, 7));
    let token = second.cancellation();
    drop(first);
    assert_eq!(snapshot.connections().snapshot().connections.len(), 1);
    drop(second);
    assert!(snapshot.connections().snapshot().connections.is_empty());
    assert!(!token.is_cancelled());
    assert!(snapshot
        .udp_connection("127.0.0.1:23001".parse().unwrap())
        .is_none());
}

#[tokio::test]
async fn close_retires_all_source_owners_and_old_drop_cannot_remove_a_new_generation() {
    let snapshot = snapshot("rules: ['MATCH,DIRECT']");
    let source: SocketAddr = "127.0.0.1:23001".parse().unwrap();
    let old = snapshot
        .udp_route_tracked(
            &flow("127.0.0.1:23001", 5001),
            ConnectionContext::new("Socks5", None),
        )
        .await
        .unwrap()
        .register()
        .unwrap();
    let other = snapshot.udp_connection(source).unwrap();
    let old_id = snapshot.connections().snapshot().connections[0].id.clone();
    let token = other.cancellation();
    assert!(snapshot.connections().close(&old_id));
    assert!(old.is_cancelled() && other.is_cancelled() && token.is_cancelled());
    token.cancelled().await;
    token.cancelled().await;
    assert!(snapshot.udp_connection(source).is_none());
    let current = snapshot
        .udp_route_tracked(
            &flow("127.0.0.1:23001", 5002),
            ConnectionContext::new("Tun", None),
        )
        .await
        .unwrap()
        .register()
        .unwrap();
    let new_id = snapshot
        .connections()
        .snapshot()
        .connections
        .into_iter()
        .find(|info| info.id != old_id)
        .unwrap()
        .id;
    assert!(!current.is_cancelled());
    drop(old);
    drop(other);
    assert_eq!(snapshot.connections().snapshot().connections[0].id, new_id);
    assert!(snapshot.udp_connection(source).is_some());
    snapshot.connections().close_all();
    current.cancelled().await;
    drop(current);
    assert!(snapshot.connections().snapshot().connections.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_same_source_registration_publishes_one_record() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let snapshot = snapshot("rules: ['MATCH,DIRECT']");
        let barrier = Arc::new(tokio::sync::Barrier::new(9));
        let mut tasks = tokio::task::JoinSet::new();
        for port in 5001..5009 {
            let snapshot = snapshot.clone();
            let barrier = barrier.clone();
            tasks.spawn(async move {
                let plan = snapshot
                    .udp_route_tracked(
                        &flow("127.0.0.1:23001", port),
                        ConnectionContext::new("Tun", None),
                    )
                    .await
                    .unwrap();
                barrier.wait().await;
                plan.register().unwrap()
            });
        }
        barrier.wait().await;
        let mut guards = Vec::new();
        while let Some(result) = tasks.join_next().await {
            guards.push(result.unwrap());
        }
        assert_eq!(snapshot.connections().snapshot().connections.len(), 1);
        for guard in &guards {
            guard.record_upload(1);
        }
        assert_eq!(snapshot.connections().snapshot().upload_total, 8);
        drop(guards);
        assert!(snapshot.connections().snapshot().connections.is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_or_rejected_udp_plans_never_register_a_virtual_flow() {
    for target in ["REJECT", "REJECT-DROP"] {
        let snapshot = snapshot(&format!("rules: ['MATCH,{target}']"));
        let plan = snapshot
            .udp_route_tracked(
                &flow("127.0.0.1:23001", 5001),
                ConnectionContext::new("Socks5", None),
            )
            .await
            .unwrap();
        assert_eq!(plan.route, UdpRoute::Drop);
        assert!(plan.register().is_err());
        assert!(snapshot.connections().snapshot().connections.is_empty());
    }
    let snapshot = snapshot("rules: ['MATCH,DIRECT']");
    let mut invalid = flow("127.0.0.1:23001", 5001);
    invalid.source_port = None;
    assert_eq!(
        snapshot
            .udp_route_tracked(&invalid, ConnectionContext::new("Tun", None))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[tokio::test]
async fn udp_trace_uses_the_same_round_robin_choice_and_keeps_each_source_first_chain() {
    let snapshot = snapshot("proxies: [{name: a, type: direct}, {name: b, type: direct}]\nproxy-groups: [{name: inner, type: load-balance, strategy: round-robin, proxies: [a,b]}, {name: outer, type: select, proxies: [inner]}]\nrules: ['MATCH,outer']");
    let mut guards = Vec::new();
    for (source, expected) in [("127.0.0.1:23001", "a"), ("127.0.0.1:23002", "b")] {
        let plan = snapshot
            .udp_route_tracked(&flow(source, 5001), ConnectionContext::new("Tun", None))
            .await
            .unwrap();
        let guard = plan.register().unwrap();
        let view = snapshot.connections().snapshot();
        let info = view
            .connections
            .iter()
            .find(|info| info.metadata.source_port == source.rsplit(':').next().unwrap())
            .unwrap();
        assert_eq!(info.chains, [expected, "inner", "outer"]);
        assert_eq!(info.provider_chains, ["", "", ""]);
        assert_eq!(info.rule, "Match");
        guards.push(guard);
    }
    assert_eq!(snapshot.connections().snapshot().connections.len(), 2);
}
