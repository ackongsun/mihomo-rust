use super::*;
use crate::{RoutingMode, SelectionError, UdpRoute};
use mihomo_common::{Destination, Network};
use mihomo_config::parse_config_str;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration};

fn state(yaml: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap()
}

#[test]
fn implicit_global_keeps_go_member_order_and_preserves_custom_global() {
    let snapshot = state("proxies: [{name: second, type: direct}, {name: first, type: direct}]\nproxy-groups: [{name: outer, type: select, proxies: [inner]}, {name: inner, type: select, proxies: [first]}]");
    let global = snapshot.proxy_info("GLOBAL").unwrap();
    assert_eq!(global.kind, "Selector");
    assert_eq!(
        global.all,
        ["DIRECT", "REJECT", "second", "first", "outer", "inner"]
    );
    assert_eq!(global.now, Some("DIRECT"));
    assert!(!global.all.contains(&"REJECT-DROP"));
    let custom = state("proxy-groups: [{name: GLOBAL, type: select, proxies: [REJECT-DROP]}]");
    assert_eq!(custom.proxy_info("GLOBAL").unwrap().all, ["REJECT-DROP"]);
    assert_eq!(
        custom
            .proxy_names()
            .iter()
            .filter(|name| name.as_str() == "GLOBAL")
            .count(),
        1
    );
}

#[test]
fn proxy_views_expose_immediate_members_selected_capability_and_no_settings() {
    let snapshot = state("proxies: [{name: tcp-only, type: socks5, server: 127.0.0.1, port: 9, username: fixture-user, password: fixture-password}, {name: bad, type: synthetic-unsupported, server: 127.0.0.1, port: 9}]\nproxy-groups: [{name: inner, type: select, proxies: [tcp-only, DIRECT, bad]}, {name: outer, type: select, proxies: [inner, REJECT]}]");
    let outer = snapshot.proxy_info("outer").unwrap();
    assert_eq!(outer.now, Some("inner"));
    assert_eq!(outer.all, ["inner", "REJECT"]);
    assert!(!outer.udp);
    snapshot.try_select_group("inner", "DIRECT").unwrap();
    assert!(snapshot.proxy_info("outer").unwrap().udp);
    snapshot.try_select_group("inner", "bad").unwrap();
    assert!(!snapshot.proxy_info("outer").unwrap().udp);
    assert!(snapshot
        .proxy_info("bad")
        .unwrap()
        .unsupported_reason
        .is_some());
    let debug = format!("{:?}", snapshot.proxy_info("tcp-only").unwrap());
    for secret in [
        "fixture-user",
        "fixture-password",
        "127.0.0.1",
        "server",
        "settings",
    ] {
        assert!(!debug.contains(secret));
    }
    assert!(snapshot.proxy_info("missing").is_none());
}

#[test]
fn isolated_nodes_keep_declared_protocol_identity_without_advertising_udp() {
    for (kind, adapter_type, public_kind) in [
        ("http", AdapterType::Http, "Http"),
        ("socks5", AdapterType::Socks5, "Socks5"),
        ("ss", AdapterType::Shadowsocks, "Shadowsocks"),
        ("vmess", AdapterType::Vmess, "Vmess"),
        ("vless", AdapterType::Vless, "Vless"),
        ("trojan", AdapterType::Trojan, "Trojan"),
        ("synthetic-unsupported", AdapterType::Unknown, "Unknown"),
    ] {
        let snapshot = state(&format!("proxies: [{{name: proxy, type: {kind}, server: 127.0.0.1, port: 9, udp: true, unsupported-option: private-sentinel}}]"));
        assert_eq!(snapshot.unsupported_proxies().len(), 1, "{kind}");
        let route = snapshot.registry.resolve_name("proxy").unwrap();
        let descriptor = snapshot.registry.describe(route);
        assert_eq!(descriptor.adapter_type, adapter_type, "{kind}");
        assert!(descriptor.tcp);
        assert!(!descriptor.udp);
        let view = snapshot.proxy_info("proxy").unwrap();
        assert_eq!(view.kind, public_kind, "{kind}");
        assert!(!view.udp);
        assert!(view.unsupported_reason.is_some());
        assert!(!format!("{view:?}").contains("private-sentinel"));
    }
}

#[test]
fn selection_errors_are_typed_and_never_change_the_selected_edge() {
    let snapshot = state("proxy-groups: [{name: group, type: select, proxies: [DIRECT, REJECT]}]");
    assert_eq!(
        snapshot.try_select_group("missing", "DIRECT"),
        Err(SelectionError::UnknownGroup)
    );
    assert_eq!(
        snapshot.try_select_group("DIRECT", "DIRECT"),
        Err(SelectionError::NotSelector)
    );
    assert_eq!(
        snapshot.try_select_group("group", "REJECT-DROP"),
        Err(SelectionError::UnknownMember)
    );
    assert_eq!(
        snapshot.try_select_group("group", "direct"),
        Err(SelectionError::UnknownMember)
    );
    assert_eq!(snapshot.proxy_info("group").unwrap().now, Some("DIRECT"));
    assert!(snapshot.select_group("group", "REJECT"));
    assert_eq!(snapshot.proxy_info("group").unwrap().now, Some("REJECT"));
    assert!(!snapshot.select_group("group", "missing"));
}

#[tokio::test]
async fn three_modes_apply_to_pure_tcp_and_udp_decisions_without_changing_selection() {
    let snapshot = state("rules: ['MATCH,REJECT-DROP']\nproxy-groups: [{name: chosen, type: select, proxies: [REJECT, DIRECT]}]");
    snapshot.try_select_group("GLOBAL", "chosen").unwrap();
    let tcp = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip("127.0.0.1".parse().unwrap()),
        43210,
    );
    let udp = FlowMetadata::new(Network::Udp, tcp.destination.clone(), tcp.destination_port);
    for (mode, pure, tcp_route, udp_drop) in [
        (RoutingMode::Rule, "REJECT-DROP", REJECT_DROP_ROUTE, true),
        (RoutingMode::Direct, "DIRECT", DIRECT_ROUTE, false),
        (RoutingMode::Global, "GLOBAL", REJECT_ROUTE, true),
        (RoutingMode::Rule, "REJECT-DROP", REJECT_DROP_ROUTE, true),
    ] {
        snapshot.set_mode(mode);
        assert_eq!(snapshot.mode(), mode);
        assert_eq!(
            snapshot.resolve_route(&tcp, None, None).unwrap(),
            Some(pure)
        );
        assert_eq!(snapshot.tcp_route(&tcp).await.unwrap(), tcp_route);
        assert_eq!(
            matches!(snapshot.udp_route(&udp).await.unwrap(), UdpRoute::Drop),
            udp_drop
        );
        assert_eq!(snapshot.proxy_info("GLOBAL").unwrap().now, Some("chosen"));
    }
}

#[tokio::test]
async fn global_unsupported_leaf_fails_without_rule_or_direct_fallback() {
    let snapshot = state("proxies: [{name: isolated, type: synthetic-unsupported, server: 127.0.0.1, port: 9}]\nrules: ['MATCH,DIRECT']");
    snapshot.try_select_group("GLOBAL", "isolated").unwrap();
    snapshot.set_mode(RoutingMode::Global);
    let tcp = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip("127.0.0.1".parse().unwrap()),
        43210,
    );
    assert_eq!(
        snapshot.connect_tcp(&tcp).await.unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    let udp = FlowMetadata::new(Network::Udp, tcp.destination, tcp.destination_port);
    assert_eq!(
        snapshot.udp_route(&udp).await.unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn rule_views_are_compiled_ordered_and_keep_targets() {
    let snapshot = state("rules: ['DOMAIN,MiXeD.test,REJECT', 'IP-CIDR,192.0.2.0/24,DIRECT,no-resolve', 'MATCH,GLOBAL']");
    assert_eq!(snapshot.rules().len(), 3);
    assert!(
        matches!(&snapshot.rules()[0], mihomo_rules::Rule::Domain { host, target } if host == "mixed.test" && target == "REJECT")
    );
    assert_eq!(snapshot.rules()[1].target(), "DIRECT");
    assert_eq!(snapshot.rules()[2].target(), "GLOBAL");
}

#[tokio::test]
async fn forced_node_dial_bypasses_rules_and_mode_without_mutating_group_selection() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    let snapshot = state(&format!("proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {backend_port}}}]\nproxy-groups: [{{name: chosen, type: select, proxies: [REJECT, local]}}]\nrules: ['MATCH,REJECT']"));
    // The proxy endpoint is literal; native DNS discovery is not under test.
    snapshot
        .resolver
        .set(mihomo_transport::AddressResolver::from_nameserver(
            "127.0.0.1:9".parse().unwrap(),
        ))
        .unwrap();
    snapshot.set_mode(RoutingMode::Direct);
    let requested = FlowMetadata::new(
        Network::Tcp,
        Destination::Domain("health.synthetic.test".into()),
        443,
    );
    let request = requested.clone();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = backend.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        socket.write_all(&[5, 0]).await.unwrap();
        let expected = mihomo_protocol::encode_socks5_connect_request(
            &request.destination,
            request.destination_port,
        )
        .unwrap();
        let mut bytes = vec![0; expected.as_bytes().len()];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, expected.as_bytes());
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        socket.write_all(b"node-only").await.unwrap();
    });
    let mut stream = timeout(
        Duration::from_secs(3),
        snapshot.connect_tcp_via("local", &requested),
    )
    .await
    .unwrap()
    .unwrap();
    let mut body = [0; 9];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"node-only");
    assert_eq!(snapshot.proxy_info("chosen").unwrap().now, Some("REJECT"));
    assert_eq!(snapshot.mode(), RoutingMode::Direct);
    assert_eq!(
        snapshot
            .connect_tcp_via("chosen", &requested)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        snapshot
            .connect_tcp_via("missing", &requested)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    peer.await.unwrap();
    snapshot.shutdown_resolver().await;
}

#[test]
fn global_keeps_full_user_group_and_edge_capacity_and_deep_chain() {
    let mut config = parse_config_str("{}").unwrap();
    for index in 0..256 {
        config.proxy_groups.push(mihomo_config::ProxyGroup {
            name: format!("g{index}"),
            kind: "select".into(),
            proxies: vec![if index == 255 {
                "DIRECT".into()
            } else {
                format!("g{}", index + 1)
            }],
            ..Default::default()
        });
    }
    let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
    assert_eq!(snapshot.proxy_names().len(), 260);
    snapshot.try_select_group("GLOBAL", "g0").unwrap();
    assert_eq!(
        snapshot
            .routes
            .resolve_data_path(snapshot.routes.lookup("GLOBAL").unwrap(), None),
        Some(DIRECT_ROUTE)
    );
    let mut config = parse_config_str("{}").unwrap();
    config.proxy_groups.push(mihomo_config::ProxyGroup {
        name: "full".into(),
        kind: "select".into(),
        proxies: vec!["DIRECT".into(); 16384],
        ..Default::default()
    });
    assert!(RuntimeSnapshot::from_config(&config).is_ok());
}

#[test]
fn concurrent_modes_and_selections_only_publish_valid_atomic_states() {
    let snapshot = Arc::new(state(
        "proxy-groups: [{name: group, type: select, proxies: [DIRECT, REJECT]}]",
    ));
    let writers: Vec<_> = (0..4)
        .map(|worker| {
            let snapshot = snapshot.clone();
            std::thread::spawn(move || {
                for index in 0..1000 {
                    let member = if (worker + index) % 2 == 0 {
                        "DIRECT"
                    } else {
                        "REJECT"
                    };
                    snapshot.try_select_group("group", member).unwrap();
                    snapshot.set_mode(if index % 2 == 0 {
                        RoutingMode::Global
                    } else {
                        RoutingMode::Rule
                    });
                    assert!(matches!(
                        snapshot.proxy_info("group").unwrap().now,
                        Some("DIRECT" | "REJECT")
                    ));
                    assert!(matches!(
                        snapshot.mode(),
                        RoutingMode::Global | RoutingMode::Rule
                    ));
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().unwrap();
    }
}

#[tokio::test]
async fn forced_group_probe_pins_one_leaf_even_if_selection_changes_during_handshake() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = backend.local_addr().unwrap().port();
    let snapshot = Arc::new(state(&format!("proxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {port}}}]\nproxy-groups: [{{name: chosen, type: select, proxies: [local, REJECT]}}]\nrules: ['MATCH,REJECT']")));
    // Keep this literal-only handshake independent of system DNS discovery.
    snapshot
        .resolver
        .set(mihomo_transport::AddressResolver::from_nameserver(
            "127.0.0.1:9".parse().unwrap(),
        ))
        .unwrap();
    snapshot.set_mode(RoutingMode::Global);
    snapshot.try_select_group("GLOBAL", "REJECT").unwrap();
    let probe = {
        let snapshot = snapshot.clone();
        tokio::spawn(async move {
            let flow = FlowMetadata::new(
                Network::Tcp,
                Destination::Domain("health.synthetic.test".into()),
                443,
            );
            snapshot.connect_tcp_via("chosen", &flow).await
        })
    };
    let (mut socket, _) = timeout(Duration::from_secs(3), backend.accept())
        .await
        .unwrap()
        .unwrap();
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    snapshot.try_select_group("chosen", "REJECT").unwrap();
    socket.write_all(&[5, 0]).await.unwrap();
    let expected = mihomo_protocol::encode_socks5_connect_request(
        &Destination::Domain("health.synthetic.test".into()),
        443,
    )
    .unwrap();
    let mut bytes = vec![0; expected.as_bytes().len()];
    socket.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, expected.as_bytes());
    socket
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .await
        .unwrap();
    let stream = timeout(Duration::from_secs(3), probe)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.proxy_info("chosen").unwrap().now, Some("REJECT"));
    assert_eq!(snapshot.proxy_info("GLOBAL").unwrap().now, Some("REJECT"));
    drop(stream);
    snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn forced_probe_rejects_unknown_fake_ip_before_any_proxy_or_direct_dial() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = backend.local_addr().unwrap().port();
    let snapshot = state(&format!("dns: {{enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}}\nproxies: [{{name: local, type: socks5, server: 127.0.0.1, port: {port}}}]"));
    snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
    for mode in [RoutingMode::Rule, RoutingMode::Direct, RoutingMode::Global] {
        snapshot.set_mode(mode);
        for name in ["DIRECT", "local", "GLOBAL"] {
            let flow = FlowMetadata::new(
                Network::Tcp,
                Destination::Ip("198.18.0.99".parse().unwrap()),
                443,
            );
            assert_eq!(
                snapshot
                    .connect_tcp_via(name, &flow)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
        }
    }
    assert!(timeout(Duration::from_millis(25), backend.accept())
        .await
        .is_err());
    snapshot.shutdown_resolver().await;
}

#[test]
fn concurrent_mode_updates_report_only_the_operation_that_changed_the_value() {
    let snapshot = state("rules: ['MATCH,DIRECT']");
    let start = std::sync::Barrier::new(3);
    std::thread::scope(|scope| {
        let one = scope.spawn(|| {
            start.wait();
            snapshot.set_mode_if_changed(RoutingMode::Direct)
        });
        let two = scope.spawn(|| {
            start.wait();
            snapshot.set_mode_if_changed(RoutingMode::Direct)
        });
        start.wait();
        assert_eq!(
            usize::from(one.join().unwrap()) + usize::from(two.join().unwrap()),
            1
        );
    });
    assert_eq!(snapshot.mode(), RoutingMode::Direct);
    assert!(!snapshot.set_mode_if_changed(RoutingMode::Direct));
    assert!(snapshot.set_mode_if_changed(RoutingMode::Rule));
    assert_eq!(snapshot.mode(), RoutingMode::Rule);
}
