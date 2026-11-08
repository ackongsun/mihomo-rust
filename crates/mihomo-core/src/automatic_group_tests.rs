use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use mihomo_outbound::{DIRECT_ROUTE, REJECT_ROUTE};

use crate::{RoutingMode, RuntimeSnapshot, UdpRoute};

fn flow(network: Network, host: &str) -> FlowMetadata {
    FlowMetadata::new(network, Destination::Domain(host.into()), 443)
}

#[tokio::test]
async fn nested_automatic_policy_changes_tcp_udp_and_global_routes() {
    let state = RuntimeSnapshot::from_config(
        &parse_config_str(
            "proxies: [{name: first, type: direct}, {name: second, type: direct}]\n\
         proxy-groups:\n\
           - {name: auto, type: url-test, proxies: [first, second], tolerance: 50}\n\
           - {name: outer, type: select, proxies: [auto]}\n\
         rules: ['MATCH,outer']",
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(state.automatic_group_plans().len(), 1);
    let first = state.routes.find("first").unwrap();
    let second = state.routes.find("second").unwrap();
    let tcp = flow(Network::Tcp, "synthetic.invalid");
    state.record_group_probe("auto", "first", Some(Duration::from_millis(100)));
    state.record_group_probe("auto", "second", Some(Duration::from_millis(80)));
    assert_eq!(state.tcp_route(&tcp).await.unwrap(), first);
    state.record_group_probe("auto", "second", Some(Duration::from_millis(40)));
    assert_eq!(state.tcp_route(&tcp).await.unwrap(), second);
    state.try_select_group("GLOBAL", "outer").unwrap();
    state.set_mode(RoutingMode::Global);
    assert_eq!(state.tcp_route(&tcp).await.unwrap(), second);
    state.record_group_probe("auto", "first", None);
    state.record_group_probe("auto", "second", None);
    assert_eq!(state.tcp_route(&tcp).await.unwrap(), REJECT_ROUTE);
    let udp = flow(Network::Udp, "must-not-resolve.invalid");
    assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
    state.set_mode(RoutingMode::Rule);
    assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
}

#[tokio::test]
async fn round_robin_only_advances_for_a_matching_data_path() {
    let state = RuntimeSnapshot::from_config(&parse_config_str(
        "proxies: [{name: first, type: direct}, {name: second, type: direct}]\n\
         proxy-groups: [{name: balance, type: load-balance, strategy: round-robin, proxies: [first, second]}]\n\
         rules: ['DOMAIN,other.invalid,balance', 'MATCH,balance']"
    ).unwrap()).unwrap();
    let tcp = flow(Network::Tcp, "target.invalid");
    for name in ["first", "second", "first", "second"] {
        assert_eq!(
            state.resolve_route(&tcp, None, None).unwrap(),
            Some("balance")
        );
        assert_eq!(
            state.tcp_route(&tcp).await.unwrap(),
            state.routes.find(name).unwrap()
        );
    }
}

#[tokio::test]
async fn supplied_process_identity_matches_before_dns_and_unknown_continues() {
    let state = RuntimeSnapshot::from_config(
        &parse_config_str("rules: ['PROCESS-NAME,synthetic-client,REJECT', 'MATCH,DIRECT']")
            .unwrap(),
    )
    .unwrap();
    let unknown = flow(Network::Tcp, "must-not-resolve.invalid");
    assert_eq!(state.tcp_route(&unknown).await.unwrap(), DIRECT_ROUTE);
    let known = unknown.with_process_name("SYNTHETIC-CLIENT");
    assert_eq!(state.tcp_route(&known).await.unwrap(), REJECT_ROUTE);
    let udp = flow(Network::Udp, "must-not-resolve.invalid").with_process_name("synthetic-client");
    assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
}

#[tokio::test]
async fn automatic_group_view_tracks_usable_direct_member_without_mutating_policy() {
    let state = RuntimeSnapshot::from_config(
        &parse_config_str(
            "proxies: [{name: first, type: direct}]\n\
         proxy-groups: [{name: auto, type: fallback, proxies: [first, DIRECT]}]\n\
         rules: ['MATCH,auto']",
        )
        .unwrap(),
    )
    .unwrap();
    state.record_group_probe("auto", "first", None);
    let info = state.proxy_info("auto").unwrap();
    assert_eq!(info.now, Some("DIRECT"));
    assert_eq!(info.unsupported_reason, None);
    assert_eq!(
        state
            .tcp_route(&flow(Network::Tcp, "target.invalid"))
            .await
            .unwrap(),
        DIRECT_ROUTE
    );
}

#[tokio::test]
async fn automatic_udp_skips_tcp_only_members_and_exhaustion_drops() {
    let state = RuntimeSnapshot::from_config(
        &parse_config_str(
            "proxies: [{name: tcp-only, type: http, server: 127.0.0.1, port: 9}]\n\
         proxy-groups: [{name: auto, type: fallback, proxies: [tcp-only, DIRECT]}]\n\
         rules: ['MATCH,auto', 'MATCH,DIRECT']",
        )
        .unwrap(),
    )
    .unwrap();
    let udp = FlowMetadata::new(
        Network::Udp,
        Destination::Ip("127.0.0.1".parse().unwrap()),
        53,
    );
    assert_eq!(
        state.udp_route(&udp).await.unwrap(),
        UdpRoute::Direct("127.0.0.1:53".parse().unwrap())
    );
    state.record_group_probe("auto", "DIRECT", None);
    assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
    state.try_select_group("GLOBAL", "auto").unwrap();
    state.set_mode(RoutingMode::Global);
    assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
}
