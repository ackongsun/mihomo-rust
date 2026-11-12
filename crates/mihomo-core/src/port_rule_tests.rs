use std::net::SocketAddr;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use mihomo_outbound::{DIRECT_ROUTE, REJECT_ROUTE};

use crate::{RuntimeSnapshot, UdpRoute};

fn snapshot(rules: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(&format!("rules: [{rules}]")).unwrap()).unwrap()
}

#[tokio::test]
async fn network_and_port_rules_choose_first_matching_target_without_dns() {
    let state = snapshot("'NETWORK,udp,REJECT', 'SRC-PORT,41000-42000,REJECT', 'IN-PORT,7890,DIRECT', 'DST-PORT,443,REJECT', 'MATCH,DIRECT'");
    let flow = FlowMetadata::new(
        Network::Tcp,
        Destination::Domain("no-dns-required.test".into()),
        443,
    );
    assert_eq!(state.tcp_route(&flow).await.unwrap(), REJECT_ROUTE);
    assert_eq!(
        state
            .tcp_route(&flow.clone().with_inbound_port(7890))
            .await
            .unwrap(),
        DIRECT_ROUTE
    );
    assert_eq!(
        state
            .tcp_route(
                &flow
                    .with_inbound_port(7890)
                    .with_source_addr("127.0.0.1:41500".parse().unwrap())
            )
            .await
            .unwrap(),
        REJECT_ROUTE
    );
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn udp_uses_actual_source_listener_and_target_as_distinct_ports() {
    let state = snapshot("'NETWORK,tcp,REJECT', 'SRC-PORT,53123,REJECT', 'IN-PORT,7891,DIRECT', 'DST-PORT,53,REJECT', 'MATCH,DIRECT'");
    let target: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let flow = FlowMetadata::new(Network::Udp, Destination::Ip(target.ip()), target.port());
    assert_eq!(state.udp_route(&flow).await.unwrap(), UdpRoute::Drop);
    assert_eq!(
        state
            .udp_route(&flow.clone().with_inbound_port(7891))
            .await
            .unwrap(),
        UdpRoute::Direct(target)
    );
    assert_eq!(
        state
            .udp_route(
                &flow
                    .with_inbound_port(7891)
                    .with_source_addr("127.0.0.1:53123".parse().unwrap())
            )
            .await
            .unwrap(),
        UdpRoute::Drop
    );
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn flows_without_proxy_listener_use_zero_without_inventing_target_identity() {
    let state = snapshot("'IN-PORT,0,REJECT', 'MATCH,DIRECT'");
    for network in [Network::Tcp, Network::Udp] {
        let plain = FlowMetadata::new(network, Destination::Ip("127.0.0.1".parse().unwrap()), 7890);
        let explicit = plain.clone().with_inbound_port(7890);
        match network {
            Network::Tcp => {
                assert_eq!(state.tcp_route(&plain).await.unwrap(), REJECT_ROUTE);
                assert_eq!(state.tcp_route(&explicit).await.unwrap(), DIRECT_ROUTE);
            }
            Network::Udp => {
                assert_eq!(state.udp_route(&plain).await.unwrap(), UdpRoute::Drop);
                assert!(matches!(
                    state.udp_route(&explicit).await.unwrap(),
                    UdpRoute::Direct(_)
                ));
            }
        }
    }
}

#[test]
fn malformed_ports_and_unknown_targets_still_fail_configuration_compilation() {
    for rule in [
        "DST-PORT,65536,DIRECT",
        "SRC-PORT,-1,DIRECT",
        "IN-PORT,*,DIRECT",
        "NETWORK,quic,DIRECT",
        "DST-PORT,443,unknown-target",
    ] {
        let config = parse_config_str(&format!("rules: ['{rule}']")).unwrap();
        assert!(RuntimeSnapshot::from_config(&config).is_err(), "{rule}");
    }
}
