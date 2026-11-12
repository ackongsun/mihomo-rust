use super::*;
use mihomo_config::parse_config_str;

fn snapshot(mode: &str, rules: &str) -> RuntimeSnapshot {
    let state=RuntimeSnapshot::from_config(&parse_config_str(&format!("mode: {mode}\ndns: {{enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}}\nrules: {rules}")).unwrap()).unwrap();
    state.initialize_dns(std::path::Path::new(".")).unwrap();
    state
}
fn fake_flow(state: &RuntimeSnapshot, network: Network, host: &str) -> FlowMetadata {
    let address = state
        .dns_runtime()
        .unwrap()
        .unwrap()
        .pool()
        .unwrap()
        .allocate(host)
        .unwrap();
    FlowMetadata::new(network, Destination::Ip(address.into()), 443)
        .with_source_ip("192.0.2.7".parse().unwrap())
}
#[tokio::test]
async fn fakeip_is_restored_before_domain_rules_in_tcp_udp_and_pure_queries() {
    let state = snapshot("rule", "['DOMAIN,target.test,REJECT', 'MATCH,DIRECT']");
    let tcp = fake_flow(&state, Network::Tcp, "target.test");
    assert_eq!(
        state
            .resolve_route(&tcp, None, Some(tcp.destination.as_ip().unwrap()))
            .unwrap(),
        Some("REJECT")
    );
    assert_eq!(state.tcp_route(&tcp).await.unwrap(), REJECT_ROUTE);
    let udp = fake_flow(&state, Network::Udp, "target.test");
    assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
    assert_eq!(
        state.fake_reply_target(&udp).unwrap(),
        Some(std::net::SocketAddr::new(
            udp.destination.as_ip().unwrap(),
            443
        ))
    );
    state.shutdown_resolver().await;
}
#[tokio::test]
async fn unknown_fakeip_and_mapped_aliases_fail_closed_even_in_direct_mode() {
    for mode in ["rule", "direct"] {
        let state = snapshot(mode, "['MATCH,DIRECT']");
        for ip in [
            "198.18.0.4",
            "198.18.0.1",
            "198.18.255.255",
            "::ffff:198.18.0.4",
        ] {
            let request =
                FlowMetadata::new(Network::Tcp, Destination::Ip(ip.parse().unwrap()), 443);
            assert_eq!(
                state.connect_tcp(&request).await.unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            let request =
                FlowMetadata::new(Network::Udp, Destination::Ip(ip.parse().unwrap()), 443);
            assert_eq!(
                state.udp_route(&request).await.unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
        }
        state.shutdown_resolver().await;
    }
}
#[test]
fn fakeip_restoration_preserves_source_and_discards_synthetic_resolved_ip() {
    let state=snapshot("rule","['SRC-IP-CIDR,192.0.2.0/24,REJECT', 'IP-CIDR,198.18.0.0/16,REJECT-DROP', 'DOMAIN,target.test,DIRECT']");
    let mut request = fake_flow(&state, Network::Tcp, "target.test")
        .with_source_addr("192.0.2.7:44000".parse().unwrap())
        .with_inbound_port(7890);
    let restored = state.restore_fake_destination(&request).unwrap();
    assert_eq!(restored.source_port, Some(44000));
    assert_eq!(restored.inbound_port, Some(7890));
    assert_eq!(restored.destination_port, 443);
    assert_eq!(
        state.resolve_route(&request, None, None).unwrap(),
        Some("REJECT")
    );
    request.source_ip = None;
    assert_eq!(
        state
            .resolve_route(&request, None, request.destination.as_ip())
            .unwrap(),
        Some("DIRECT")
    );
}

async fn nameserver(
    address: Option<Ipv4Addr>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use hickory_resolver::proto::{
        op::{Message, ResponseCode},
        rr::{RData, Record},
    };
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut bytes = [0; 2048];
        loop {
            let (n, peer) = socket.recv_from(&mut bytes).await.unwrap();
            let query = Message::from_vec(&bytes[..n]).unwrap();
            let mut reply = Message::response(query.id, query.op_code);
            reply.queries = query.queries.clone();
            reply.metadata.recursion_available = true;
            if let Some(ip) = address {
                reply.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    0,
                    RData::A(ip.into()),
                ));
            } else {
                reply.metadata.response_code = ResponseCode::NXDomain;
            }
            socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    (endpoint, task)
}
#[tokio::test]
async fn explicit_direct_nameservers_override_rule_lookup_result_or_failure() {
    for main_answer in [Some(Ipv4Addr::new(127, 0, 0, 2)), None] {
        let (main, main_task) = nameserver(main_answer).await;
        let (direct, direct_task) = nameserver(Some(Ipv4Addr::LOCALHOST)).await;
        let state=RuntimeSnapshot::from_config(&parse_config_str(&format!("dns: {{enable: true, nameserver: ['{main}'], direct-nameserver: ['{direct}'], use-hosts: false, use-system-hosts: false}}\nrules: ['IP-CIDR,203.0.113.0/24,REJECT','MATCH,DIRECT']")).unwrap()).unwrap();
        state.initialize_dns(std::path::Path::new(".")).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let tcp = FlowMetadata::new(Network::Tcp, Destination::Domain("role.test".into()), port);
        let connected =
            tokio::time::timeout(std::time::Duration::from_secs(3), state.connect_tcp(&tcp))
                .await
                .unwrap()
                .unwrap();
        let (_accepted, _) = listener.accept().await.unwrap();
        drop(connected);
        let udp = FlowMetadata::new(Network::Udp, Destination::Domain("role.test".into()), port);
        assert_eq!(
            state.udp_route(&udp).await.unwrap(),
            UdpRoute::Direct(std::net::SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port))
        );
        state.shutdown_resolver().await;
        main_task.abort();
        direct_task.abort();
    }
}

#[tokio::test]
async fn numeric_domain_addresses_restore_fake_mapping_and_response_aliases() {
    let state = snapshot("rule", "['DOMAIN,target.test,REJECT', 'MATCH,DIRECT']");
    let address = fake_flow(&state, Network::Tcp, "target.test")
        .destination
        .as_ip()
        .unwrap();
    for host in [
        address.to_string(),
        "198.18.0.4.".into(),
        "::ffff:198.18.0.4".into(),
        "::ffff:198.18.0.4..".into(),
    ] {
        let tcp = FlowMetadata::new(Network::Tcp, Destination::Domain(host.clone()), 443);
        assert_eq!(state.tcp_route(&tcp).await.unwrap(), REJECT_ROUTE);
        assert_eq!(
            state.resolve_route(&tcp, None, Some(address)).unwrap(),
            Some("REJECT")
        );
        let udp = FlowMetadata::new(Network::Udp, Destination::Domain(host), 443);
        assert_eq!(state.udp_route(&udp).await.unwrap(), UdpRoute::Drop);
        assert_eq!(
            state.fake_reply_target(&udp).unwrap(),
            Some(std::net::SocketAddr::new(address, 443))
        );
    }
    for host in [
        "198.18.0.5",
        "198.18.0.5.",
        "::ffff:198.18.0.5",
        "::ffff:198.18.0.5..",
        "198.18.0.1",
    ] {
        let tcp = FlowMetadata::new(Network::Tcp, Destination::Domain(host.into()), 443);
        assert_eq!(
            state.tcp_route(&tcp).await.unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let udp = FlowMetadata::new(Network::Udp, Destination::Domain(host.into()), 443);
        assert_eq!(
            state.udp_route(&udp).await.unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
    state.shutdown_resolver().await;
}
