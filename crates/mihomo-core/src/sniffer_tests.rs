use std::{net::IpAddr, path::Path, time::Duration};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use mihomo_outbound::{DIRECT_ROUTE, REJECT_ROUTE};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{timeout, Instant},
};

use crate::{ConnectionContext, RuntimeGenerations, RuntimeSnapshot, TrackedTcp};

const POLICY: &str = "sniffer: {enable: true, sniff: {HTTP: {ports: [80]}, TLS: {ports: [443]}}}";
fn state(extra: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(&format!("{POLICY}\n{extra}")).unwrap()).unwrap()
}
fn ip(value: &str) -> FlowMetadata {
    FlowMetadata::new(Network::Tcp, Destination::Ip(value.parse().unwrap()), 443)
}

#[tokio::test]
async fn sniff_eligibility_restores_known_fakeip_but_unknown_only_allows_override() {
    let dns = "dns: {enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:9'], use-hosts: false, use-system-hosts: false}\nprofile: {store-fake-ip: false}";
    let state = state(dns);
    state.initialize_dns(Path::new(".")).unwrap();
    let known = state
        .dns_runtime()
        .unwrap()
        .unwrap()
        .pool()
        .unwrap()
        .allocate("known.test")
        .unwrap();
    assert!(state.sniff_plan(&ip(&known.to_string())).is_none());
    assert_eq!(
        state.sniff_plan(&ip("198.18.255.254")).unwrap().tls,
        Some(true)
    );
    let mut config = parse_config_str(&format!(
        "sniffer: {{enable: true, override-destination: false, sniff: {{TLS: {{}}}}}}\n{dns}"
    ))
    .unwrap();
    let no_override = RuntimeSnapshot::from_config(&config).unwrap();
    no_override.initialize_dns(Path::new(".")).unwrap();
    assert!(no_override.sniff_plan(&ip("198.18.255.254")).is_none());
    config.sniffer.override_destination = true;
    config.sniffer.parse_pure_ip = false;
    let disabled_ip = RuntimeSnapshot::from_config(&config).unwrap();
    disabled_ip.initialize_dns(Path::new(".")).unwrap();
    assert!(disabled_ip.sniff_plan(&ip("198.18.255.254")).is_none());
    let domain = FlowMetadata::new(
        Network::Tcp,
        Destination::Domain("explicit.test".into()),
        443,
    );
    assert!(state.sniff_plan(&domain).is_none());
    let mut udp = ip("192.0.2.1");
    udp.network = Network::Udp;
    assert!(state.sniff_plan(&udp).is_none());
    for state in [&state, &no_override, &disabled_ip] {
        state.shutdown_resolver().await;
    }
}

#[test]
fn redir_host_policy_force_domain_and_filters_apply_to_restored_identity() {
    let state = state("");
    let mut mapped = ip("192.0.2.7");
    mapped.dns_host = Some("mapped.test".into());
    assert!(state.sniff_plan(&mapped).is_some());
    let config = parse_config_str("sniffer: {enable: true, force-dns-mapping: false, parse-pure-ip: false, force-domain: ['+.forced.test'], skip-domain: ['skip.forced.test'], sniff: {TLS: {}}}").unwrap();
    let state = RuntimeSnapshot::from_config(&config).unwrap();
    assert!(state.sniff_plan(&mapped).is_none());
    mapped.dns_host = Some("a.forced.test".into());
    assert!(state.sniff_plan(&mapped).is_some());
    mapped.dns_host = Some("skip.forced.test".into());
    assert!(state.sniff_plan(&mapped).is_some());
    assert!(!state.sniffer().allows_host("skip.forced.test"));
}

#[tokio::test]
async fn sniffed_domain_routes_without_replacing_ip_rules_or_builtin_dial_address() {
    let mut flow = ip("192.0.2.7");
    flow.sniff_host = Some("localhost".into());
    let domains = state("rules: ['DOMAIN,localhost,DIRECT', 'MATCH,REJECT']");
    assert_eq!(domains.tcp_route(&flow).await.unwrap(), DIRECT_ROUTE);
    let addresses = state("rules: ['IP-CIDR,127.0.0.0/8,REJECT,no-resolve', 'IP-CIDR,192.0.2.0/24,DIRECT,no-resolve', 'MATCH,REJECT']");
    assert_eq!(addresses.tcp_route(&flow).await.unwrap(), DIRECT_ROUTE);
    let addresses =
        state("rules: ['IP-CIDR,192.0.2.0/24,REJECT,no-resolve', 'DOMAIN,localhost,DIRECT']");
    assert_eq!(addresses.tcp_route(&flow).await.unwrap(), REJECT_ROUTE);
    assert!(addresses.resolver.get().is_none());
}

#[test]
fn unpublished_or_rejected_candidates_do_not_change_live_sniff_policy() {
    let original = parse_config_str(POLICY).unwrap();
    let generations = RuntimeGenerations::from_config(&original).unwrap();
    let old = generations.pin().unwrap();
    let mut changed = original.clone();
    changed.sniffer.enable = false;
    let candidate = generations.compile_candidate(&changed).unwrap();
    assert!(old.snapshot().sniff_plan(&ip("192.0.2.1")).is_some());
    assert!(candidate.snapshot().sniff_plan(&ip("192.0.2.1")).is_none());
    changed.rules = vec!["MATCH,missing-sniff-target".into()];
    assert!(generations.compile_candidate(&changed).is_err());
    assert!(generations
        .pin()
        .unwrap()
        .snapshot()
        .sniff_plan(&ip("192.0.2.1"))
        .is_some());
    drop(generations.try_commit(&old, candidate).unwrap());
    assert!(!generations.pin().unwrap().snapshot().sniffer().enable);
    assert!(old.snapshot().sniffer().enable);
}

#[tokio::test]
async fn tracked_proxy_dial_and_host_metadata_preserve_original_ip_or_redir_hint() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let backend = tokio::spawn(async move {
            for expected in ["192.0.2.7", "mapped.test"] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 3]; socket.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]); socket.write_all(&[5, 0]).await.unwrap();
                let mut head = [0; 4]; socket.read_exact(&mut head).await.unwrap();
                let target = match head[3] {
                    1 => { let mut b = [0; 4]; socket.read_exact(&mut b).await.unwrap(); IpAddr::from(b).to_string() },
                    3 => { let size = socket.read_u8().await.unwrap(); let mut b = vec![0; size as usize]; socket.read_exact(&mut b).await.unwrap(); String::from_utf8(b).unwrap() },
                    _ => panic!("unexpected SOCKS address type"),
                };
                assert_eq!(target, expected);
                assert_eq!(socket.read_u16().await.unwrap(), 443);
                socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).await.unwrap();
            }
        });
        let state = state(&format!("proxies: [{{name: node, type: socks5, server: 127.0.0.1, port: {port}}}]\nrules: ['DOMAIN,sniffed.test,node', 'MATCH,REJECT']"));
        state.resolver.set(Ok(mihomo_transport::AddressResolver::from_nameserver("127.0.0.1:9".parse().unwrap()).unwrap())).unwrap();
        for host in [None, Some("mapped.test")] {
            let mut flow = ip("192.0.2.7"); flow.sniff_host = Some("sniffed.test".into()); flow.dns_host = host.map(str::to_owned);
            let TrackedTcp::Stream(stream, guard) = state.connect_tcp_tracked(&flow, Instant::now() + Duration::from_secs(2), ConnectionContext::new("Tun", None)).await.unwrap() else { panic!("expected stream") };
            let view = state.connections().snapshot(); let metadata = &view.connections[0].metadata;
            assert_eq!(metadata.host, host.unwrap_or(""));
            assert_eq!(metadata.sniff_host, "sniffed.test");
            assert_eq!(metadata.dns_mode, "normal");
            assert_eq!(metadata.destination_ip, Some("192.0.2.7".parse().unwrap()));
            drop((stream, guard));
        }
        backend.await.unwrap(); state.shutdown_resolver().await;
    }).await.unwrap();
}
