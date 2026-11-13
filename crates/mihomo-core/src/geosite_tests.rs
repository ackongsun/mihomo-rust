use super::*;
use mihomo_config::parse_config_str;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-geosite-core-{}-{}",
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
fn bytes_field(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut output = vec![tag << 3 | 2];
    let mut length = value.len();
    while length >= 128 {
        output.push((length as u8 & 127) | 128);
        length >>= 7;
    }
    output.push(length as u8);
    output.extend_from_slice(value);
    output
}
fn database(host: &str) -> Vec<u8> {
    let mut domain = vec![8, 3]; // Full
    domain.extend(bytes_field(2, host.as_bytes()));
    let mut site = bytes_field(1, b"TEST");
    site.extend(bytes_field(2, &domain));
    bytes_field(1, &site)
}
fn snapshot(rules: &[&str]) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(
        &parse_config_str(&format!(
            "rules:\n{}",
            serde_yaml::to_string(rules).unwrap()
        ))
        .unwrap(),
    )
    .unwrap()
}
fn request(network: Network, host: &str) -> FlowMetadata {
    FlowMetadata::new(network, Destination::Domain(host.into()), 443)
}

#[test]
fn geosite_is_required_before_matching_and_failed_resource_load_can_retry() {
    let directory = Directory::new();
    let state = snapshot(&["GEOSITE,test,REJECT", "MATCH,DIRECT"]);
    let flow = request(Network::Tcp, "hit.synthetic.invalid");
    assert_eq!(
        state.resolve_route(&flow, None, None).unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(
        state.initialize_geosite(&directory.0).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    std::fs::write(
        directory.0.join("GeoSite.dat"),
        database("hit.synthetic.invalid"),
    )
    .unwrap();
    state.initialize_geosite(&directory.0).unwrap();
    assert_eq!(
        state.resolve_route(&flow, None, None).unwrap(),
        Some("REJECT")
    );
    assert!(state.resolver.get().is_none());
    // Once initialized, a snapshot owns its immutable data even if the file is removed.
    std::fs::remove_file(directory.0.join("GeoSite.dat")).unwrap();
    state.initialize_geosite(&directory.0).unwrap();
    assert_eq!(
        state.resolve_route(&flow, None, None).unwrap(),
        Some("REJECT")
    );
}

#[test]
fn geosite_unused_and_disabled_dns_need_no_resource_directory() {
    let directory = Directory::new();
    let missing = directory.0.join("missing");
    snapshot(&["MATCH,DIRECT"])
        .initialize_geosite(&missing)
        .unwrap();
    let config = parse_config_str("dns: {enable: false, nameserver-policy: {'geosite:missing': [127.0.0.1]}}\nrules: ['MATCH,DIRECT']").unwrap();
    RuntimeSnapshot::from_config(&config)
        .unwrap()
        .initialize_geosite(&missing)
        .unwrap();
}

#[test]
fn fake_ip_geosite_resource_requirements_are_active_only_and_share_the_rule_budget() {
    let directory = Directory::new();
    let missing = directory.0.join("missing");
    for (enabled, mode) in [(false, "fake-ip"), (true, "normal"), (true, "redir-host")] {
        let config = parse_config_str(&format!("dns: {{enable: {enabled}, enhanced-mode: {mode}, nameserver: [127.0.0.1], fake-ip-filter: ['geosite:missing']}}\nrules: ['MATCH,DIRECT']")).unwrap();
        let state = RuntimeSnapshot::from_config(&config).unwrap();
        state.initialize_geosite(&missing).unwrap();
        assert!(state.geosite.get().is_none());
    }
    let mut config = parse_config_str("dns: {enable: true, enhanced-mode: fake-ip, nameserver: [127.0.0.1], fake-ip-filter: ['geosite:TEST']}\nrules: ['GEOSITE,TEST,DIRECT', 'MATCH,REJECT']").unwrap();
    assert_eq!(
        RuntimeSnapshot::from_config(&config)
            .unwrap()
            .geosite_selectors,
        ["TEST"]
    );
    config.rules = (0..64)
        .map(|index| format!("GEOSITE,category{index},DIRECT"))
        .collect();
    assert!(RuntimeSnapshot::from_config(&config).is_err());
}

#[tokio::test]
async fn fake_ip_geosite_resources_load_before_dns_and_failed_replacement_preserves_active_state() {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    let directory = Directory::new();
    let path = directory.0.join("GeoSite.dat");
    let config = parse_config_str("dns: {enable: true, enhanced-mode: fake-ip, use-hosts: false, use-system-hosts: false, nameserver: ['127.0.0.1:9'], fake-ip-filter-mode: whitelist, fake-ip-filter: ['geosite:TEST']}\nprofile: {store-fake-ip: true}\nrules: ['MATCH,DIRECT']").unwrap();
    let old = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    assert!(old.initialize_dns_with_router(&directory.0).is_err());
    assert!(old.dns.get().is_none());
    assert!(!directory.0.join("fake-ip-cache").exists());
    std::fs::write(&path, database("old.synthetic.invalid")).unwrap();
    old.initialize_dns_with_router(&directory.0).unwrap();
    let dns = old.dns_runtime().unwrap().unwrap();
    let query = |host| {
        let mut message = Message::query();
        message.add_query(Query::query(Name::from_ascii(host).unwrap(), RecordType::A));
        message
    };
    let old_answer = dns.answer(query("old.synthetic.invalid")).await.unwrap();
    assert_eq!(old_answer.answers.len(), 1);
    let generation = dns.pool().unwrap().generation();
    let saved = std::fs::read(directory.0.join("fake-ip-cache")).unwrap();
    std::fs::write(&path, b"malformed").unwrap();
    let candidate = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    assert!(candidate.initialize_dns_with_router(&directory.0).is_err());
    assert!(candidate.dns.get().is_none());
    assert_eq!(dns.pool().unwrap().generation(), generation);
    assert_eq!(
        std::fs::read(directory.0.join("fake-ip-cache")).unwrap(),
        saved
    );
    assert_eq!(
        dns.answer(query("old.synthetic.invalid"))
            .await
            .unwrap()
            .answers,
        old_answer.answers
    );
    std::fs::write(&path, database("new.synthetic.invalid")).unwrap();
    candidate.initialize_dns_with_router(&directory.0).unwrap();
    assert!(old
        .geosite
        .get()
        .unwrap()
        .matches("TEST", "old.synthetic.invalid")
        .unwrap());
    assert!(!old
        .geosite
        .get()
        .unwrap()
        .matches("TEST", "new.synthetic.invalid")
        .unwrap());
    assert!(candidate
        .geosite
        .get()
        .unwrap()
        .matches("TEST", "new.synthetic.invalid")
        .unwrap());
    assert_eq!(
        candidate
            .dns_runtime()
            .unwrap()
            .unwrap()
            .answer(query("new.synthetic.invalid"))
            .await
            .unwrap()
            .answers
            .len(),
        1
    );
    candidate.dns_runtime().unwrap().unwrap().shutdown().await;
    dns.shutdown().await;
}

#[test]
fn geosite_uses_rule_host_and_never_matches_an_empty_host_by_inversion() {
    let directory = Directory::new();
    std::fs::write(
        directory.0.join("GeoSite.dat"),
        database("hit.synthetic.invalid"),
    )
    .unwrap();
    let state = snapshot(&["GEOSITE,!test,REJECT", "MATCH,DIRECT"]);
    state.initialize_geosite(&directory.0).unwrap();
    let mut flow = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip("192.0.2.1".parse().unwrap()),
        443,
    );
    assert_eq!(
        state.resolve_route(&flow, None, None).unwrap(),
        Some("DIRECT")
    );
    flow.sniff_host = Some("outside.synthetic.invalid".into());
    assert_eq!(
        state.resolve_route(&flow, None, None).unwrap(),
        Some("REJECT")
    );
    flow.sniff_host = Some("hit.synthetic.invalid".into());
    assert_eq!(
        state.resolve_route(&flow, None, None).unwrap(),
        Some("DIRECT")
    );
    assert!(state.resolver.get().is_none());
}

#[test]
fn geosite_snapshots_do_not_share_reloaded_file_contents_or_failed_candidates() {
    let directory = Directory::new();
    let path = directory.0.join("GeoSite.dat");
    std::fs::write(&path, database("old.synthetic.invalid")).unwrap();
    let old = snapshot(&["GEOSITE,test,REJECT", "MATCH,DIRECT"]);
    old.initialize_geosite(&directory.0).unwrap();
    std::fs::write(&path, b"malformed").unwrap();
    let candidate = snapshot(&["GEOSITE,test,REJECT", "MATCH,DIRECT"]);
    assert!(candidate.initialize_geosite(&directory.0).is_err());
    assert_eq!(
        old.resolve_route(&request(Network::Tcp, "old.synthetic.invalid"), None, None)
            .unwrap(),
        Some("REJECT")
    );
    std::fs::write(&path, database("new.synthetic.invalid")).unwrap();
    candidate.initialize_geosite(&directory.0).unwrap();
    assert_eq!(
        candidate
            .resolve_route(&request(Network::Tcp, "old.synthetic.invalid"), None, None)
            .unwrap(),
        Some("DIRECT")
    );
    assert_eq!(
        candidate
            .resolve_route(&request(Network::Tcp, "new.synthetic.invalid"), None, None)
            .unwrap(),
        Some("REJECT")
    );
    assert_eq!(
        old.resolve_route(&request(Network::Tcp, "new.synthetic.invalid"), None, None)
            .unwrap(),
        Some("DIRECT")
    );
}

#[tokio::test]
async fn geosite_tcp_and_udp_use_the_same_resource_without_target_dns() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = Directory::new();
        std::fs::write(
            directory.0.join("GeoSite.dat"),
            database("hit.synthetic.invalid"),
        )
        .unwrap();
        let dns_observer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = parse_config_str(&format!("dns: {{enable: true, nameserver: ['udp://{}'], use-hosts: false, use-system-hosts: false}}\nrules: ['GEOSITE,test,DIRECT', 'MATCH,REJECT']", dns_observer.local_addr().unwrap())).unwrap();
        let state = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
        state.initialize_geosite(&directory.0).unwrap();
        state.initialize_dns_with_router(&directory.0).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"upload");
            stream.write_all(b"tail").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let mut flow = FlowMetadata::new(Network::Tcp, Destination::Ip(target.ip()), target.port());
        flow.sniff_host = Some("hit.synthetic.invalid".into());
        let mut stream = state.connect_tcp(&flow).await.unwrap();
        stream.write_all(b"upload").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail");
        server.await.unwrap();
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        flow.network = Network::Udp;
        flow.destination = Destination::Ip(target.ip());
        flow.destination_port = target.port();
        let route = state.udp_route(&flow).await.unwrap();
        assert_eq!(route, UdpRoute::Direct(target));
        let mut channel = udp_channel::UdpChannel::open(&state, route).await.unwrap();
        let mut buffer = [0u8; 128];
        buffer[..8].copy_from_slice(b"datagram");
        assert!(channel.send(target, &mut buffer, 0..8).await.unwrap());
        let (size, _) = origin.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..size], b"datagram");
        flow.sniff_host = Some("miss.synthetic.invalid".into());
        assert_eq!(state.udp_route(&flow).await.unwrap(), UdpRoute::Drop);
        assert!(tokio::time::timeout(Duration::from_millis(20), dns_observer.recv_from(&mut [0; 512])).await.is_err(), "literal DIRECT traffic and GeoSite matching must not query DNS");
        assert!(state.resolver.get().is_none());
        state.shutdown_resolver().await;
    })
    .await
    .expect("GeoSite real TCP/UDP deadline");
}
