use super::*;
use mihomo_config::parse_config_str;
use mihomo_geodata::CountryMatcher;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const META: &[u8] = include_bytes!("../../mihomo-geodata/tests/data/meta.mmdb");
const CORRUPT: &[u8] = include_bytes!("../../mihomo-geodata/tests/data/corrupt-record.mmdb");

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-geoip-core-{}-{}",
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
fn snapshot(rules: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(&format!("rules: {rules}")).unwrap()).unwrap()
}
fn flow(network: Network, ip: &str) -> FlowMetadata {
    FlowMetadata::new(network, Destination::Ip(ip.parse().unwrap()), 443)
}
fn install(state: &RuntimeSnapshot, bytes: &[u8]) {
    assert!(state
        .geoip
        .set(CountryMatcher::from_bytes(bytes.to_vec()).map(std::sync::Arc::new))
        .is_ok());
}

#[test]
fn geoip_resource_initialization_is_explicit_required_and_sticky() {
    let directory = Directory::new();
    let state = snapshot("['GEOIP,zz,REJECT', 'MATCH,DIRECT']");
    assert!(state.geoip.get().is_none());
    let request = flow(Network::Tcp, "127.0.0.1");
    assert_eq!(
        state
            .resolve_route(&request, None, None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
    assert!(state.resolver.get().is_none());
    assert_eq!(
        state.initialize_geoip(&directory.0).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    std::fs::write(directory.0.join("geoip.metadb"), META).unwrap();
    assert_eq!(
        state.initialize_geoip(&directory.0).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        state
            .resolve_route(&request, None, None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    let fresh = snapshot("['GEOIP,zz,REJECT', 'MATCH,DIRECT']");
    fresh.initialize_geoip(&directory.0).unwrap();
    assert_eq!(
        fresh.resolve_route(&request, None, None).unwrap(),
        Some("REJECT")
    );
}

#[test]
fn lan_and_database_free_rules_do_not_touch_resource_directory() {
    let absent = Directory::new().0.join("does-not-exist");
    for rules in ["['GEOIP,LAN,REJECT', 'MATCH,DIRECT']", "['MATCH,DIRECT']"] {
        let state = snapshot(rules);
        state.initialize_geoip(&absent).unwrap();
        assert!(state.geoip.get().is_none());
        assert!(state.resolver.get().is_none());
    }
    let state = snapshot("['GEOIP,LAN,REJECT', 'MATCH,DIRECT']");
    for ip in ["127.0.0.1", "10.0.0.1", "::1", "fe80::1"] {
        assert_eq!(
            state
                .resolve_route(&flow(Network::Tcp, ip), None, None)
                .unwrap(),
            Some("REJECT")
        );
    }
    assert_eq!(
        state
            .resolve_route(&flow(Network::Tcp, "192.0.2.1"), None, None)
            .unwrap(),
        Some("DIRECT")
    );
}

#[test]
fn database_alias_selection_matches_go_sorted_case_insensitive_names() {
    let directory = Directory::new();
    std::fs::write(directory.0.join("geoip.metadb"), b"bad database").unwrap();
    std::fs::write(directory.0.join("GEOIP.DB"), META).unwrap();
    std::fs::create_dir(directory.0.join("Country.mmdb")).unwrap();
    let state = snapshot("['GEOIP,zz,REJECT']");
    state.initialize_geoip(&directory.0).unwrap();
    assert_eq!(
        state
            .resolve_route(&flow(Network::Tcp, "127.0.0.1"), None, None)
            .unwrap(),
        Some("REJECT")
    );
    std::fs::remove_dir(directory.0.join("Country.mmdb")).unwrap();
    std::fs::write(directory.0.join("Country.mmdb"), b"invalid earlier alias").unwrap();
    let state = snapshot("['GEOIP,zz,REJECT']");
    assert_eq!(
        state.initialize_geoip(&directory.0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[tokio::test]
async fn geoip_tcp_udp_share_multitag_ipv6_and_first_match_semantics() {
    let state = snapshot("['GEOIP,bb,REJECT', 'GEOIP,zz,REJECT-DROP', 'MATCH,DIRECT']");
    install(&state, META);
    for (ip, target) in [
        ("192.0.2.1", "REJECT"),
        ("127.0.0.1", "REJECT-DROP"),
        ("2001:db8::1", "REJECT-DROP"),
        ("198.51.100.1", "DIRECT"),
    ] {
        let request = flow(Network::Tcp, ip);
        assert_eq!(
            state.resolve_route(&request, None, None).unwrap(),
            Some(target)
        );
        let expected = match target {
            "REJECT" => REJECT_ROUTE,
            "REJECT-DROP" => REJECT_DROP_ROUTE,
            _ => DIRECT_ROUTE,
        };
        assert_eq!(state.tcp_route(&request).await.unwrap(), expected);
        let request = flow(Network::Udp, ip);
        let expected = if target == "DIRECT" {
            UdpRoute::Direct(
                format!(
                    "{}:443",
                    if ip.contains(':') {
                        format!("[{ip}]")
                    } else {
                        ip.into()
                    }
                )
                .parse()
                .unwrap(),
            )
        } else {
            UdpRoute::Drop
        };
        assert_eq!(state.udp_route(&request).await.unwrap(), expected);
    }
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn corrupt_records_fail_closed_without_direct_fallback_or_hidden_dns() {
    let state = snapshot("['GEOIP,zz,REJECT', 'MATCH,DIRECT']");
    install(&state, CORRUPT);
    let tcp = flow(Network::Tcp, "127.0.0.1");
    assert_eq!(
        state.resolve_route(&tcp, None, None).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        state.tcp_route(&tcp).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        state
            .udp_route(&flow(Network::Udp, "127.0.0.1"))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(state.resolver.get().is_none());
    let domain = FlowMetadata::new(Network::Tcp, Destination::Domain("first.test".into()), 443);
    let earlier = snapshot("['DOMAIN,first.test,REJECT', 'GEOIP,zz,DIRECT']");
    assert_eq!(
        earlier.resolve_route(&domain, None, None).unwrap(),
        Some("REJECT")
    );
    assert_eq!(earlier.tcp_route(&domain).await.unwrap(), REJECT_ROUTE);
    assert!(earlier.geoip.get().is_none());
}
