use super::*;
use crate::fallback::FallbackFilter;
use crate::filter::DomainFilter;
use hickory_resolver::proto::op::{Edns, Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{
    rdata::{A, SOA, TXT},
    DNSClass, Name, RData, Record, RecordType,
};
use mihomo_config::DnsFallbackFilter as Options;
use mihomo_geodata::CountryMatcher;
use mihomo_transport::dns_exchange::{DnsFallback, DnsFallbackFilter as Filter};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const MAIN_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const BACKUP_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
const MISSING_GEOIP: &str =
    "DNS preparation failed at dns.fallback-filter.geoip: resource-binding-failed";

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn matcher(bytes: &[u8]) -> Arc<CountryMatcher> {
    Arc::new(CountryMatcher::from_bytes(bytes.to_vec()).unwrap())
}

fn country_database() -> Arc<CountryMatcher> {
    // Retain the existing synthetic MMDB layout/pointers, changing only a
    // same-length synthetic country code. Independently verify its meaning.
    let mut bytes = include_bytes!("../../mihomo-geodata/tests/data/country-details.mmdb").to_vec();
    let mut changed = 0;
    for index in 0..bytes.len() - 1 {
        if bytes[index..index + 2] == *b"ZZ" {
            bytes[index..index + 2].copy_from_slice(b"CN");
            changed += 1;
        }
    }
    assert!(changed > 0);
    let database = matcher(&bytes);
    assert!(database.matches(ip("192.0.2.1"), "cn").unwrap());
    assert!(!database.matches(ip("192.0.2.4"), "cn").unwrap());
    database
}

fn options() -> Options {
    Options {
        geoip: false,
        ..Options::default()
    }
}

fn domain(patterns: &[&str]) -> DomainFilter {
    DomainFilter::new_fallback(
        &patterns
            .iter()
            .map(|value| (*value).into())
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

#[test]
fn fallback_domains_follow_go_wildcard_apex_and_label_boundaries() {
    for (pattern, yes, no) in [
        (
            "exact.test",
            vec!["EXACT.test"],
            vec!["a.exact.test", "notexact.test", ""],
        ),
        (
            "*.one.test",
            vec!["a.one.test"],
            vec!["one.test", "a.b.one.test"],
        ),
        (
            ".sub.test",
            vec!["a.sub.test", "a.b.sub.test"],
            vec!["sub.test", "notsub.test"],
        ),
        (
            "+.all.test",
            vec!["all.test", "a.all.test", "a.b.all.test"],
            vec!["notall.test"],
        ),
        ("*", vec!["label"], vec!["", "two.labels"]),
        (
            "*.*.two.test",
            vec!["a.b.two.test"],
            vec!["a.two.test", "a.b.c.two.test"],
        ),
        (
            "+.sub.*.test",
            vec!["sub.a.test", "x.sub.a.test"],
            vec!["a.test", "sub.test"],
        ),
    ] {
        let filter = domain(&[pattern]);
        for name in yes {
            assert!(filter.matches(name), "{pattern}/{name}");
        }
        for name in no {
            assert!(!filter.matches(name), "{pattern}/{name}");
        }
    }
}

#[test]
fn fallback_domain_set_empty_segments_follow_the_fixed_go_oracle() {
    for (pattern, key, expected) in [
        ("*.*.private", r"a\..private", true),
        ("*.*.private", r"\..private", true),
        ("*.*.private", "x..private", true),
        ("*.*.private", "..private", false),
        ("*.*.private", ".x.private", false),
        ("*.private", ".private", false),
        (".private", ".private", false),
        (".private", "..private", true),
        ("+.private", ".private", false),
        ("+.private", "private", true),
    ] {
        assert_eq!(
            domain(&[pattern]).matches(key),
            expected,
            "{pattern}/{key:?}"
        );
    }
    // The existing fake-IP constructor/entry keeps its original empty-label
    // policy while fallback follows Go DomainSet's presentation-key behavior.
    let fake = DomainFilter::new(&["*.*.private".into()], false).unwrap();
    assert!(fake.should_fake("x..private").unwrap());
}

#[test]
fn fallback_domain_grammar_is_wider_than_the_unchanged_fake_ip_grammar() {
    let oversized = "a".repeat(300);
    for pattern in [
        "节点.private",
        "inside space.private",
        "a/b:c.private",
        "inside\0control.private",
        oversized.as_str(),
    ] {
        let filter = domain(&[pattern]);
        assert!(filter.matches(pattern));
        assert!(DomainFilter::new(&[pattern.into()], false).is_err());
    }
    for pattern in [
        "",
        "+",
        "a+",
        "x.+.test",
        "part*.test",
        "a..test",
        "..test",
        "trailing.test.",
        " leading.test",
        "trailing.test\u{2003}",
    ] {
        let error = DomainFilter::new_fallback(&[pattern.into()]).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{pattern:?}");
    }
}

#[test]
fn fallback_domain_lowering_uses_go_simple_runes_without_idna_or_context_expansion() {
    for (pattern, name) in [
        ("İ.test", "i.test"),
        ("ΟΣ.test", "οσ.test"),
        ("+.测试.CN", "WWW.测试.cn"),
    ] {
        assert!(domain(&[pattern]).matches(name), "{pattern}/{name}");
    }
    assert!(!domain(&["İ.test"]).matches("i\u{307}.test"));
    assert!(!domain(&["节点.test"]).matches("xn--fiq228c.test"));
}

#[test]
fn fallback_domain_dense_pattern_preserves_long_grammar_and_short_key_boundaries() {
    let dense = format!("{}end.test", "a.".repeat(131_072));
    let filter = domain(&[&dense]);
    assert!(!filter.matches("end.test"));
    assert!(filter.matches(&dense));
    let giant_label = format!("{}.test", "a".repeat(262_144));
    assert!(!domain(&[&giant_label]).matches("a.test"));
}

#[test]
fn fallback_domains_consume_go_presentation_keys_without_second_escaping() {
    let filter = domain(&["a/b:c.private", r"a\010b.private", r"a\ b.private", "end\\"]);
    for key in ["a/b:c.private", r"a\010b.private", r"a\ b.private", "end\\"] {
        assert!(filter.matches(key), "{key:?}");
    }
    for key in [
        r"a\/b\:c.private",
        r"a\012b.private",
        "a b.private",
        "a\nb.private",
        "",
    ] {
        assert!(!filter.matches(key), "{key:?}");
    }
    // Go's trie splits on every '.' byte; it does not parse DNS escapes.
    assert!(domain(&["*.b.test"]).matches(r"a\.b.test"));
    assert!(!domain(&["a.b.test"]).matches(r"a\.b.test"));
}

#[test]
fn fallback_country_filter_accepts_cn_bypasses_lan_and_rejects_non_cn_and_unknown() {
    let filter = FallbackFilter::new(&Options::default(), Some(country_database())).unwrap();
    for address in [
        "192.0.2.1",
        "::ffff:192.0.2.1",
        "10.1.2.3",
        "127.0.0.1",
        "0.0.0.0",
        "::",
        "::1",
        "224.0.0.1",
        "ff02::1",
        "169.254.1.1",
        "fe80::1",
        "fc00::1",
        "::ffff:0.0.0.0",
    ] {
        assert!(!filter.rejects_main_ip(ip(address)).unwrap(), "{address}");
    }
    for address in [
        "192.0.2.4",
        "198.51.100.1",
        "2001:db8::1",
        "100.64.0.1",
        "255.255.255.255",
    ] {
        assert!(filter.rejects_main_ip(ip(address)).unwrap(), "{address}");
    }
}

#[test]
fn fallback_lan_code_needs_no_database_and_explicit_cidrs_override_lan_immunity() {
    let mut config = Options {
        geoip_code: "lAn".into(),
        ..Options::default()
    };
    let lan = FallbackFilter::new(&config, None).unwrap();
    assert!(!lan.rejects_main_ip(ip("10.0.0.1")).unwrap());
    assert!(!lan.rejects_main_ip(ip("::ffff:0.0.0.0")).unwrap());
    assert!(lan.rejects_main_ip(ip("192.0.2.1")).unwrap());
    assert!(lan.rejects_main_ip(ip("2001:db8::1")).unwrap());
    config.ipcidr = vec!["10.0.0.0/8".into(), "fc00::/7".into()];
    let filtered = FallbackFilter::new(&config, None).unwrap();
    assert!(filtered.rejects_main_ip(ip("10.0.0.1")).unwrap());
    assert!(filtered.rejects_main_ip(ip("fc00::1")).unwrap());
    assert!(!filtered.rejects_main_ip(ip("127.0.0.1")).unwrap());
    let plain = FallbackFilter::new(&options(), None).unwrap();
    assert!(!plain.rejects_main_ip(ip("198.51.100.1")).unwrap());
}

#[test]
fn fallback_cidrs_match_canonical_v4_v6_without_a_geoip_database() {
    let filter = FallbackFilter::new(
        &Options {
            ipcidr: vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
            ..options()
        },
        None,
    )
    .unwrap();
    for address in ["192.0.2.4", "::ffff:192.0.2.4", "2001:db8::1"] {
        assert!(filter.rejects_main_ip(ip(address)).unwrap());
    }
    assert!(!filter.rejects_main_ip(ip("198.51.100.1")).unwrap());
    // Go canonicalizes answer IPs, not configured prefix families.
    let mapped_prefix = FallbackFilter::new(
        &Options {
            ipcidr: vec!["::ffff:192.0.2.0/120".into()],
            ..options()
        },
        None,
    )
    .unwrap();
    assert!(!mapped_prefix.rejects_main_ip(ip("192.0.2.4")).unwrap());
    assert!(!mapped_prefix
        .rejects_main_ip(ip("::ffff:192.0.2.4"))
        .unwrap());
}

#[test]
fn fallback_geoip_errors_remain_errors_instead_of_unknown_country_or_lan_lookups() {
    let bad = matcher(include_bytes!(
        "../../mihomo-geodata/tests/data/meta-invalid-item.mmdb"
    ));
    let filter = FallbackFilter::new(&Options::default(), Some(bad)).unwrap();
    assert_eq!(
        filter.rejects_main_ip(ip("192.0.2.1")).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(!filter.rejects_main_ip(ip("127.0.0.1")).unwrap());
    let bad = matcher(include_bytes!(
        "../../mihomo-geodata/tests/data/meta-invalid-item.mmdb"
    ));
    let override_cidr = FallbackFilter::new(
        &Options {
            ipcidr: vec!["192.0.2.0/24".into()],
            ..Options::default()
        },
        Some(bad),
    )
    .unwrap();
    assert_eq!(
        override_cidr
            .rejects_main_ip(ip("192.0.2.1"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        FallbackFilter::new(&Options::default(), None)
            .err()
            .unwrap()
            .to_string(),
        MISSING_GEOIP
    );
    assert_eq!(
        FallbackFilter::new(
            &Options {
                geoip_code: String::new(),
                ..Options::default()
            },
            None
        )
        .err()
        .unwrap()
        .to_string(),
        MISSING_GEOIP
    );
}

#[test]
fn fallback_compilation_preserves_active_aggregate_budget_and_fixed_invalid_errors() {
    for config in [
        Options {
            domain: vec!["x.test".into(); 513],
            ipcidr: vec!["192.0.2.0/24".into(); 512],
            ..options()
        },
        Options {
            domain: vec!["part*.test".into()],
            ..options()
        },
        Options {
            ipcidr: vec!["not-a-prefix".into()],
            ..options()
        },
        Options {
            geosite: vec!["private".into()],
            ..options()
        },
    ] {
        let error = FallbackFilter::new(&config, None).err().unwrap();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported | io::ErrorKind::NotFound
        ));
        assert!(!error.to_string().contains("part*"));
        assert!(!error.to_string().contains("not-a-prefix"));
    }
    let exact = Options {
        domain: vec!["x.test".into(); 512],
        ipcidr: vec!["192.0.2.0/24".into(); 512],
        ..options()
    };
    let filter = FallbackFilter::new(&exact, None).unwrap();
    assert!(filter.matches_domain("x.test"));
}

struct Directory(std::path::PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-dns-fallback-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn configured(main: SocketAddr, backup: SocketAddr) -> Dns {
    Dns {
        enable: true,
        ipv6: false,
        use_hosts: false,
        use_system_hosts: false,
        enhanced_mode: Some("normal".into()),
        nameserver: vec![main.to_string()],
        fallback: vec![backup.to_string()],
        fallback_filter: options(),
        fallback_lazy_query: true,
        ..Dns::default()
    }
}

#[test]
fn fallback_validation_is_pure_and_missing_geoip_fails_before_hosts_or_cache_io() {
    let directory = Directory::new();
    let missing = directory.0.join("absent-resource-root");
    let mut config = configured(
        "127.0.0.1:9".parse().unwrap(),
        "127.0.0.1:10".parse().unwrap(),
    );
    config.fallback_filter = Options::default();
    config.enhanced_mode = Some("fake-ip".into());
    config.use_hosts = true;
    config.use_system_hosts = true;
    let profile = Profile {
        store_fake_ip: true,
        ..Profile::default()
    };
    DnsRuntime::validate(&config).unwrap();
    for error in [
        DnsRuntime::from_config(&config, &profile, &missing)
            .err()
            .unwrap(),
        DnsRuntime::from_config_with_geoip(&config, &profile, &missing, None)
            .err()
            .unwrap(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(error.to_string(), MISSING_GEOIP);
    }
    assert!(!missing.exists());
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[test]
fn fallback_endpoints_join_the_pure_self_listener_guard_but_inert_metadata_stays_lazy() {
    for (listen, backup) in [
        ("127.0.0.1:5353", "127.0.0.1:5353"),
        ("0.0.0.0:5353", "127.0.0.1:5353"),
        ("[::]:5353", "[::1]:5353"),
    ] {
        let mut config = configured("127.0.0.1:9".parse().unwrap(), backup.parse().unwrap());
        config.listen = listen.into();
        let error = DnsRuntime::validate(&config).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let diagnostic = crate::compile_diagnostic(&error).unwrap();
        assert_eq!(diagnostic.field(), "dns.fallback");
        assert_eq!(diagnostic.reason(), crate::CompileReason::ListenerLoop);
    }
    let mut config = configured(
        "127.0.0.1:9".parse().unwrap(),
        "127.0.0.1:10".parse().unwrap(),
    );
    config.fallback.clear();
    config.fallback_filter = Options {
        domain: vec!["part*.test".into()],
        ipcidr: vec!["bad".into()],
        geosite: vec!["unsupported".into()],
        ..Options::default()
    };
    DnsRuntime::validate(&config).unwrap();
    config.enable = false;
    config.fallback = vec!["not-an-endpoint".into()];
    DnsRuntime::validate(&config).unwrap();
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), future)
        .await
        .expect("DNS fallback fixture exceeded fifteen seconds")
}

#[derive(Clone, Copy)]
enum Reply {
    Rich(Ipv4Addr),
    NoData,
    NxDomain,
    Silent,
}

struct Peer {
    address: SocketAddr,
    count: Arc<AtomicUsize>,
    changed: Arc<Notify>,
    task: JoinHandle<()>,
}
impl Peer {
    async fn start(reply: Reply) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(Notify::new());
        let (seen, notify) = (count.clone(), changed.clone());
        let task = tokio::spawn(async move {
            let mut bytes = vec![0; u16::MAX as usize];
            loop {
                let (size, source) = socket.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..size]).unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                notify.notify_one();
                if matches!(reply, Reply::Silent) {
                    continue;
                }
                let mut response = rich_answer(
                    &request,
                    match reply {
                        Reply::Rich(ip) => Some(ip),
                        _ => None,
                    },
                );
                if matches!(reply, Reply::NxDomain) {
                    response.metadata.response_code = ResponseCode::NXDomain;
                }
                socket
                    .send_to(&response.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            count,
            changed,
            task,
        }
    }
    fn hits(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
    async fn wait(&self, expected: usize) {
        bounded(async {
            loop {
                let changed = self.changed.notified();
                if self.hits() >= expected {
                    return;
                }
                changed.await;
            }
        })
        .await;
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn request(name: &str, kind: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.id = 0x51ab;
    message.metadata.recursion_desired = true;
    message.metadata.checking_disabled = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    let mut edns = Edns::new();
    edns.set_max_payload(4096).set_dnssec_ok(true);
    message.set_edns(edns);
    message
}

fn rich_answer(request: &Message, ip: Option<Ipv4Addr>) -> Message {
    let mut response = Message::response(request.id, request.op_code);
    response.metadata.recursion_available = true;
    response.queries = request.queries.clone();
    if let Some(ip) = ip {
        response.add_answer(Record::from_rdata(
            request.queries[0].name().clone(),
            71,
            RData::A(A(ip)),
        ));
        response.add_answer(Record::from_rdata(
            request.queries[0].name().clone(),
            73,
            RData::TXT(TXT::new(vec!["synthetic-answer-marker".into()])),
        ));
        response.add_authority(Record::from_rdata(
            Name::from_ascii("test.").unwrap(),
            79,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.test.").unwrap(),
                Name::from_ascii("hostmaster.test.").unwrap(),
                1,
                2,
                3,
                4,
                5,
            )),
        ));
        response.add_additional(Record::from_rdata(
            Name::from_ascii("ns.test.").unwrap(),
            83,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 9))),
        ));
    }
    response
}

fn answer_ip(response: &Message) -> Ipv4Addr {
    response
        .answers
        .iter()
        .find_map(|record| match record.data {
            RData::A(A(ip)) => Some(ip),
            _ => None,
        })
        .unwrap()
}

#[tokio::test]
async fn fallback_runtime_routes_forced_domains_and_preserves_the_complete_message() {
    bounded(async {
        let main = Peer::start(Reply::Rich(MAIN_IP)).await;
        let backup = Peer::start(Reply::Rich(BACKUP_IP)).await;
        let mut config = configured(main.address, backup.address);
        config.fallback_filter.domain = vec!["+.test".into()];
        let runtime =
            DnsRuntime::from_config_with_geoip(&config, &Profile::default(), Path::new("."), None)
                .unwrap();
        let query = request("forced.test.", RecordType::A);
        let expected = rich_answer(&query, Some(BACKUP_IP));
        let response = runtime.answer(query.clone()).await.unwrap();
        assert_eq!(response.answers, expected.answers);
        assert_eq!(response.authorities, expected.authorities);
        assert_eq!(response.additionals, expected.additionals);
        assert_eq!(response.id, query.id);
        assert_eq!(response.queries, query.queries);
        assert!(response.authoritative && response.recursion_available);
        assert!(response.recursion_desired && response.checking_disabled);
        assert_eq!(response.edns.as_ref().unwrap().max_payload(), 1232);
        assert!(response.edns.as_ref().unwrap().flags().dnssec_ok);
        assert_eq!(main.hits(), 0);
        assert_eq!(backup.hits(), 1);
        runtime.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn absent_fallback_leaves_filter_metadata_inert_and_the_original_constructor_usable() {
    bounded(async {
        let main = Peer::start(Reply::Rich(MAIN_IP)).await;
        let backup = Peer::start(Reply::Rich(BACKUP_IP)).await;
        let mut config = configured(main.address, backup.address);
        config.fallback.clear();
        config.fallback_filter = Options {
            domain: vec!["part*.test".into(); 1025],
            ipcidr: vec!["bad".into()],
            geosite: vec!["unsupported".into()],
            ..Options::default()
        };
        let runtime =
            DnsRuntime::from_config(&config, &Profile::default(), Path::new(".")).unwrap();
        assert_eq!(
            answer_ip(
                &runtime
                    .answer(request("plain.test.", RecordType::A))
                    .await
                    .unwrap()
            ),
            MAIN_IP
        );
        assert_eq!(backup.hits(), 0);
        runtime.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn fallback_runtime_qualifies_only_answer_ips_and_preserves_geoip_error_policy() {
    bounded(async {
        let main = Peer::start(Reply::Rich(MAIN_IP)).await;
        let backup = Peer::start(Reply::Rich(BACKUP_IP)).await;
        let mut config = configured(main.address, backup.address);
        config.fallback_filter = Options::default();
        let runtime = DnsRuntime::from_config_with_geoip(
            &config,
            &Profile::default(),
            Path::new("."),
            Some(country_database()),
        )
        .unwrap();
        let response = runtime
            .answer(request("cn.test.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(answer_ip(&response), MAIN_IP);
        // The unrelated non-CN Additional address must not reject CN Answer.
        assert_eq!(response.additionals.len(), 1);
        assert_eq!(backup.hits(), 0);
        runtime.shutdown().await;

        config.fallback_filter = Options {
            ipcidr: vec!["192.0.2.0/24".into()],
            ..options()
        };
        let runtime =
            DnsRuntime::from_config_with_geoip(&config, &Profile::default(), Path::new("."), None)
                .unwrap();
        assert_eq!(
            answer_ip(
                &runtime
                    .answer(request("rejected.test.", RecordType::A))
                    .await
                    .unwrap()
            ),
            BACKUP_IP
        );
        assert_eq!(backup.hits(), 1);
        runtime.shutdown().await;

        config.fallback_filter = Options::default();
        let bad = matcher(include_bytes!(
            "../../mihomo-geodata/tests/data/meta-invalid-item.mmdb"
        ));
        let runtime = DnsRuntime::from_config_with_geoip(
            &config,
            &Profile::default(),
            Path::new("."),
            Some(bad),
        )
        .unwrap();
        let error = runtime
            .answer(request("bad-record.test.", RecordType::A))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "DNS fallback filter failed");
        assert_eq!(
            backup.hits(),
            1,
            "record errors must not become unknown-country fallback"
        );
        runtime.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn fallback_runtime_selects_backup_for_nodata_nxdomain_and_cname_ip_rejection() {
    bounded(async {
        for reply in [Reply::NoData, Reply::NxDomain, Reply::Rich(MAIN_IP)] {
            let main = Peer::start(reply).await;
            let backup = Peer::start(Reply::Rich(BACKUP_IP)).await;
            let mut config = configured(main.address, backup.address);
            if matches!(reply, Reply::Rich(_)) {
                config.fallback_filter.ipcidr = vec!["192.0.2.0/24".into()];
            }
            let runtime = DnsRuntime::from_config_with_geoip(
                &config,
                &Profile::default(),
                Path::new("."),
                None,
            )
            .unwrap();
            let kind = if matches!(reply, Reply::Rich(_)) {
                RecordType::CNAME
            } else {
                RecordType::A
            };
            let response = runtime
                .answer(request("selection.test.", kind))
                .await
                .unwrap();
            assert_eq!(answer_ip(&response), BACKUP_IP);
            assert_eq!(response.response_code, ResponseCode::NoError);
            assert_eq!(main.hits(), 1);
            assert_eq!(backup.hits(), 1);
            runtime.shutdown().await;
        }
    })
    .await;
}

#[tokio::test]
async fn fallback_runtime_retains_the_supplied_geoip_arc_until_its_owned_state_is_dropped() {
    bounded(async {
        let main = Peer::start(Reply::Rich(MAIN_IP)).await;
        let backup = Peer::start(Reply::Rich(BACKUP_IP)).await;
        let mut config = configured(main.address, backup.address);
        config.fallback_filter = Options::default();
        let database = country_database();
        let weak = Arc::downgrade(&database);
        let runtime = DnsRuntime::from_config_with_geoip(
            &config,
            &Profile::default(),
            Path::new("."),
            Some(database.clone()),
        )
        .unwrap();
        drop(database);
        assert!(
            weak.upgrade().is_some(),
            "constructor must share the prepared matcher instead of copying its database"
        );
        assert_eq!(
            answer_ip(
                &runtime
                    .answer(request("retained.test.", RecordType::A))
                    .await
                    .unwrap()
            ),
            MAIN_IP
        );
        runtime.shutdown().await;
        drop(runtime);
        assert!(weak.upgrade().is_none());
    })
    .await;
}

#[tokio::test]
async fn fallback_hosts_fake_ip_and_ipv6_suppression_precede_upstream_work() {
    bounded(async {
        let main = Peer::start(Reply::Rich(MAIN_IP)).await;
        let backup = Peer::start(Reply::Rich(BACKUP_IP)).await;
        let mut config = configured(main.address, backup.address);
        config.enhanced_mode = Some("fake-ip".into());
        config.use_hosts = true;
        config.fallback_filter.domain = vec!["localhost".into(), "+.test".into()];
        config.fake_ip_filter = vec!["+.real.test".into()];
        let runtime =
            DnsRuntime::from_config_with_geoip(&config, &Profile::default(), Path::new("."), None)
                .unwrap();
        assert_eq!(
            answer_ip(
                &runtime
                    .answer(request("localhost.", RecordType::A))
                    .await
                    .unwrap()
            ),
            Ipv4Addr::LOCALHOST
        );
        assert_eq!(
            answer_ip(
                &runtime
                    .answer(request("fake.test.", RecordType::A))
                    .await
                    .unwrap()
            ),
            Ipv4Addr::new(198, 18, 0, 4)
        );
        for kind in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
            assert!(runtime
                .answer(request("fake.test.", kind))
                .await
                .unwrap()
                .answers
                .is_empty());
        }
        assert_eq!((main.hits(), backup.hits()), (0, 0));
        assert_eq!(
            answer_ip(
                &runtime
                    .answer(request("real.test.", RecordType::A))
                    .await
                    .unwrap()
            ),
            BACKUP_IP
        );
        assert_eq!((main.hits(), backup.hits()), (0, 1));
        assert_eq!(
            runtime.pool().unwrap().allocate("next-fake.test").unwrap(),
            Ipv4Addr::new(198, 18, 0, 5)
        );
        runtime.shutdown().await;

        config.enhanced_mode = Some("normal".into());
        let runtime =
            DnsRuntime::from_config_with_geoip(&config, &Profile::default(), Path::new("."), None)
                .unwrap();
        assert!(runtime
            .answer(request("suppressed.test.", RecordType::AAAA))
            .await
            .unwrap()
            .answers
            .is_empty());
        assert_eq!((main.hits(), backup.hits()), (0, 1));
        runtime.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn fallback_does_not_expand_the_existing_in_only_service_policy() {
    bounded(async {
        let main = Peer::start(Reply::Rich(MAIN_IP)).await;
        let backup = Peer::start(Reply::Rich(BACKUP_IP)).await;
        for mode in ["normal", "fake-ip"] {
            let mut config = configured(main.address, backup.address);
            config.enhanced_mode = Some(mode.into());
            config.use_hosts = true;
            config.fallback_filter.domain = vec!["localhost".into(), "+.test".into()];
            let runtime = DnsRuntime::from_config_with_geoip(
                &config,
                &Profile::default(),
                Path::new("."),
                None,
            )
            .unwrap();
            for kind in [
                RecordType::A,
                RecordType::AAAA,
                RecordType::CNAME,
                RecordType::TXT,
            ] {
                let mut query = request("non-in.test.", kind);
                query.queries[0].set_query_class(DNSClass::CH);
                assert_eq!(
                    runtime.answer(query).await.unwrap_err().kind(),
                    io::ErrorKind::Unsupported
                );
            }
            runtime.shutdown().await;
        }
        assert_eq!((main.hits(), backup.hits()), (0, 0));
    })
    .await;
}

#[tokio::test]
async fn fallback_explicit_equal_roles_are_plain_while_empty_roles_inherit_main_policy() {
    bounded(async {
        let main = Peer::start(Reply::Rich(MAIN_IP)).await;
        let backup = Peer::start(Reply::Rich(BACKUP_IP)).await;
        for (explicit_proxy, explicit_direct) in
            [(true, true), (false, true), (true, false), (false, false)]
        {
            let mut config = configured(main.address, backup.address);
            config.fallback_filter.domain = vec!["+.test".into()];
            if explicit_proxy {
                config.proxy_server_nameserver = config.nameserver.clone();
            }
            if explicit_direct {
                config.direct_nameserver = config.nameserver.clone();
            }
            let runtime = DnsRuntime::from_config_with_geoip(
                &config,
                &Profile::default(),
                Path::new("."),
                None,
            )
            .unwrap();
            assert_eq!(Arc::ptr_eq(&runtime.main, &runtime.proxy), !explicit_proxy);
            assert_eq!(
                Arc::ptr_eq(&runtime.main, &runtime.direct),
                !explicit_direct
            );
            assert_eq!(runtime.direct_overrides_main(), explicit_direct);
            if explicit_proxy && explicit_direct {
                assert!(
                    !Arc::ptr_eq(&runtime.proxy, &runtime.direct),
                    "explicit roles must retain independent DNS caches"
                );
                assert!(!Arc::ptr_eq(
                    &runtime.proxy_resolver,
                    &runtime.direct_resolver
                ));
            }
            assert_eq!(
                runtime
                    .route_resolver()
                    .lookup_ip("route.test")
                    .await
                    .unwrap(),
                vec![IpAddr::V4(BACKUP_IP)]
            );
            assert_eq!(
                runtime
                    .proxy_resolver()
                    .lookup_ip("proxy.test")
                    .await
                    .unwrap(),
                vec![IpAddr::V4(if explicit_proxy { MAIN_IP } else { BACKUP_IP })]
            );
            assert_eq!(
                runtime
                    .direct_resolver()
                    .lookup_ip("direct.test")
                    .await
                    .unwrap(),
                vec![IpAddr::V4(if explicit_direct {
                    MAIN_IP
                } else {
                    BACKUP_IP
                })]
            );
            runtime.shutdown().await;
        }
    })
    .await;
}

#[tokio::test]
async fn fallback_service_bridge_uses_go_escaped_wire_labels_and_not_hickory_presentation() {
    bounded(async {
        let main = Peer::start(Reply::Rich(MAIN_IP)).await;
        let backup = Peer::start(Reply::Rich(BACKUP_IP)).await;
        let mut config = configured(main.address, backup.address);
        config.fallback_filter.domain = vec![
            "a/b:c.private".into(),
            r"a\010b.private".into(),
            "end\\".into(),
            "end\\\\".into(),
        ];
        let runtime =
            DnsRuntime::from_config_with_geoip(&config, &Profile::default(), Path::new("."), None)
                .unwrap();
        let names = [
            Name::from_labels([b"a/b:c".as_slice(), b"private"]).unwrap(),
            Name::from_labels([b"a\nb".as_slice(), b"private"]).unwrap(),
            Name::from_labels([b"end.".as_slice()]).unwrap(),
            Name::from_labels([b"end\\".as_slice()]).unwrap(),
        ];
        for name in names {
            let mut query = request("placeholder.private.", RecordType::A);
            query.queries[0].set_name(name);
            assert_eq!(answer_ip(&runtime.answer(query).await.unwrap()), BACKUP_IP);
        }
        assert_eq!(main.hits(), 0);
        assert_eq!(backup.hits(), 4);
        runtime.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn compiled_fallback_filter_keeps_canceled_work_owned_until_shutdown_recovers_network_budget()
{
    bounded(async {
        let main = Peer::start(Reply::Silent).await;
        let backup = Peer::start(Reply::Silent).await;
        let budget = Arc::new(DnsBudget::new());
        let owner = Arc::new(
            DnsClient::with_fallback(
                vec![DnsEndpoint::parse(&main.address.to_string()).unwrap()],
                DnsFallback {
                    endpoints: vec![DnsEndpoint::parse(&backup.address.to_string()).unwrap()],
                    lazy: false,
                    filter: Arc::new(FallbackFilter::new(&options(), None).unwrap()),
                },
                budget.clone(),
            )
            .unwrap(),
        );
        let task_owner = owner.clone();
        let caller = tokio::spawn(async move {
            task_owner
                .exchange(request("owned.test.", RecordType::A))
                .await
        });
        main.wait(1).await;
        backup.wait(1).await;
        assert_eq!(budget.available_work(), 14);
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_eq!(
            budget.available_work(),
            14,
            "caller cancellation must not release actual network attempts"
        );
        owner.shutdown().await;
        assert_eq!(budget.available_work(), 16);
        assert_eq!(
            owner
                .exchange(request("closed.test.", RecordType::A))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
    })
    .await;
}

#[tokio::test]
async fn fallback_runtime_shutdown_joins_main_backup_and_both_explicit_roles() {
    bounded(async {
        let main = Peer::start(Reply::Silent).await;
        let backup = Peer::start(Reply::Silent).await;
        let proxy = Peer::start(Reply::Silent).await;
        let direct = Peer::start(Reply::Silent).await;
        let mut config = configured(main.address, backup.address);
        config.fallback_lazy_query = false;
        config.proxy_server_nameserver = vec![proxy.address.to_string()];
        config.direct_nameserver = vec![direct.address.to_string()];
        let runtime =
            DnsRuntime::from_config_with_geoip(&config, &Profile::default(), Path::new("."), None)
                .unwrap();
        let answering = runtime.clone();
        let answer =
            tokio::spawn(
                async move { answering.answer(request("main.test.", RecordType::A)).await },
            );
        let resolver = runtime.proxy_resolver.clone();
        let proxy_query = tokio::spawn(async move { resolver.lookup_ip("proxy.test").await });
        let resolver = runtime.direct_resolver.clone();
        let direct_query = tokio::spawn(async move { resolver.lookup_ip("direct.test").await });
        main.wait(1).await;
        backup.wait(1).await;
        proxy.wait(1).await;
        direct.wait(1).await;
        runtime.shutdown().await;
        assert!(answer.await.unwrap().is_err());
        assert!(proxy_query.await.unwrap().is_err());
        assert!(direct_query.await.unwrap().is_err());
        assert_eq!(
            runtime
                .answer(request("closed.test.", RecordType::A))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        for resolver in [
            runtime.route_resolver(),
            runtime.proxy_resolver(),
            runtime.direct_resolver(),
        ] {
            assert_eq!(
                resolver.lookup_ip("closed.test").await.unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        }
        assert_eq!(
            (main.hits(), backup.hits(), proxy.hits(), direct.hits()),
            (1, 1, 1, 1)
        );
    })
    .await;
}
