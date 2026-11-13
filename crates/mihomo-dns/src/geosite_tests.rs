use std::io;
use std::path::Path;
use std::sync::Arc;

use mihomo_config::{Dns, DnsFallbackFilter, NameserverPolicy, Profile};
use mihomo_geodata::geosite::GeoSiteCatalog;
use mihomo_transport::dns_exchange::{DnsEndpoint, DnsFallbackFilter as _, DnsPolicy};

use crate::fallback::FallbackFilter;
use crate::policy::CompiledPolicy;
use crate::{DnsRuntime, DnsRuntimeResources};

fn field(tag: u8, value: &[u8]) -> Vec<u8> {
    assert!(value.len() < 128);
    let mut bytes = vec![tag, value.len() as u8];
    bytes.extend(value);
    bytes
}

fn catalog() -> Arc<GeoSiteCatalog> {
    let mut bytes = Vec::new();
    for (category, host) in [("fixture", "matched.test"), ("other", "other.test")] {
        let mut site = field(10, category.as_bytes());
        let mut domain = vec![8, 3]; // Domain.Full
        domain.extend(field(18, host.as_bytes()));
        site.extend(field(18, &domain));
        bytes.extend(field(10, &site));
    }
    Arc::new(GeoSiteCatalog::from_bytes(&bytes, &["fixture".into(), "other".into()]).unwrap())
}

fn policy(entries: &[(&str, &str)]) -> NameserverPolicy {
    NameserverPolicy(
        entries
            .iter()
            .map(|(key, server)| ((*key).into(), vec![(*server).into()]))
            .collect(),
    )
}

fn assert_server(compiled: &CompiledPolicy, host: &str, expected: &str) {
    assert_eq!(
        compiled.select(host).unwrap().unwrap().as_ref(),
        &[DnsEndpoint::parse(expected).unwrap()]
    );
}

#[test]
fn geosite_blocks_split_domain_trie_precedence_and_comma_selectors_are_or() {
    let before = policy(&[
        ("+.test", "127.0.0.1"),
        ("geosite:fixture", "127.0.0.2"),
        ("matched.test", "127.0.0.3"),
    ]);
    let compiled = CompiledPolicy::new_with_geosite(&before, None, Some(catalog())).unwrap();
    assert_server(&compiled, "matched.test", "127.0.0.1");
    let after = policy(&[
        ("unrelated.test", "127.0.0.1"),
        ("geosite:other,fixture", "127.0.0.2"),
        ("matched.test", "127.0.0.3"),
    ]);
    let compiled = CompiledPolicy::new_with_geosite(&after, None, Some(catalog())).unwrap();
    assert_server(&compiled, "matched.test", "127.0.0.2");
    assert!(compiled.select("absent.test").unwrap().is_none());
}

#[test]
fn pure_policy_compile_is_allowed_but_missing_query_resources_are_errors() {
    let source = policy(&[("geosite:fixture", "127.0.0.1")]);
    let compiled = CompiledPolicy::new(&source, None).unwrap();
    assert_eq!(
        compiled.select("matched.test").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert!(CompiledPolicy::new_with_geosite(&source, None, None).is_err());
    assert!(CompiledPolicy::new_with_geosite(
        &policy(&[("geosite:missing", "127.0.0.1")]),
        None,
        Some(catalog())
    )
    .is_err());
}

fn config() -> Dns {
    Dns {
        enable: true,
        nameserver: vec!["127.0.0.1:1053".into()],
        use_hosts: false,
        use_system_hosts: false,
        ..Dns::default()
    }
}

#[tokio::test]
async fn runtime_requires_active_resources_but_disabled_and_inactive_metadata_stays_lazy() {
    let mut options = config();
    options.nameserver_policy = policy(&[("geosite:fixture", "127.0.0.2:1053")]);
    DnsRuntime::validate(&options).unwrap();
    assert!(DnsRuntime::from_config(&options, &Profile::default(), Path::new(".")).is_err());
    let runtime = DnsRuntime::from_config_with_resources(
        &options,
        &Profile::default(),
        Path::new("."),
        DnsRuntimeResources {
            geosite: Some(catalog()),
            ..Default::default()
        },
    )
    .unwrap();
    runtime.shutdown().await;
    options.enable = false;
    let runtime = DnsRuntime::from_config(&options, &Profile::default(), Path::new(".")).unwrap();
    runtime.shutdown().await;
    options = config();
    options.fallback_filter.geosite = vec!["invalid@@selector".into()];
    let runtime = DnsRuntime::from_config(&options, &Profile::default(), Path::new(".")).unwrap();
    runtime.shutdown().await;
    options.fallback = vec!["127.0.0.2:1053".into()];
    options.fallback_filter = DnsFallbackFilter {
        geoip: false,
        geosite: vec!["fixture".into()],
        ..Default::default()
    };
    assert!(DnsRuntime::from_config(&options, &Profile::default(), Path::new(".")).is_err());
}

#[test]
fn fallback_geosite_matches_domain_without_rejecting_answer_ips() {
    let options = DnsFallbackFilter {
        geoip: false,
        geosite: vec!["fixture".into()],
        ..Default::default()
    };
    assert!(FallbackFilter::new(&options, None).is_err());
    let filter = FallbackFilter::new_with_geosite(&options, None, Some(catalog())).unwrap();
    assert!(filter.matches_domain("matched.test"));
    assert!(!filter.matches_domain("absent.test"));
    assert!(!filter.matches_domain(""));
    assert!(!filter
        .rejects_main_ip("192.0.2.1".parse().unwrap())
        .unwrap());
}

struct Peer {
    address: std::net::SocketAddr,
    ip: std::net::Ipv4Addr,
    hits: Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Peer {
    async fn start(last: u8) -> Self {
        use hickory_resolver::proto::op::Message;
        use hickory_resolver::proto::rr::{RData, Record, RecordType};
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let ip = std::net::Ipv4Addr::new(192, 0, 2, last);
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = hits.clone();
        let task = tokio::spawn(async move {
            let mut bytes = vec![0; 4096];
            loop {
                let (length, sender) = socket.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..length]).unwrap();
                observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                if request.queries[0].query_type() == RecordType::A {
                    response.add_answer(Record::from_rdata(
                        request.queries[0].name().clone(),
                        60,
                        RData::A(ip.into()),
                    ));
                }
                socket
                    .send_to(&response.to_vec().unwrap(), sender)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            ip,
            hits,
            task,
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn runtime_geosite_policies_select_main_proxy_and_direct_follow_roles() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let main = Peer::start(1).await;
        let selected = Peer::start(2).await;
        let proxy = Peer::start(3).await;
        let proxy_selected = Peer::start(4).await;
        let direct = Peer::start(5).await;
        for follows in [false, true] {
            let mut options = config();
            options.nameserver = vec![main.address.to_string()];
            options.proxy_server_nameserver = vec![proxy.address.to_string()];
            options.direct_nameserver = vec![direct.address.to_string()];
            options.direct_nameserver_follow_policy = follows;
            options.nameserver_policy =
                policy(&[("geosite:fixture", &selected.address.to_string())]);
            options.proxy_server_nameserver_policy =
                policy(&[("geosite:fixture", &proxy_selected.address.to_string())]);
            let runtime = DnsRuntime::from_config_with_resources(
                &options,
                &Profile::default(),
                Path::new("."),
                DnsRuntimeResources {
                    geosite: Some(catalog()),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(
                runtime
                    .route_resolver()
                    .lookup_ip("matched.test")
                    .await
                    .unwrap(),
                vec![std::net::IpAddr::V4(selected.ip)]
            );
            assert_eq!(
                runtime
                    .proxy_resolver()
                    .lookup_ip("matched.test")
                    .await
                    .unwrap(),
                vec![std::net::IpAddr::V4(proxy_selected.ip)]
            );
            assert_eq!(
                runtime
                    .direct_resolver()
                    .lookup_ip("matched.test")
                    .await
                    .unwrap(),
                vec![std::net::IpAddr::V4(if follows {
                    selected.ip
                } else {
                    direct.ip
                })]
            );
            assert_eq!(
                runtime
                    .route_resolver()
                    .lookup_ip("ordinary.test")
                    .await
                    .unwrap(),
                vec![std::net::IpAddr::V4(main.ip)]
            );
            runtime.shutdown().await;
        }
        assert_eq!(proxy.hits(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fallback_geosite_forces_backup_without_querying_main_even_for_acceptable_ips() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let main = Peer::start(1).await;
        let backup = Peer::start(2).await;
        let mut options = config();
        options.nameserver = vec![main.address.to_string()];
        options.fallback = vec![backup.address.to_string()];
        options.fallback_lazy_query = true;
        options.fallback_filter = DnsFallbackFilter {
            geoip: false,
            geosite: vec!["fixture".into()],
            ..Default::default()
        };
        let runtime = DnsRuntime::from_config_with_resources(
            &options,
            &Profile::default(),
            Path::new("."),
            DnsRuntimeResources {
                geosite: Some(catalog()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            runtime
                .route_resolver()
                .lookup_ip("matched.test")
                .await
                .unwrap(),
            vec![std::net::IpAddr::V4(backup.ip)]
        );
        assert_eq!(main.hits(), 0);
        assert_eq!(backup.hits(), 1);
        assert_eq!(
            runtime
                .route_resolver()
                .lookup_ip("ordinary.test")
                .await
                .unwrap(),
            vec![std::net::IpAddr::V4(main.ip)]
        );
        assert_eq!(backup.hits(), 1);
        runtime.shutdown().await;
    })
    .await
    .unwrap();
}

struct RuleSets;
struct Pinned;
impl crate::policy::PolicyRuleSets for RuleSets {
    fn validate(&self, _: &[String]) -> io::Result<()> {
        Ok(())
    }
    fn pin(&self, _: &str, _: bool) -> io::Result<Box<dyn crate::policy::PinnedPolicyRuleSets>> {
        Ok(Box::new(Pinned))
    }
}
impl crate::policy::PinnedPolicyRuleSets for Pinned {
    fn matches(&self, names: &[String]) -> bool {
        names.iter().any(|name| name == "match")
    }
}

#[test]
fn geosite_and_rule_set_blocks_preserve_interleaved_order() {
    for (entries, expected) in [
        (
            vec![
                ("rule-set:match", "127.0.0.1"),
                ("geosite:fixture", "127.0.0.2"),
            ],
            "127.0.0.1",
        ),
        (
            vec![
                ("rule-set:miss", "127.0.0.1"),
                ("geosite:fixture", "127.0.0.2"),
                ("rule-set:match", "127.0.0.3"),
            ],
            "127.0.0.2",
        ),
        (
            vec![
                ("geosite:other", "127.0.0.1"),
                ("rule-set:match", "127.0.0.2"),
                ("geosite:fixture", "127.0.0.3"),
            ],
            "127.0.0.2",
        ),
    ] {
        let compiled = CompiledPolicy::new_with_geosite(
            &policy(&entries),
            Some(Arc::new(RuleSets)),
            Some(catalog()),
        )
        .unwrap();
        assert_server(&compiled, "matched.test", expected);
        assert_server(&compiled.for_initial(), "matched.test", expected);
    }
}

fn fake_config(peer: &Peer, mode: &str) -> Dns {
    Dns {
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_filter_mode: mode.into(),
        fake_ip_filter: vec!["GeOsItE:fixture:ignored".into()],
        nameserver: vec![peer.address.to_string()],
        ipv6: true,
        ..config()
    }
}

fn question(
    host: &str,
    kind: hickory_resolver::proto::rr::RecordType,
) -> hickory_resolver::proto::op::Message {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::Name,
    };
    let mut request = Message::query();
    // Wire-decoded DNS names are absolute; mirror the service entrance so the
    // echoed upstream question has the same FQDN identity as the request.
    let name = Name::from_ascii(format!("{}.", host.trim_end_matches('.'))).unwrap();
    request.add_query(Query::query(name, kind));
    request
}

fn ipv4(answer: &hickory_resolver::proto::op::Message) -> std::net::Ipv4Addr {
    match &answer.answers[0].data {
        hickory_resolver::proto::rr::RData::A(value) => value.0,
        _ => panic!("expected A answer"),
    }
}

#[tokio::test]
async fn fake_ip_geosite_filters_gate_each_query_type_before_upstream_and_preserve_hosts() {
    use hickory_resolver::proto::rr::RecordType;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for mode in ["blacklist", "whitelist"] {
            let peer = Peer::start(41).await;
            let mut options = fake_config(&peer, mode);
            options.use_hosts = true;
            let runtime = DnsRuntime::from_config_with_resources(
                &options,
                &Profile::default(),
                Path::new("."),
                DnsRuntimeResources {
                    geosite: Some(catalog()),
                    ..Default::default()
                },
            )
            .unwrap();
            for host in ["matched.test", "outside.test"] {
                let fake = (host == "matched.test") == (mode == "whitelist");
                for kind in [
                    RecordType::A,
                    RecordType::AAAA,
                    RecordType::TXT,
                    RecordType::HTTPS,
                    RecordType::SVCB,
                    RecordType::PTR,
                ] {
                    let before = peer.hits();
                    let answer = runtime.answer(question(host, kind)).await.unwrap();
                    let upstream = !fake || matches!(kind, RecordType::TXT | RecordType::PTR);
                    assert_eq!(
                        peer.hits() - before,
                        usize::from(upstream),
                        "{mode}/{host}/{kind}"
                    );
                    if kind == RecordType::A {
                        if fake {
                            assert!(options.fake_ip_network().unwrap().contains(&ipv4(&answer)));
                            assert_eq!(answer.answers[0].ttl, options.fake_ip_ttl);
                        } else {
                            assert_eq!(ipv4(&answer), peer.ip);
                        }
                    } else {
                        assert!(answer.answers.is_empty());
                    }
                }
            }
            let before = peer.hits();
            assert_eq!(
                ipv4(
                    &runtime
                        .answer(question("localhost", RecordType::A))
                        .await
                        .unwrap()
                ),
                std::net::Ipv4Addr::LOCALHOST
            );
            assert_eq!(peer.hits(), before);
            // Internal address resolution must never inherit client-facing synthesis.
            assert_eq!(
                runtime
                    .route_resolver()
                    .lookup_ip("internal.test")
                    .await
                    .unwrap(),
                [std::net::IpAddr::V4(peer.ip)]
            );
            runtime.shutdown().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fake_ip_geosite_active_binding_is_required_but_other_modes_need_no_catalog_or_directory() {
    let peer = Peer::start(41).await;
    let mut options = fake_config(&peer, "blacklist");
    DnsRuntime::validate(&options).unwrap();
    assert!(DnsRuntime::from_config(&options, &Profile::default(), Path::new(".")).is_err());
    for mode in ["normal", "redir-host"] {
        options.enhanced_mode = Some(mode.into());
        let runtime = DnsRuntime::from_config(
            &options,
            &Profile::default(),
            Path::new("missing-synthetic-geosite-directory"),
        )
        .unwrap();
        runtime.shutdown().await;
    }
    options.enable = false;
    options.enhanced_mode = Some("fake-ip".into());
    let runtime = DnsRuntime::from_config(
        &options,
        &Profile::default(),
        Path::new("missing-synthetic-geosite-directory"),
    )
    .unwrap();
    runtime.shutdown().await;
    assert_eq!(peer.hits(), 0);
}

#[tokio::test]
async fn fake_ip_geosite_reloads_keep_reverse_mappings_but_not_filters_or_real_answer_caches() {
    use hickory_resolver::proto::rr::RecordType;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let peer = Peer::start(41).await;
        let mut options = fake_config(&peer, "blacklist");
        options.fake_ip_filter = vec!["geosite:other".into()];
        let old = DnsRuntime::from_config_with_resources(
            &options,
            &Profile::default(),
            Path::new("."),
            DnsRuntimeResources {
                geosite: Some(catalog()),
                ..Default::default()
            },
        )
        .unwrap();
        let retained = ipv4(
            &old.answer(question("matched.test", RecordType::A))
                .await
                .unwrap(),
        );
        assert_eq!(
            ipv4(
                &old.answer(question("other.test", RecordType::A))
                    .await
                    .unwrap()
            ),
            peer.ip
        );
        options.fake_ip_filter = vec!["geosite:fixture".into()];
        let next = DnsRuntime::from_config_with_resources(
            &options,
            &Profile::default(),
            Path::new("."),
            DnsRuntimeResources {
                geosite: Some(catalog()),
                inherited_fake_ip_pool: old.pool().cloned(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(Arc::ptr_eq(old.pool().unwrap(), next.pool().unwrap()));
        assert_eq!(
            next.pool().unwrap().reverse(retained.into()).as_deref(),
            Some("matched.test")
        );
        assert_eq!(
            ipv4(
                &next
                    .answer(question("matched.test", RecordType::A))
                    .await
                    .unwrap()
            ),
            peer.ip
        );
        assert_eq!(
            ipv4(
                &old.answer(question("matched.test", RecordType::A))
                    .await
                    .unwrap()
            ),
            retained
        );
        let before = peer.hits();
        let new_fake = ipv4(
            &next
                .answer(question("other.test", RecordType::A))
                .await
                .unwrap(),
        );
        assert_ne!(new_fake, peer.ip);
        assert_ne!(new_fake, retained);
        assert_eq!(peer.hits(), before);
        assert_eq!(
            next.pool().unwrap().reverse(retained.into()).as_deref(),
            Some("matched.test")
        );
        // A later filter change reuses the original allocation, without deleting it.
        options.fake_ip_filter = vec!["geosite:other".into()];
        let later = DnsRuntime::from_config_with_resources(
            &options,
            &Profile::default(),
            Path::new("."),
            DnsRuntimeResources {
                geosite: Some(catalog()),
                inherited_fake_ip_pool: next.pool().cloned(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            ipv4(
                &later
                    .answer(question("matched.test", RecordType::A))
                    .await
                    .unwrap()
            ),
            retained
        );
        later.shutdown().await;
        next.shutdown().await;
        old.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_fake_ip_geosite_binding_cannot_flush_inherited_unsaved_mappings() {
    use hickory_resolver::proto::rr::RecordType;
    use std::sync::atomic::{AtomicU64, Ordering};
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = Directory(std::env::temp_dir().join(format!(
        "mihomo-fakeip-geosite-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let peer = Peer::start(41).await;
    let mut options = fake_config(&peer, "blacklist");
    options.fake_ip_filter.clear();
    let profile = Profile {
        store_fake_ip: true,
        ..Default::default()
    };
    let old = DnsRuntime::from_config(&options, &profile, &directory.0).unwrap();
    let retained = ipv4(
        &old.answer(question("retained.test", RecordType::A))
            .await
            .unwrap(),
    );
    let pool = old.pool().unwrap();
    let generation = pool.generation();
    let cache = directory.0.join("fake-ip-cache");
    let saved = std::fs::read(&cache).unwrap();
    options.fake_ip_filter = vec!["geosite:fixture".into()];
    assert!(DnsRuntime::from_config_with_resources(
        &options,
        &profile,
        &directory.0,
        DnsRuntimeResources {
            inherited_fake_ip_pool: Some(pool.clone()),
            ..Default::default()
        }
    )
    .is_err());
    assert_eq!(pool.generation(), generation);
    assert!(pool.is_dirty());
    assert_eq!(
        pool.reverse(retained.into()).as_deref(),
        Some("retained.test")
    );
    assert_eq!(std::fs::read(&cache).unwrap(), saved);
    assert_eq!(peer.hits(), 0);
    old.shutdown().await;
}
