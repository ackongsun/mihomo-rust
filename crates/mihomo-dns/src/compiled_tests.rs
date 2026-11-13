use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use mihomo_common::ResourceEpoch;
use mihomo_config::{Dns, DnsFallbackFilter, NameserverPolicy, Profile};
use mihomo_geodata::geosite::GeoSiteCatalog;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::policy::{PinnedPolicyRuleSets, PolicyRuleSets};
use crate::{CompiledDns, DnsRuntime, DnsRuntimeResources, FakeIpPool};

const REAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 81);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-dns-compiled-{}-{}",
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

fn profile(persistent: bool) -> Profile {
    Profile {
        store_fake_ip: persistent,
        ..Profile::default()
    }
}

fn options(endpoint: impl Into<String>, fake: bool) -> Dns {
    Dns {
        enable: true,
        nameserver: vec![endpoint.into()],
        enhanced_mode: Some(if fake { "fake-ip" } else { "normal" }.into()),
        use_hosts: false,
        use_system_hosts: false,
        ipv6: false,
        cache_max_size: 8,
        ..Dns::default()
    }
}

fn policy(key: &str, endpoint: &str) -> NameserverPolicy {
    NameserverPolicy(vec![(key.into(), vec![endpoint.into()])])
}

fn query(host: &str) -> Message {
    let mut message = Message::query();
    message.metadata.id = 0x4411;
    message.add_query(Query::query(Name::from_ascii(host).unwrap(), RecordType::A));
    message
}

fn address(message: Message) -> Ipv4Addr {
    assert_eq!(message.answers.len(), 1);
    let RData::A(value) = &message.answers[0].data else {
        panic!("synthetic A answer expected")
    };
    value.0
}

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("compiled DNS fixture deadline")
}

struct Peer {
    address: SocketAddr,
    queries: Arc<Mutex<BTreeMap<String, usize>>>,
    stopped: watch::Sender<bool>,
    task: Option<JoinHandle<io::Result<()>>>,
}

impl Peer {
    async fn start(marker: Ipv4Addr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(BTreeMap::<String, usize>::new()));
        let observed = queries.clone();
        let (stopped, mut stop) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut bytes = vec![0; 4096];
            loop {
                let (length, peer) = tokio::select! {
                    biased;
                    _ = stop.changed() => return Ok(()),
                    packet = socket.recv_from(&mut bytes) => packet?,
                };
                let request = Message::from_vec(&bytes[..length]).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "synthetic DNS request invalid")
                })?;
                if request.queries.len() != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "synthetic DNS question count invalid",
                    ));
                }
                let question = &request.queries[0];
                {
                    let mut queries = observed.lock().unwrap();
                    if queries.len() == 128 && !queries.contains_key(&question.name().to_ascii()) {
                        return Err(io::Error::other("synthetic DNS ledger exceeds its bound"));
                    }
                    *queries.entry(question.name().to_ascii()).or_default() += 1;
                }
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.metadata.recursion_available = true;
                if question.query_type() == RecordType::A {
                    response.add_answer(Record::from_rdata(
                        question.name().clone(),
                        60,
                        RData::A(marker.into()),
                    ));
                }
                let bytes = response.to_vec().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "synthetic DNS response invalid")
                })?;
                socket.send_to(&bytes, peer).await?;
            }
        });
        Self {
            address,
            queries,
            stopped,
            task: Some(task),
        }
    }

    fn endpoint(&self) -> String {
        self.address.to_string()
    }

    fn count(&self, host: &str) -> usize {
        self.queries.lock().unwrap().get(host).copied().unwrap_or(0)
    }

    async fn finish(mut self) {
        self.stopped.send_replace(true);
        self.task.take().unwrap().await.unwrap().unwrap();
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stopped.send_replace(true);
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

struct Backend {
    names: BTreeSet<String>,
    matched: AtomicBool,
    validated: Mutex<BTreeSet<String>>,
    pins: AtomicUsize,
    generations: AtomicUsize,
}

impl Backend {
    fn new(names: &[&str], matched: bool) -> Arc<Self> {
        Arc::new(Self {
            names: names.iter().map(|name| (*name).into()).collect(),
            matched: AtomicBool::new(matched),
            validated: Mutex::new(BTreeSet::new()),
            pins: AtomicUsize::new(0),
            generations: AtomicUsize::new(0),
        })
    }
}

impl PolicyRuleSets for Backend {
    fn generation(&self) -> u64 {
        self.generations.fetch_add(1, Ordering::Relaxed);
        u64::from(self.matched.load(Ordering::Relaxed))
    }

    fn validate(&self, names: &[String]) -> io::Result<()> {
        self.validated.lock().unwrap().extend(names.iter().cloned());
        if names.iter().any(|name| !self.names.contains(name)) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "synthetic compiled DNS rule set missing",
            ));
        }
        Ok(())
    }

    fn pin(&self, _domain: &str, _initial: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        self.pins.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(Pinned(self.matched.load(Ordering::Relaxed))))
    }
}

struct Pinned(bool);

impl PinnedPolicyRuleSets for Pinned {
    fn matches(&self, _names: &[String]) -> bool {
        self.0
    }
}

fn resources(backend: Arc<Backend>) -> DnsRuntimeResources {
    DnsRuntimeResources {
        rule_sets: Some(backend),
        ..Default::default()
    }
}

fn catalog() -> Arc<GeoSiteCatalog> {
    fn field(tag: u8, bytes: &[u8]) -> Vec<u8> {
        assert!(bytes.len() < 128);
        let mut value = vec![tag, bytes.len() as u8];
        value.extend(bytes);
        value
    }
    let mut site = field(10, b"fixture");
    let mut domain = vec![8, 3];
    domain.extend(field(18, b"selected.compiled.test"));
    site.extend(field(18, &domain));
    Arc::new(GeoSiteCatalog::from_bytes(&field(10, &site), &["fixture".into()]).unwrap())
}

#[test]
fn compilation_needs_no_runtime_or_bound_trust_geodata_provider_or_network() {
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = tcp.local_addr().unwrap();
    tcp.set_nonblocking(true).unwrap();
    let udp = std::net::UdpSocket::bind(endpoint).unwrap();
    udp.set_nonblocking(true).unwrap();
    let mut config = options(format!("tls://{endpoint}"), true);
    config.use_hosts = true;
    config.use_system_hosts = true;
    config.fake_ip_filter = vec!["geosite:fixture".into(), "rule-set:filter".into()];
    config.nameserver_policy = policy("geosite:fixture", &endpoint.to_string());
    config.proxy_server_nameserver = vec![endpoint.to_string()];
    config.proxy_server_nameserver_policy = policy("rule-set:proxy", &endpoint.to_string());
    config.fallback = vec![endpoint.to_string()];
    config.fallback_filter = DnsFallbackFilter {
        geoip: true,
        geoip_code: "CN".into(),
        geosite: vec!["fixture".into()],
        ..Default::default()
    };

    // No catalog, backend, directory, trust source or Tokio context is supplied.
    let plan = CompiledDns::compile(&config).unwrap();
    drop(config);
    assert_eq!(tcp.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        udp.recv_from(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(plan);
}

#[test]
fn reference_validation_covers_all_roles_without_pinning_runtime_generations() {
    let mut config = options("127.0.0.1:9", true);
    config.fake_ip_filter = vec!["rule-set:filter".into()];
    config.nameserver_policy = policy("rule-set:main", "127.0.0.1:9");
    config.proxy_server_nameserver = vec!["127.0.0.1:9".into()];
    config.proxy_server_nameserver_policy = policy("rule-set:proxy", "127.0.0.1:9");
    let plan = CompiledDns::compile(&config).unwrap();
    let backend = Backend::new(&["filter", "main", "proxy"], false);
    plan.validate_rule_sets(backend.as_ref()).unwrap();
    assert_eq!(
        *backend.validated.lock().unwrap(),
        BTreeSet::from([
            "filter".to_string(),
            "main".to_string(),
            "proxy".to_string()
        ])
    );
    assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
    assert_eq!(backend.generations.load(Ordering::Relaxed), 0);
    for names in [["filter", "main"], ["filter", "proxy"], ["main", "proxy"]] {
        let missing = Backend::new(&names, false);
        assert_eq!(
            plan.validate_rule_sets(missing.as_ref())
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(missing.pins.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn every_active_resource_binding_fails_before_existing_fake_ip_cache_is_read_or_changed() {
    for role in [
        "fake-geosite",
        "fake-rules",
        "main-geosite",
        "main-rules",
        "proxy-geosite",
        "proxy-rules",
        "fallback-geosite",
        "fallback-geoip",
    ] {
        let directory = Directory::new();
        let cache = directory.0.join("fake-ip-cache");
        let saved = b"malformed-cache-must-not-be-read-before-resource-validation";
        std::fs::write(&cache, saved).unwrap();
        let mut config = options("127.0.0.1:9", true);
        match role {
            "fake-geosite" => {
                config.fake_ip_filter = vec!["+.test".into(), "geosite:fixture".into()]
            }
            "fake-rules" => {
                config.fake_ip_filter = vec!["+.test".into(), "rule-set:missing".into()]
            }
            "main-geosite" => config.nameserver_policy = policy("geosite:fixture", "127.0.0.1:9"),
            "main-rules" => config.nameserver_policy = policy("rule-set:missing", "127.0.0.1:9"),
            "proxy-geosite" | "proxy-rules" => {
                config.proxy_server_nameserver = vec!["127.0.0.1:9".into()];
                config.proxy_server_nameserver_policy = policy(
                    if role == "proxy-geosite" {
                        "geosite:fixture"
                    } else {
                        "rule-set:missing"
                    },
                    "127.0.0.1:9",
                );
            }
            "fallback-geosite" | "fallback-geoip" => {
                config.fallback = vec!["127.0.0.1:10".into()];
                config.fallback_filter = DnsFallbackFilter {
                    geoip: role == "fallback-geoip",
                    geoip_code: "CN".into(),
                    geosite: if role == "fallback-geosite" {
                        vec!["fixture".into()]
                    } else {
                        vec![]
                    },
                    ..Default::default()
                };
            }
            _ => unreachable!(),
        }
        let plan = CompiledDns::compile(&config).unwrap();
        let error = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(true),
            &directory.0,
            resources(Backend::new(&[], false)),
        )
        .err()
        .expect("missing active binding must fail");
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{role}");
        assert_eq!(std::fs::read(&cache).unwrap(), saved, "{role}");
        assert_eq!(
            std::fs::read_dir(&directory.0).unwrap().count(),
            1,
            "{role}"
        );
    }
}

#[tokio::test]
async fn a_failed_resource_binding_does_not_poison_a_reusable_plan() {
    let directory = Directory::new();
    let mut config = options("127.0.0.1:9", true);
    config.fake_ip_filter = vec!["geosite:fixture".into(), "rule-set:filter".into()];
    let plan = CompiledDns::compile(&config).unwrap();
    let bad = DnsRuntime::from_compiled_with_resources(
        &plan,
        &profile(true),
        &directory.0,
        DnsRuntimeResources::default(),
    );
    assert!(bad.is_err());
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
    let runtime = DnsRuntime::from_compiled_with_resources(
        &plan,
        &profile(false),
        &directory.0,
        DnsRuntimeResources {
            geosite: Some(catalog()),
            ..resources(Backend::new(&["filter"], false))
        },
    )
    .unwrap();
    assert!(runtime.pool().is_some());
    runtime.shutdown().await;
}

#[tokio::test]
async fn original_config_mutation_cannot_replace_the_plans_endpoints_filter_or_pool_range() {
    bounded(async {
        let first = Peer::start(REAL).await;
        let second = Peer::start(Ipv4Addr::new(192, 0, 2, 82)).await;
        let directory = Directory::new();
        let mut config = options(first.endpoint(), true);
        config.fake_ip_filter = vec!["real.config.compiled.test".into()];
        let plan = CompiledDns::compile(&config).unwrap();
        config.nameserver = vec![second.endpoint()];
        config.fake_ip_filter.clear();
        config.fake_ip_range = Some("198.19.0.1/16".into());
        config.enhanced_mode = Some("normal".into());
        let runtime = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            DnsRuntimeResources::default(),
        )
        .unwrap();
        assert_eq!(
            address(
                runtime
                    .answer(query("real.config.compiled.test."))
                    .await
                    .unwrap()
            ),
            REAL
        );
        let fake = address(
            runtime
                .answer(query("fake.config.compiled.test."))
                .await
                .unwrap(),
        );
        assert!(runtime.pool().unwrap().contains_range(IpAddr::V4(fake)));
        assert_eq!(runtime.pool().unwrap().range().to_string(), "198.18.0.0/16");
        assert_eq!(first.count("real.config.compiled.test."), 1);
        assert_eq!(second.count("real.config.compiled.test."), 0);
        runtime.shutdown().await;
        first.finish().await;
        second.finish().await;
    })
    .await;
}

#[tokio::test]
async fn same_plan_binds_independent_backends_pools_and_shutdown_state() {
    bounded(async {
        let peer = Peer::start(REAL).await;
        let directory = Directory::new();
        let mut config = options(peer.endpoint(), true);
        config.fake_ip_filter = vec!["rule-set:filter".into()];
        let plan = CompiledDns::compile(&config).unwrap();
        let left_backend = Backend::new(&["filter"], false);
        let right_backend = Backend::new(&["filter"], true);
        let left = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            resources(left_backend.clone()),
        )
        .unwrap();
        let right = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            resources(right_backend.clone()),
        )
        .unwrap();
        assert!(!Arc::ptr_eq(left.pool().unwrap(), right.pool().unwrap()));
        let fake = address(left.answer(query("bound.compiled.test.")).await.unwrap());
        assert!(left.pool().unwrap().contains_range(IpAddr::V4(fake)));
        assert_eq!(
            address(right.answer(query("bound.compiled.test.")).await.unwrap()),
            REAL
        );
        left_backend.matched.store(true, Ordering::Relaxed);
        right_backend.matched.store(false, Ordering::Relaxed);
        assert_eq!(
            address(left.answer(query("bound.compiled.test.")).await.unwrap()),
            REAL
        );
        let other_fake = address(right.answer(query("bound.compiled.test.")).await.unwrap());
        assert!(right.pool().unwrap().contains_range(IpAddr::V4(other_fake)));
        let private = left
            .pool()
            .unwrap()
            .allocate("left-only.compiled.test")
            .unwrap();
        assert!(right.pool().unwrap().reverse(private.into()).is_none());
        left.shutdown().await;
        assert!(left.answer(query("closed.compiled.test.")).await.is_err());
        let live = address(
            right
                .answer(query("still-live.compiled.test."))
                .await
                .unwrap(),
        );
        assert!(right.pool().unwrap().contains_range(IpAddr::V4(live)));
        right.shutdown().await;
        peer.finish().await;
    })
    .await;
}

#[tokio::test]
async fn cached_answers_and_main_proxy_direct_roles_are_private_to_each_binding() {
    bounded(async {
        let main = Peer::start(REAL).await;
        let proxy_marker = Ipv4Addr::new(192, 0, 2, 82);
        let direct_marker = Ipv4Addr::new(192, 0, 2, 83);
        let proxy = Peer::start(proxy_marker).await;
        let direct = Peer::start(direct_marker).await;
        let directory = Directory::new();
        let mut config = options(main.endpoint(), false);
        config.proxy_server_nameserver = vec![proxy.endpoint()];
        config.direct_nameserver = vec![direct.endpoint()];
        let plan = CompiledDns::compile(&config).unwrap();
        let left = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            DnsRuntimeResources::default(),
        )
        .unwrap();
        let right = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            DnsRuntimeResources::default(),
        )
        .unwrap();
        for runtime in [&left, &left, &right, &right] {
            assert_eq!(
                address(
                    runtime
                        .answer(query("cached.compiled.test."))
                        .await
                        .unwrap()
                ),
                REAL
            );
        }
        assert_eq!(
            main.count("cached.compiled.test."),
            2,
            "one cache per binding"
        );
        for runtime in [&left, &left, &right, &right] {
            assert_eq!(
                runtime
                    .proxy_resolver()
                    .lookup_ip("cached.compiled.test")
                    .await
                    .unwrap(),
                [IpAddr::V4(proxy_marker)]
            );
            assert_eq!(
                runtime
                    .direct_resolver()
                    .lookup_ip("cached.compiled.test")
                    .await
                    .unwrap(),
                [IpAddr::V4(direct_marker)]
            );
        }
        assert_eq!(
            proxy.count("cached.compiled.test."),
            2,
            "one proxy cache per binding"
        );
        assert_eq!(
            direct.count("cached.compiled.test."),
            2,
            "one direct cache per binding"
        );
        left.shutdown().await;
        assert_eq!(
            address(right.answer(query("live.compiled.test.")).await.unwrap()),
            REAL
        );
        assert_eq!(
            right
                .proxy_resolver()
                .lookup_ip("live.compiled.test")
                .await
                .unwrap(),
            [IpAddr::V4(proxy_marker)]
        );
        assert_eq!(
            right
                .direct_resolver()
                .lookup_ip("live.compiled.test")
                .await
                .unwrap(),
            [IpAddr::V4(direct_marker)]
        );
        assert_eq!(proxy.count("live.compiled.test."), 1);
        assert_eq!(direct.count("live.compiled.test."), 1);
        right.shutdown().await;
        main.finish().await;
        proxy.finish().await;
        direct.finish().await;
    })
    .await;
}

#[tokio::test]
async fn explicit_pool_inheritance_shares_only_the_requested_live_pool() {
    bounded(async {
        let directory = Directory::new();
        let plan = CompiledDns::compile(&options("127.0.0.1:9", true)).unwrap();
        let epoch = ResourceEpoch::active();
        let old = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            DnsRuntimeResources {
                resource_epoch: Some(epoch.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        let retained = old
            .pool()
            .unwrap()
            .allocate("retained.compiled.test")
            .unwrap();
        let next = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            DnsRuntimeResources {
                inherited_fake_ip_pool: old.pool().cloned(),
                resource_epoch: Some(epoch.candidate()),
                defer_persistence: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(Arc::ptr_eq(old.pool().unwrap(), next.pool().unwrap()));
        let late = old.pool().unwrap().allocate("late.compiled.test").unwrap();
        assert_eq!(
            next.pool().unwrap().reverse(late.into()).as_deref(),
            Some("late.compiled.test")
        );
        old.shutdown().await;
        assert_eq!(
            address(next.answer(query("retained.compiled.test.")).await.unwrap()),
            retained
        );
        next.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn inactive_fake_metadata_does_not_bind_rule_sets_or_create_a_pool() {
    let directory = Directory::new();
    for (enabled, mode) in [(false, "fake-ip"), (true, "normal"), (true, "redir-host")] {
        let mut config = options("127.0.0.1:9", false);
        config.enable = enabled;
        config.enhanced_mode = Some(mode.into());
        config.fake_ip_filter = (0..65)
            .map(|index| format!("rule-set:missing{index}"))
            .collect();
        let plan = CompiledDns::compile(&config).unwrap();
        let backend = Backend::new(&[], false);
        plan.validate_rule_sets(backend.as_ref()).unwrap();
        let runtime = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(true),
            &directory.0,
            resources(backend.clone()),
        )
        .unwrap();
        assert!(runtime.pool().is_none(), "{enabled}/{mode}");
        assert!(!runtime.has_persistence(), "{enabled}/{mode}");
        assert!(backend.validated.lock().unwrap().is_empty());
        assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
        runtime.shutdown().await;
    }
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[tokio::test]
async fn disabled_standalone_constructors_keep_inactive_fallback_endpoints_unparsed() {
    let directory = Directory::new();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let mut config = options(peer.local_addr().unwrap().to_string(), false);
    config.enable = false;
    config.fallback = vec!["not/a/valid/dns/endpoint".into()];
    DnsRuntime::validate(&config).unwrap();
    let plan = CompiledDns::compile(&config).unwrap();
    let compiled = DnsRuntime::from_compiled_with_resources(
        &plan,
        &profile(true),
        &directory.0,
        DnsRuntimeResources::default(),
    )
    .unwrap();
    let wrapper = DnsRuntime::from_config(&config, &profile(true), &directory.0).unwrap();
    for runtime in [compiled, wrapper] {
        assert!(runtime.pool().is_none());
        assert!(!runtime.has_persistence());
        runtime.shutdown().await;
    }
    assert_eq!(
        peer.recv_from(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[tokio::test]
async fn disabled_validate_stays_lazy_but_compile_and_constructors_bound_allocated_upstream_roles()
{
    let directory = Directory::new();
    for role in ["main", "proxy", "direct"] {
        let mut config = options("127.0.0.1:9", false);
        config.enable = false;
        let endpoints = (0..9)
            .map(|index| format!("127.0.0.1:{}", 10000 + index))
            .collect();
        match role {
            "main" => config.nameserver = endpoints,
            "proxy" => config.proxy_server_nameserver = endpoints,
            "direct" => config.direct_nameserver = endpoints,
            _ => unreachable!(),
        }
        DnsRuntime::validate(&config).unwrap();
        assert!(CompiledDns::compile(&config).is_err(), "{role}");
        assert!(
            DnsRuntime::from_config(&config, &profile(true), &directory.0).is_err(),
            "{role}"
        );
    }
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[tokio::test]
async fn incompatible_inherited_pool_is_rejected_before_cache_io_without_mutating_it() {
    let directory = Directory::new();
    let cache = directory.0.join("fake-ip-cache");
    let saved = b"bad-cache-must-remain-unread";
    std::fs::write(&cache, saved).unwrap();
    let pool = Arc::new(FakeIpPool::new("198.19.0.0/16".parse().unwrap()).unwrap());
    let retained = pool.allocate("retained.compiled.test").unwrap();
    let generation = pool.generation();
    let plan = CompiledDns::compile(&options("127.0.0.1:9", true)).unwrap();
    let error = DnsRuntime::from_compiled_with_resources(
        &plan,
        &profile(true),
        &directory.0,
        DnsRuntimeResources {
            inherited_fake_ip_pool: Some(pool.clone()),
            ..Default::default()
        },
    )
    .err()
    .expect("incompatible inherited pool must fail");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(pool.generation(), generation);
    assert!(pool.is_dirty());
    assert_eq!(
        pool.reverse(retained.into()).as_deref(),
        Some("retained.compiled.test")
    );
    assert_eq!(std::fs::read(&cache).unwrap(), saved);
}
