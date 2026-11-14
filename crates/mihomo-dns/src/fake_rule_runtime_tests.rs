use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::rdata::TXT;
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use mihomo_common::ResourceEpoch;
use mihomo_config::{Dns, Profile};
use mihomo_geodata::geosite::GeoSiteCatalog;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::policy::{PinnedPolicyRuleSets, PolicyRuleSets};
use crate::{CompiledDns, DnsRuntime, DnsRuntimeResources, FakeIpPool};

const REAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 97);
const REAL6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 97);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-ordered-fake-runtime-{}-{}",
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

fn options(endpoint: impl Into<String>, entries: &[&str]) -> Dns {
    Dns {
        enable: true,
        nameserver: vec![endpoint.into()],
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_filter_mode: "rule".into(),
        fake_ip_filter: entries.iter().map(|entry| (*entry).into()).collect(),
        use_hosts: false,
        use_system_hosts: false,
        ipv6: true,
        cache_max_size: 8,
        ..Dns::default()
    }
}

fn query(host: &str, kind: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.id = 0x5612;
    message.add_query(Query::query(Name::from_ascii(host).unwrap(), kind));
    message
}

async fn answer(runtime: &DnsRuntime, host: &str, kind: RecordType) -> Message {
    runtime.answer(query(host, kind)).await.unwrap()
}

fn address(message: &Message) -> Ipv4Addr {
    assert_eq!(message.answers.len(), 1);
    let RData::A(value) = &message.answers[0].data else {
        panic!("one synthetic A answer expected")
    };
    value.0
}

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("ordered Fake-IP runtime fixture deadline")
}

struct Peer {
    address: SocketAddr,
    queries: Arc<Mutex<BTreeMap<(String, u16), usize>>>,
    stopped: watch::Sender<bool>,
    task: Option<JoinHandle<io::Result<()>>>,
}

impl Peer {
    async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(BTreeMap::<(String, u16), usize>::new()));
        let observed = queries.clone();
        let (stopped, mut stop) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut bytes = vec![0; 4096];
            loop {
                let (length, source) = tokio::select! {
                    biased;
                    _ = stop.changed() => return Ok(()),
                    packet = socket.recv_from(&mut bytes) => packet?,
                };
                let request = Message::from_vec(&bytes[..length]).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "owned DNS request invalid")
                })?;
                if request.queries.len() != 1 {
                    return Err(io::Error::other("owned DNS question count invalid"));
                }
                let question = &request.queries[0];
                let key = (question.name().to_ascii(), u16::from(question.query_type()));
                {
                    let mut queries = observed.lock().unwrap();
                    if queries.len() == 64 && !queries.contains_key(&key) {
                        return Err(io::Error::other("owned DNS ledger capacity exceeded"));
                    }
                    *queries.entry(key).or_default() += 1;
                }
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.metadata.recursion_available = true;
                let data = match question.query_type() {
                    RecordType::A => Some(RData::A(REAL.into())),
                    RecordType::AAAA => Some(RData::AAAA(REAL6.into())),
                    RecordType::TXT => Some(RData::TXT(TXT::new(vec!["owned-rule-marker".into()]))),
                    _ => None,
                };
                if let Some(data) = data {
                    response.add_answer(Record::from_rdata(question.name().clone(), 60, data));
                }
                let bytes = response.to_vec().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "owned DNS response invalid")
                })?;
                socket.send_to(&bytes, source).await?;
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

    fn count(&self, host: &str, kind: RecordType) -> usize {
        self.queries
            .lock()
            .unwrap()
            .get(&(host.into(), u16::from(kind)))
            .copied()
            .unwrap_or(0)
    }

    fn total(&self) -> usize {
        self.queries.lock().unwrap().values().sum()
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
    validated: Mutex<BTreeSet<String>>,
    matched: AtomicBool,
    ready: AtomicBool,
    pins: AtomicUsize,
}

impl Backend {
    fn new(names: &[String], matched: bool) -> Arc<Self> {
        Arc::new(Self {
            names: names.iter().cloned().collect(),
            validated: Mutex::new(BTreeSet::new()),
            matched: AtomicBool::new(matched),
            ready: AtomicBool::new(true),
            pins: AtomicUsize::new(0),
        })
    }
}

impl PolicyRuleSets for Backend {
    fn validate(&self, names: &[String]) -> io::Result<()> {
        self.validated.lock().unwrap().extend(names.iter().cloned());
        if names.iter().any(|name| !self.names.contains(name)) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "owned provider missing",
            ));
        }
        Ok(())
    }

    fn pin(&self, _: &str, _: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        self.pins.fetch_add(1, Ordering::Relaxed);
        if !self.ready.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "owned provider not ready",
            ));
        }
        Ok(Box::new(Pinned(self.matched.load(Ordering::Relaxed))))
    }
}

struct Pinned(bool);

impl PinnedPolicyRuleSets for Pinned {
    fn matches(&self, _: &[String]) -> bool {
        self.0
    }
}

fn resources(backend: Arc<Backend>) -> DnsRuntimeResources {
    DnsRuntimeResources {
        rule_sets: Some(backend),
        ..Default::default()
    }
}

fn catalog(host: &str) -> Arc<GeoSiteCatalog> {
    fn field(tag: u8, body: &[u8]) -> Vec<u8> {
        assert!(body.len() < 128);
        let mut bytes = vec![tag, body.len() as u8];
        bytes.extend(body);
        bytes
    }
    let mut domain = vec![8, 3];
    domain.extend(field(18, host.as_bytes()));
    let mut site = field(10, b"fixture");
    site.extend(field(18, &domain));
    Arc::new(GeoSiteCatalog::from_bytes(&field(10, &site), &["fixture".into()]).unwrap())
}

#[tokio::test]
async fn rule_actions_select_real_and_fake_dns_types_while_txt_and_hosts_keep_their_paths() {
    bounded(async {
        let peer = Peer::start().await;
        let directory = Directory::new();
        let mut config = options(
            peer.endpoint(),
            &["DOMAIN-SUFFIX,real.rule.test,real-ip", "MATCH,fake-ip"],
        );
        config.use_hosts = true;
        let plan = CompiledDns::compile(&config).unwrap();
        let runtime = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            DnsRuntimeResources::default(),
        )
        .unwrap();
        let fake = address(&answer(&runtime, "synthetic.rule.test.", RecordType::A).await);
        let pool = runtime.pool().unwrap();
        assert!(pool.contains_range(fake.into()));
        let generation = pool.generation();
        for kind in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
            let response = answer(&runtime, "synthetic.rule.test.", kind).await;
            assert!(response.answers.is_empty());
            assert_eq!(response.response_code, ResponseCode::NoError);
            assert_eq!(peer.count("synthetic.rule.test.", kind), 0);
        }
        assert_eq!(pool.generation(), generation);
        assert_eq!(peer.count("synthetic.rule.test.", RecordType::A), 0);
        for kind in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::SVCB,
            RecordType::TXT,
        ] {
            let response = answer(&runtime, "selected.real.rule.test.", kind).await;
            assert_eq!(response.response_code, ResponseCode::NoError);
            match kind {
                RecordType::A => assert_eq!(address(&response), REAL),
                RecordType::AAAA => assert!(
                    matches!(&response.answers[0].data, RData::AAAA(value) if value.0 == REAL6)
                ),
                RecordType::TXT => assert!(matches!(&response.answers[0].data, RData::TXT(_))),
                _ => assert!(response.answers.is_empty()),
            }
            assert_eq!(peer.count("selected.real.rule.test.", kind), 1);
        }
        let txt = answer(&runtime, "synthetic.rule.test.", RecordType::TXT).await;
        assert!(matches!(&txt.answers[0].data, RData::TXT(_)));
        assert_eq!(peer.count("synthetic.rule.test.", RecordType::TXT), 1);
        assert_eq!(
            address(&answer(&runtime, "localhost.", RecordType::A).await),
            Ipv4Addr::LOCALHOST
        );
        assert!(answer(&runtime, "localhost.", RecordType::AAAA)
            .await
            .answers
            .is_empty());
        assert_eq!(peer.count("localhost.", RecordType::A), 0);
        assert_eq!(peer.count("localhost.", RecordType::AAAA), 0);
        assert_eq!(peer.total(), 6);
        assert_eq!(pool.generation(), generation);
        runtime.shutdown().await;
        peer.finish().await;
    })
    .await;
}

#[tokio::test]
async fn every_rule_resource_binds_before_bad_cache_io_or_inherited_pool_mutation() {
    for (entry, backend, expected) in [
        ("RULE-SET,p,real-ip", None, io::ErrorKind::InvalidInput),
        (
            "RULE-SET,p,real-ip",
            Some(Backend::new(&[], false)),
            io::ErrorKind::NotFound,
        ),
        ("GEOSITE,fixture,real-ip", None, io::ErrorKind::NotFound),
    ] {
        let directory = Directory::new();
        let cache = directory.0.join("fake-ip-cache");
        let saved = b"malformed-cache-before-rule-resource-bind";
        std::fs::write(&cache, saved).unwrap();
        let plan =
            CompiledDns::compile(&options("127.0.0.1:9", &["MATCH,fake-ip", entry])).unwrap();
        let pool = Arc::new(FakeIpPool::new("198.18.0.0/16".parse().unwrap()).unwrap());
        let old = pool.allocate("retained.rule.test").unwrap();
        for inherit in [false, true] {
            let generation = pool.generation();
            let error = DnsRuntime::from_compiled_with_resources(
                &plan,
                &profile(true),
                &directory.0,
                DnsRuntimeResources {
                    rule_sets: backend
                        .clone()
                        .map(|backend| backend as Arc<dyn PolicyRuleSets>),
                    inherited_fake_ip_pool: inherit.then(|| pool.clone()),
                    ..Default::default()
                },
            )
            .err()
            .expect("unreachable resource must still bind before cache IO");
            assert_eq!(error.kind(), expected, "{entry}/{inherit}");
            assert_eq!(std::fs::read(&cache).unwrap(), saved);
            assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
            assert_eq!(pool.generation(), generation);
            assert!(pool.is_dirty());
            assert_eq!(
                pool.reverse(old.into()).as_deref(),
                Some("retained.rule.test")
            );
        }
    }
}

#[tokio::test]
async fn one_rule_plan_binds_independent_catalogs_backends_caches_and_regex_runtimes() {
    bounded(async {
        let peer = Peer::start().await;
        let directory = Directory::new();
        let plan = CompiledDns::compile(&options(
            peer.endpoint(),
            &[
                "GEOSITE,fixture,real-ip",
                "RULE-SET,p,real-ip",
                "DOMAIN-REGEX,^regex[0-9]*[.]rule[.]test$,real-ip",
                "MATCH,fake-ip",
            ],
        ))
        .unwrap();
        let left_backend = Backend::new(&["p".into()], false);
        let right_backend = Backend::new(&["p".into()], false);
        let left = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            DnsRuntimeResources {
                geosite: Some(catalog("site.rule.test")),
                ..resources(left_backend.clone())
            },
        )
        .unwrap();
        let right = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            DnsRuntimeResources {
                geosite: Some(catalog("other.rule.test")),
                ..resources(right_backend.clone())
            },
        )
        .unwrap();
        assert!(!Arc::ptr_eq(left.pool().unwrap(), right.pool().unwrap()));
        assert_eq!(
            address(&answer(&left, "site.rule.test.", RecordType::A).await),
            REAL
        );
        let right_fake = address(&answer(&right, "site.rule.test.", RecordType::A).await);
        assert!(right.pool().unwrap().contains_range(right_fake.into()));
        assert_eq!(peer.count("site.rule.test.", RecordType::A), 1);
        right_backend.matched.store(true, Ordering::Relaxed);
        let left_fake = address(&answer(&left, "provider.rule.test.", RecordType::A).await);
        assert!(left.pool().unwrap().contains_range(left_fake.into()));
        assert_eq!(
            address(&answer(&right, "provider.rule.test.", RecordType::A).await),
            REAL
        );
        assert_eq!(peer.count("provider.rule.test.", RecordType::A), 1);
        right_backend.matched.store(false, Ordering::Relaxed);
        for runtime in [&left, &left, &right, &right] {
            assert_eq!(
                address(&answer(runtime, "regex.rule.test.", RecordType::A).await),
                REAL
            );
        }
        assert_eq!(peer.count("regex.rule.test.", RecordType::A), 2);
        let (first, second) = tokio::join!(
            left.answer(query("regex3.rule.test.", RecordType::A)),
            right.answer(query("regex4.rule.test.", RecordType::A)),
        );
        assert_eq!(address(&first.unwrap()), REAL);
        assert_eq!(address(&second.unwrap()), REAL);
        assert_eq!(peer.count("regex3.rule.test.", RecordType::A), 1);
        assert_eq!(peer.count("regex4.rule.test.", RecordType::A), 1);
        left.shutdown().await;
        assert_eq!(
            left.answer(query("closed.rule.test.", RecordType::A))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            address(&answer(&right, "regex2.rule.test.", RecordType::A).await),
            REAL
        );
        assert_eq!(peer.count("regex2.rule.test.", RecordType::A), 1);
        right.shutdown().await;
        peer.finish().await;
    })
    .await;
}

#[tokio::test]
async fn compatible_rule_reload_keeps_live_reverse_cursor_cache_and_failed_candidate_state() {
    bounded(async {
        let peer = Peer::start().await;
        let directory = Directory::new();
        let epoch = ResourceEpoch::active();
        let old_plan = CompiledDns::compile(&options(
            peer.endpoint(),
            &[
                "DOMAIN,retained.rule.test,fake-ip",
                "DOMAIN,cached.rule.test,real-ip",
                "MATCH,fake-ip",
            ],
        ))
        .unwrap();
        let old = DnsRuntime::from_compiled_with_resources(
            &old_plan,
            &profile(true),
            &directory.0,
            DnsRuntimeResources {
                resource_epoch: Some(epoch.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        let retained = address(&answer(&old, "retained.rule.test.", RecordType::A).await);
        for _ in 0..2 {
            assert_eq!(
                address(&answer(&old, "cached.rule.test.", RecordType::A).await),
                REAL
            );
        }
        assert_eq!(peer.count("cached.rule.test.", RecordType::A), 1);
        let cache = directory.0.join("fake-ip-cache");
        let pool = old.pool().unwrap();
        pool.flush(&cache).unwrap();
        let saved = std::fs::read(&cache).unwrap();
        let generation = pool.generation();
        let rejected_plan = CompiledDns::compile(&options(
            peer.endpoint(),
            &["MATCH,real-ip", "GEOSITE,fixture,real-ip"],
        ))
        .unwrap();
        let error = DnsRuntime::from_compiled_with_resources(
            &rejected_plan,
            &profile(true),
            &directory.0,
            DnsRuntimeResources {
                inherited_fake_ip_pool: Some(pool.clone()),
                resource_epoch: Some(epoch.candidate()),
                defer_persistence: true,
                ..Default::default()
            },
        )
        .err()
        .expect("missing replacement catalog must fail");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(pool.generation(), generation);
        assert!(!pool.is_dirty());
        assert_eq!(std::fs::read(&cache).unwrap(), saved);
        assert_eq!(
            address(&answer(&old, "cached.rule.test.", RecordType::A).await),
            REAL
        );
        assert_eq!(peer.count("cached.rule.test.", RecordType::A), 1);

        let next_plan = CompiledDns::compile(&options(
            peer.endpoint(),
            &[
                "DOMAIN,retained.rule.test,real-ip",
                "DOMAIN,cached.rule.test,real-ip",
                "MATCH,fake-ip",
            ],
        ))
        .unwrap();
        let next = DnsRuntime::from_compiled_with_resources(
            &next_plan,
            &profile(true),
            &directory.0,
            DnsRuntimeResources {
                inherited_fake_ip_pool: Some(pool.clone()),
                resource_epoch: Some(epoch.candidate()),
                defer_persistence: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(Arc::ptr_eq(pool, next.pool().unwrap()));
        assert_eq!(
            address(&answer(&next, "retained.rule.test.", RecordType::A).await),
            REAL
        );
        assert_eq!(
            address(&answer(&old, "retained.rule.test.", RecordType::A).await),
            retained
        );
        let late =
            address(&answer(&old, "allocated.after.prepare.rule.test.", RecordType::A).await);
        let fresh = address(&answer(&next, "fresh.rule.test.", RecordType::A).await);
        assert_eq!(u32::from(late), u32::from(retained) + 1);
        assert_eq!(u32::from(fresh), u32::from(late) + 1);
        assert_eq!(
            pool.reverse(retained.into()).as_deref(),
            Some("retained.rule.test")
        );
        assert_eq!(
            next.pool().unwrap().reverse(late.into()).as_deref(),
            Some("allocated.after.prepare.rule.test")
        );
        assert_eq!(
            pool.reverse(fresh.into()).as_deref(),
            Some("fresh.rule.test")
        );
        for runtime in [&next, &next, &old] {
            assert_eq!(
                address(&answer(runtime, "cached.rule.test.", RecordType::A).await),
                REAL
            );
        }
        assert_eq!(peer.count("cached.rule.test.", RecordType::A), 2);
        assert_eq!(peer.count("retained.rule.test.", RecordType::A), 1);
        assert_eq!(peer.count("fresh.rule.test.", RecordType::A), 0);
        assert_eq!(std::fs::read(&cache).unwrap(), saved);
        old.shutdown().await;
        assert_eq!(
            address(&answer(&next, "after.retirement.rule.test.", RecordType::A).await),
            Ipv4Addr::from(u32::from(fresh) + 1)
        );
        next.shutdown().await;
        peer.finish().await;
    })
    .await;
}

#[tokio::test]
async fn rule_references_bind_active_sixty_four_but_inactive_sixty_five_stay_unbound() {
    bounded(async {
        let peer = Peer::start().await;
        let directory = Directory::new();
        let names = (0..64).map(|index| format!("p{index}")).collect::<Vec<_>>();
        let mut config = options(peer.endpoint(), &[]);
        config.fake_ip_filter = names
            .iter()
            .map(|name| format!("RULE-SET,{name},real-ip"))
            .collect();
        config.fake_ip_filter.push("MATCH,fake-ip".into());
        let backend = Backend::new(&names, false);
        let plan = CompiledDns::compile(&config).unwrap();
        plan.validate_rule_sets(backend.as_ref()).unwrap();
        let runtime = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            resources(backend.clone()),
        )
        .unwrap();
        assert!(runtime.pool().is_some());
        assert_eq!(backend.validated.lock().unwrap().len(), 64);
        assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
        runtime.shutdown().await;
        config
            .fake_ip_filter
            .insert(0, "RULE-SET,extra,real-ip".into());
        assert!(CompiledDns::compile(&config).is_err());
        for (enabled, mode) in [(true, "normal"), (true, "redir-host"), (false, "fake-ip")] {
            config.enable = enabled;
            config.enhanced_mode = Some(mode.into());
            let backend = Backend::new(&[], false);
            backend.ready.store(false, Ordering::Release);
            let plan = CompiledDns::compile(&config).unwrap();
            plan.validate_rule_sets(backend.as_ref()).unwrap();
            let runtime = DnsRuntime::from_compiled_with_resources(
                &plan,
                &profile(true),
                &directory.0,
                resources(backend.clone()),
            )
            .unwrap();
            assert!(runtime.pool().is_none());
            assert!(!runtime.has_persistence());
            assert!(backend.validated.lock().unwrap().is_empty());
            assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
            if enabled {
                let host = format!("{mode}.inactive.rule.test.");
                assert_eq!(address(&answer(&runtime, &host, RecordType::A).await), REAL);
                assert_eq!(peer.count(&host, RecordType::A), 1);
            }
            runtime.shutdown().await;
            assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
        }
        config.fake_ip_filter.push("MATCH,unknown".into());
        config.enable = true;
        config.enhanced_mode = Some("normal".into());
        assert!(CompiledDns::compile(&config).is_err());
        config.enable = false;
        let plan = CompiledDns::compile(&config).unwrap();
        assert!(plan.fake_ip_range().is_none());
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
        peer.finish().await;
    })
    .await;
}

#[tokio::test]
async fn unready_rule_resources_fail_before_dns_or_allocation_but_not_txt_or_hosts() {
    bounded(async {
        let peer = Peer::start().await;
        let directory = Directory::new();
        let backend = Backend::new(&["p".into()], false);
        backend.ready.store(false, Ordering::Release);
        let mut config = options(peer.endpoint(), &["RULE-SET,p,real-ip", "MATCH,fake-ip"]);
        config.use_hosts = true;
        let plan = CompiledDns::compile(&config).unwrap();
        let runtime = DnsRuntime::from_compiled_with_resources(
            &plan,
            &profile(false),
            &directory.0,
            resources(backend.clone()),
        )
        .unwrap();
        let generation = runtime.pool().unwrap().generation();
        for kind in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::SVCB,
        ] {
            let error = runtime
                .answer(query("unready.rule.test.", kind))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotConnected);
            assert_eq!(runtime.pool().unwrap().generation(), generation);
        }
        assert_eq!(backend.pins.load(Ordering::Relaxed), 4);
        assert_eq!(peer.total(), 0);
        let txt = answer(&runtime, "unready.rule.test.", RecordType::TXT).await;
        assert!(matches!(&txt.answers[0].data, RData::TXT(_)));
        assert_eq!(peer.count("unready.rule.test.", RecordType::TXT), 1);
        assert_eq!(
            address(&answer(&runtime, "localhost.", RecordType::A).await),
            Ipv4Addr::LOCALHOST
        );
        assert_eq!(backend.pins.load(Ordering::Relaxed), 4);
        assert_eq!(runtime.pool().unwrap().generation(), generation);
        assert_eq!(peer.total(), 1);
        runtime.shutdown().await;
        peer.finish().await;
    })
    .await;
}
