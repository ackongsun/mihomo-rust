use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use mihomo_config::{Dns, Profile};
use mihomo_geodata::geosite::GeoSiteCatalog;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::policy::{PinnedPolicyRuleSets, PolicyRuleSets};
use crate::{DnsRuntime, DnsRuntimeResources, FakeIpPool};

const REAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 91);
const WAIT: Duration = Duration::from_secs(10);

struct Version {
    generation: u64,
    matches: BTreeMap<String, Vec<String>>,
}

fn version(generation: u64, entries: &[(&str, &[&str])]) -> Arc<Version> {
    Arc::new(Version {
        generation,
        matches: entries
            .iter()
            .map(|(name, hosts)| {
                (
                    (*name).into(),
                    hosts.iter().map(|host| (*host).into()).collect(),
                )
            })
            .collect(),
    })
}

struct State {
    current: Mutex<Arc<Version>>,
    replace_on_match: Mutex<Option<Arc<Version>>>,
    ready: AtomicBool,
    pins: AtomicUsize,
    live: AtomicUsize,
    initial: Mutex<Vec<bool>>,
}

struct Backend {
    names: BTreeSet<String>,
    validated: Mutex<BTreeSet<String>>,
    state: Arc<State>,
}

impl Backend {
    fn new(entries: &[(&str, &[&str])]) -> Arc<Self> {
        Arc::new(Self {
            names: entries.iter().map(|(name, _)| (*name).into()).collect(),
            validated: Mutex::new(BTreeSet::new()),
            state: Arc::new(State {
                current: Mutex::new(version(1, entries)),
                replace_on_match: Mutex::new(None),
                ready: AtomicBool::new(true),
                pins: AtomicUsize::new(0),
                live: AtomicUsize::new(0),
                initial: Mutex::new(Vec::new()),
            }),
        })
    }

    fn publish(&self, next: Arc<Version>) {
        *self.state.current.lock().unwrap() = next;
    }

    fn pins(&self) -> usize {
        self.state.pins.load(Ordering::Relaxed)
    }
}

impl PolicyRuleSets for Backend {
    fn generation(&self) -> u64 {
        self.state.current.lock().unwrap().generation
    }

    fn validate(&self, names: &[String]) -> io::Result<()> {
        self.validated.lock().unwrap().extend(names.iter().cloned());
        if names.iter().any(|name| !self.names.contains(name)) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "synthetic DNS rule-set is missing",
            ));
        }
        Ok(())
    }

    fn pin(&self, domain: &str, initial: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        self.state.pins.fetch_add(1, Ordering::Relaxed);
        self.state.initial.lock().unwrap().push(initial);
        if !self.state.ready.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "synthetic DNS rule sets are not ready",
            ));
        }
        self.state.live.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(Pinned {
            state: self.state.clone(),
            version: self.state.current.lock().unwrap().clone(),
            domain: domain.to_owned(),
        }))
    }
}

struct Pinned {
    state: Arc<State>,
    version: Arc<Version>,
    domain: String,
}

impl PinnedPolicyRuleSets for Pinned {
    fn generation(&self) -> u64 {
        self.version.generation
    }

    fn matches(&self, names: &[String]) -> bool {
        if let Some(next) = self.state.replace_on_match.lock().unwrap().take() {
            *self.state.current.lock().unwrap() = next;
        }
        names.iter().any(|name| {
            self.version.matches.get(name).is_some_and(|hosts| {
                hosts
                    .iter()
                    .any(|host| host.eq_ignore_ascii_case(&self.domain))
            })
        })
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        self.state.live.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Peer {
    address: SocketAddr,
    hits: Arc<AtomicUsize>,
    held_leases: Arc<AtomicUsize>,
    task: JoinHandle<io::Result<()>>,
}

impl Peer {
    async fn start(state: Arc<State>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let observed = hits.clone();
        let held_leases = Arc::new(AtomicUsize::new(0));
        let held = held_leases.clone();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 4096];
            loop {
                let (length, source) = socket.recv_from(&mut bytes).await?;
                let request = Message::from_vec(&bytes[..length]).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "synthetic DNS request invalid")
                })?;
                observed.fetch_add(1, Ordering::Relaxed);
                held.fetch_add(state.live.load(Ordering::Relaxed), Ordering::Relaxed);
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.metadata.recursion_available = true;
                if request.queries[0].query_type() == RecordType::A {
                    response.add_answer(Record::from_rdata(
                        request.queries[0].name().clone(),
                        60,
                        RData::A(REAL.into()),
                    ));
                }
                let bytes = response.to_vec().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "synthetic DNS response invalid")
                })?;
                socket.send_to(&bytes, source).await?;
            }
        });
        Self {
            address,
            hits,
            held_leases,
            task,
        }
    }

    fn options(&self, filters: &[&str], whitelist: bool) -> Dns {
        Dns {
            enable: true,
            ipv6: true,
            enhanced_mode: Some("fake-ip".into()),
            nameserver: vec![self.address.to_string()],
            use_hosts: false,
            use_system_hosts: false,
            fake_ip_filter: filters.iter().map(|filter| (*filter).into()).collect(),
            fake_ip_filter_mode: if whitelist { "whitelist" } else { "blacklist" }.into(),
            ..Dns::default()
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn profile() -> Profile {
    Profile {
        store_fake_ip: false,
        ..Profile::default()
    }
}

fn resources(backend: Arc<Backend>) -> DnsRuntimeResources {
    DnsRuntimeResources {
        rule_sets: Some(backend),
        ..Default::default()
    }
}

fn query(host: &str, kind: RecordType) -> Message {
    let mut request = Message::query();
    request.metadata.id = 0x1234;
    request.add_query(Query::query(Name::from_ascii(host).unwrap(), kind));
    request
}

async fn answer(runtime: &DnsRuntime, host: &str, kind: RecordType) -> io::Result<Message> {
    tokio::time::timeout(WAIT, runtime.answer(query(host, kind)))
        .await
        .expect("synthetic DNS rule-set deadline")
}

fn address(response: &Message) -> Ipv4Addr {
    let RData::A(address) = &response.answers[0].data else {
        panic!("synthetic A answer expected")
    };
    address.0
}

fn catalog() -> Arc<GeoSiteCatalog> {
    fn field(tag: u8, bytes: &[u8]) -> Vec<u8> {
        assert!(bytes.len() < 128);
        let mut result = vec![tag, bytes.len() as u8];
        result.extend(bytes);
        result
    }
    let mut site = field(10, b"fixture");
    let mut domain = vec![8, 3];
    domain.extend(field(18, b"geosite.test"));
    site.extend(field(18, &domain));
    Arc::new(GeoSiteCatalog::from_bytes(&field(10, &site), &["fixture".into()]).unwrap())
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-dns-fake-rules-{}-{}",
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

#[tokio::test]
async fn ordinary_geosite_and_literal_rule_set_names_form_one_or_before_black_white_inversion() {
    let backend = Backend::new(&[
        ("Case", &["case.test"]),
        ("case", &["wrong-case.test"]),
        ("!literal@tag", &["literal.test"]),
        ("分类", &["unicode.test"]),
    ]);
    let peer = Peer::start(backend.state.clone()).await;
    for whitelist in [false, true] {
        let options = peer.options(
            &[
                "ordinary.test",
                "geosite:fixture",
                "RuLe-SeT:Case,!literal@tag,分类:ignored,not-ref",
            ],
            whitelist,
        );
        let runtime = DnsRuntime::from_config_with_resources(
            &options,
            &profile(),
            Path::new("."),
            DnsRuntimeResources {
                geosite: Some(catalog()),
                ..resources(backend.clone())
            },
        )
        .unwrap();
        for (host, matched) in [
            ("ordinary.test.", true),
            ("geosite.test.", true),
            ("case.test.", true),
            ("literal.test.", true),
            ("unicode.test.", true),
            ("wrong-case.test.", false),
            ("miss.test.", false),
        ] {
            let ip = address(&answer(&runtime, host, RecordType::A).await.unwrap());
            assert_eq!(
                runtime.pool().unwrap().contains_range(IpAddr::V4(ip)),
                matched == whitelist,
                "{host}/{whitelist}"
            );
            if matched != whitelist {
                assert_eq!(ip, REAL);
            }
        }
        runtime.shutdown().await;
    }
    assert_eq!(
        *backend.validated.lock().unwrap(),
        BTreeSet::from(["Case".into(), "!literal@tag".into(), "分类".into()])
    );
    assert!(backend
        .state
        .initial
        .lock()
        .unwrap()
        .iter()
        .all(|initial| !initial));
    assert_eq!(backend.state.live.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn every_active_binding_is_validated_before_pool_or_persistence_even_after_a_static_match() {
    let backend = Backend::new(&[("known", &[])]);
    let peer = Peer::start(backend.state.clone()).await;
    let directory = Directory::new();
    let pool = Arc::new(FakeIpPool::new("198.18.0.0/24".parse().unwrap()).unwrap());
    let existing = pool.allocate("existing.test").unwrap();
    let cache = directory.0.join("fake-ip-cache");
    pool.flush(&cache).unwrap();
    let before = std::fs::read(&cache).unwrap();
    let generation = pool.generation();
    for (filters, supplied) in [
        (vec!["+.test", "rule-set:known"], false),
        (vec!["+.test", "rule-set:missing"], true),
        (vec!["+.test", "rule-set:known", "geosite:fixture"], true),
    ] {
        let mut options = peer.options(&filters, false);
        options.fake_ip_range = Some("198.18.0.1/24".into());
        let result = DnsRuntime::from_config_with_resources(
            &options,
            &Profile::default(),
            &directory.0,
            DnsRuntimeResources {
                rule_sets: supplied.then(|| backend.clone() as Arc<dyn PolicyRuleSets>),
                inherited_fake_ip_pool: Some(pool.clone()),
                ..Default::default()
            },
        );
        assert!(
            result.is_err(),
            "missing filter bindings must not be hidden by ordinary matches"
        );
        assert_eq!(pool.generation(), generation);
        assert!(pool.exists(IpAddr::V4(existing)));
        assert_eq!(std::fs::read(&cache).unwrap(), before);
    }
    assert!(backend.validated.lock().unwrap().contains("missing"));
    assert_eq!(backend.pins(), 0);
    assert_eq!(peer.hits(), 0);
}

#[tokio::test]
async fn all_rule_sets_use_one_serving_pin_and_drop_it_before_real_dns_work() {
    let backend = Backend::new(&[("first", &[]), ("second", &["selected.test"])]);
    *backend.state.replace_on_match.lock().unwrap() =
        Some(version(2, &[("first", &[]), ("second", &[])]));
    let peer = Peer::start(backend.state.clone()).await;
    let runtime = DnsRuntime::from_config_with_resources(
        &peer.options(&["rule-set:first", "rule-set:second"], false),
        &profile(),
        Path::new("."),
        resources(backend.clone()),
    )
    .unwrap();
    assert_eq!(
        address(
            &answer(&runtime, "selected.test.", RecordType::A)
                .await
                .unwrap()
        ),
        REAL
    );
    assert_eq!(
        backend.pins(),
        1,
        "one answer must not mix provider publications"
    );
    assert_eq!(backend.generation(), 2);
    assert_eq!(backend.state.live.load(Ordering::Relaxed), 0);
    assert_eq!(
        peer.held_leases.load(Ordering::Relaxed),
        0,
        "provider lease must end before awaiting upstream DNS"
    );
    assert_eq!(*backend.state.initial.lock().unwrap(), [false]);
    runtime.shutdown().await;
}

#[tokio::test]
async fn provider_updates_change_filtering_without_stale_decisions_or_discarding_old_reverse_mappings(
) {
    let backend = Backend::new(&[("dynamic", &["dynamic.test"])]);
    let peer = Peer::start(backend.state.clone()).await;
    let options = peer.options(&["rule-set:dynamic"], false);
    let old = DnsRuntime::from_config_with_resources(
        &options,
        &profile(),
        Path::new("."),
        resources(backend.clone()),
    )
    .unwrap();
    assert_eq!(
        address(&answer(&old, "dynamic.test.", RecordType::A).await.unwrap()),
        REAL
    );
    assert_eq!(peer.hits(), 1);
    backend.publish(version(2, &[("dynamic", &[])]));
    let fake = address(&answer(&old, "dynamic.test.", RecordType::A).await.unwrap());
    assert!(old.pool().unwrap().contains_range(IpAddr::V4(fake)));
    assert_eq!(
        peer.hits(),
        1,
        "new filter must precede an existing real DNS cache hit"
    );
    backend.publish(version(3, &[("dynamic", &["dynamic.test"])]));
    assert_eq!(
        address(&answer(&old, "dynamic.test.", RecordType::A).await.unwrap()),
        REAL
    );
    assert_eq!(
        peer.hits(),
        1,
        "filter changes need not evict valid real upstream answers"
    );
    assert_eq!(
        old.pool().unwrap().reverse(IpAddr::V4(fake)).as_deref(),
        Some("dynamic.test")
    );

    let replacement = Backend::new(&[("dynamic", &[])]);
    let new_options = peer.options(&["rule-set:dynamic"], true);
    let new = DnsRuntime::from_config_with_resources(
        &new_options,
        &profile(),
        Path::new("."),
        DnsRuntimeResources {
            inherited_fake_ip_pool: old.pool().cloned(),
            ..resources(replacement.clone())
        },
    )
    .unwrap();
    assert!(Arc::ptr_eq(old.pool().unwrap(), new.pool().unwrap()));
    assert_eq!(
        address(&answer(&new, "dynamic.test.", RecordType::A).await.unwrap()),
        REAL
    );
    assert_eq!(
        peer.hits(),
        2,
        "a replacement runtime must own its real-answer cache"
    );
    replacement.publish(version(2, &[("dynamic", &["dynamic.test"])]));
    assert_eq!(
        address(&answer(&new, "dynamic.test.", RecordType::A).await.unwrap()),
        fake
    );
    assert_eq!(
        address(&answer(&old, "dynamic.test.", RecordType::A).await.unwrap()),
        REAL
    );
    assert_eq!(
        old.pool().unwrap().reverse(IpAddr::V4(fake)).as_deref(),
        Some("dynamic.test")
    );
    new.shutdown().await;
    old.shutdown().await;
}

#[tokio::test]
async fn ordinary_geosite_hosts_and_other_query_types_do_not_require_a_serving_rule_set() {
    let backend = Backend::new(&[("pending", &[])]);
    backend.state.ready.store(false, Ordering::Release);
    let peer = Peer::start(backend.state.clone()).await;
    let mut options = peer.options(
        &["ordinary.test", "geosite:fixture", "rule-set:pending"],
        false,
    );
    options.use_hosts = true;
    let runtime = DnsRuntime::from_config_with_resources(
        &options,
        &profile(),
        Path::new("."),
        DnsRuntimeResources {
            geosite: Some(catalog()),
            ..resources(backend.clone())
        },
    )
    .unwrap();
    for host in ["ordinary.test.", "geosite.test."] {
        assert_eq!(
            address(&answer(&runtime, host, RecordType::A).await.unwrap()),
            REAL
        );
    }
    assert_eq!(
        address(&answer(&runtime, "localhost.", RecordType::A).await.unwrap()),
        Ipv4Addr::LOCALHOST
    );
    for kind in [RecordType::TXT, RecordType::PTR] {
        assert!(answer(&runtime, "needs-rule.test.", kind)
            .await
            .unwrap()
            .answers
            .is_empty());
    }
    assert_eq!(
        backend.pins(),
        0,
        "nonfiltering paths must not consult provider readiness"
    );
    let before = runtime.pool().unwrap().generation();
    let hits = peer.hits();
    for kind in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::HTTPS,
        RecordType::SVCB,
    ] {
        assert_eq!(
            answer(&runtime, "needs-rule.test.", kind)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
    }
    assert_eq!(runtime.pool().unwrap().generation(), before);
    assert_eq!(
        peer.hits(),
        hits,
        "unready filters must neither allocate nor issue real DNS"
    );
    assert_eq!(backend.pins(), 4);
    assert!(backend
        .state
        .initial
        .lock()
        .unwrap()
        .iter()
        .all(|initial| !initial));
    runtime.shutdown().await;
}

#[tokio::test]
async fn inactive_fake_ip_metadata_does_not_bind_rule_set_or_geosite_resources() {
    let backend = Backend::new(&[]);
    let peer = Peer::start(backend.state.clone()).await;
    for (enabled, mode) in [(false, "fake-ip"), (true, "normal"), (true, "redir-host")] {
        let mut options = peer.options(&["rule-set:missing", "geosite:fixture"], false);
        options.enable = enabled;
        options.enhanced_mode = Some(mode.into());
        let runtime = DnsRuntime::from_config(&options, &profile(), Path::new(".")).unwrap();
        assert!(runtime.pool().is_none());
        runtime.shutdown().await;
    }
    assert_eq!(backend.pins(), 0);
    assert_eq!(peer.hits(), 0);
}

#[tokio::test]
async fn inactive_rule_set_references_keep_syntax_limits_without_active_binding_limits() {
    let backend = Backend::new(&[]);
    let peer = Peer::start(backend.state.clone()).await;
    let references = (0..65)
        .map(|index| format!("rule-set:inactive-{index}"))
        .collect::<Vec<_>>();
    for mode in ["normal", "redir-host"] {
        let mut options = peer.options(&[], false);
        options.enhanced_mode = Some(mode.into());
        options.fake_ip_filter = references.clone();
        DnsRuntime::validate(&options).unwrap();
        let runtime = DnsRuntime::from_config(&options, &profile(), Path::new(".")).unwrap();
        assert!(runtime.pool().is_none());
        assert_eq!(
            address(
                &answer(&runtime, &format!("{mode}.inactive.test."), RecordType::A)
                    .await
                    .unwrap()
            ),
            REAL
        );
        runtime.shutdown().await;

        for malformed in [
            "rule-set:".to_owned(),
            "rule-set:first,,second".to_owned(),
            "rule-set:bad\nkey".to_owned(),
            format!("rule-set:{}", "x".repeat(245)),
        ] {
            options.fake_ip_filter = vec![malformed];
            assert_eq!(
                DnsRuntime::validate(&options).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert!(DnsRuntime::from_config(&options, &profile(), Path::new(".")).is_err());
        }
    }
    let mut active = peer.options(&[], false);
    active.fake_ip_filter = references;
    assert!(DnsRuntime::from_config_with_resources(
        &active,
        &profile(),
        Path::new("."),
        resources(backend.clone())
    )
    .is_err());
    assert!(backend.validated.lock().unwrap().is_empty());
    assert_eq!(backend.pins(), 0);
    assert_eq!(peer.hits(), 2);
}
