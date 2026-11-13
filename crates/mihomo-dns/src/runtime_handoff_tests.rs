use super::*;
use hickory_resolver::proto::rr::Name;
use std::collections::HashSet;
use std::fs;
use std::sync::atomic::AtomicU64;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-dns-handoff-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn cache(&self) -> PathBuf {
        self.0.join("fake-ip-cache")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config() -> Dns {
    Dns {
        enable: true,
        use_hosts: false,
        use_system_hosts: false,
        nameserver: vec!["127.0.0.1:9".into()],
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_range: Some("198.18.0.0/24".into()),
        ..Dns::default()
    }
}

fn profile(persist: bool) -> Profile {
    Profile {
        store_fake_ip: persist,
        ..Profile::default()
    }
}

fn runtime(directory: &Directory, persist: bool, epoch: ResourceEpoch) -> Arc<DnsRuntime> {
    DnsRuntime::from_config_with_resources(
        &config(),
        &profile(persist),
        &directory.0,
        DnsRuntimeResources {
            resource_epoch: Some(epoch),
            ..Default::default()
        },
    )
    .unwrap()
}

fn candidate(
    directory: &Directory,
    current: &DnsRuntime,
    config: &Dns,
    persist: bool,
    epoch: ResourceEpoch,
) -> io::Result<Arc<DnsRuntime>> {
    DnsRuntime::from_config_with_resources(
        config,
        &profile(persist),
        &directory.0,
        DnsRuntimeResources {
            inherited_fake_ip_pool: current.pool().cloned(),
            resource_epoch: Some(epoch),
            defer_persistence: true,
            ..Default::default()
        },
    )
}

fn request(host: &str) -> Message {
    let mut message = Message::query();
    message.add_query(Query::query(Name::from_ascii(host).unwrap(), RecordType::A));
    message
}

fn address(answer: &Message) -> Ipv4Addr {
    match &answer.answers[0].data {
        RData::A(address) => address.0,
        _ => panic!("expected a synthetic A answer"),
    }
}

#[tokio::test]
async fn candidate_inherits_unsaved_mappings_without_changing_pool_or_persistence() {
    let directory = Directory::new();
    let epoch = ResourceEpoch::active();
    let current = runtime(&directory, false, epoch.clone());
    let retained = address(&current.answer(request("unsaved.test")).await.unwrap());
    let pool = current.pool().unwrap();
    let generation = pool.generation();
    let next = candidate(&directory, &current, &config(), false, epoch.candidate()).unwrap();

    assert!(Arc::ptr_eq(pool, next.pool().unwrap()));
    assert_eq!(pool.generation(), generation);
    assert!(pool.is_dirty());
    assert_eq!(
        next.pool().unwrap().reverse(retained.into()).as_deref(),
        Some("unsaved.test")
    );
    assert_eq!(
        address(&next.answer(request("UNSAVED.test.")).await.unwrap()),
        retained
    );
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
    next.shutdown().await;
    current.shutdown().await;
}

#[tokio::test]
async fn allocations_after_preparation_share_one_cursor_and_both_reverse_indices() {
    let directory = Directory::new();
    let epoch = ResourceEpoch::active();
    let current = runtime(&directory, false, epoch.clone());
    let next = candidate(&directory, &current, &config(), false, epoch.candidate()).unwrap();
    let late = address(&current.answer(request("late-old.test")).await.unwrap());
    let fresh = address(&next.answer(request("fresh-new.test")).await.unwrap());

    assert_ne!(late, fresh);
    assert_eq!(
        address(&next.answer(request("late-old.test")).await.unwrap()),
        late
    );
    assert_eq!(
        address(&current.answer(request("fresh-new.test")).await.unwrap()),
        fresh
    );
    for runtime in [&current, &next] {
        assert_eq!(
            runtime.pool().unwrap().reverse(late.into()).as_deref(),
            Some("late-old.test")
        );
        assert_eq!(
            runtime.pool().unwrap().reverse(fresh.into()).as_deref(),
            Some("fresh-new.test")
        );
    }
    next.shutdown().await;
    current.shutdown().await;
}

#[tokio::test]
async fn concurrent_generations_never_allocate_one_address_to_different_domains() {
    let directory = Directory::new();
    let epoch = ResourceEpoch::active();
    let current = runtime(&directory, false, epoch.clone());
    let next = candidate(&directory, &current, &config(), false, epoch.candidate()).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut workers = Vec::new();
    for worker in 0..8 {
        let pool = if worker % 2 == 0 {
            current.pool()
        } else {
            next.pool()
        }
        .unwrap()
        .clone();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            (0..16)
                .map(|index| {
                    let name = format!("worker-{worker}-{index}.test");
                    let address = pool.allocate(&name).unwrap();
                    (name, address)
                })
                .collect::<Vec<_>>()
        }));
    }
    let entries = workers
        .into_iter()
        .flat_map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 128);
    assert_eq!(
        entries
            .iter()
            .map(|(_, ip)| ip)
            .collect::<HashSet<_>>()
            .len(),
        128
    );
    for (name, address) in entries {
        for runtime in [&current, &next] {
            assert_eq!(
                runtime.pool().unwrap().reverse(address.into()).as_deref(),
                Some(name.as_str())
            );
            assert_eq!(runtime.pool().unwrap().allocate(&name).unwrap(), address);
        }
    }
    next.shutdown().await;
    current.shutdown().await;
}

#[tokio::test]
async fn filter_and_ttl_changes_leave_inherited_reverse_mappings_intact() {
    let directory = Directory::new();
    let epoch = ResourceEpoch::active();
    let current = runtime(&directory, false, epoch.clone());
    let retained = address(&current.answer(request("now-filtered.test")).await.unwrap());
    let mut options = config();
    options.fake_ip_range = Some("198.18.0.128/24".into());
    options.fake_ip_ttl = 37;
    options.fake_ip_filter = vec!["now-filtered.test".into()];
    let next = candidate(&directory, &current, &options, false, epoch.candidate()).unwrap();

    assert!(Arc::ptr_eq(current.pool().unwrap(), next.pool().unwrap()));
    assert!(!next.filter.should_fake("now-filtered.test").unwrap());
    assert!(current.filter.should_fake("now-filtered.test").unwrap());
    assert_eq!(
        next.pool().unwrap().reverse(retained.into()).as_deref(),
        Some("now-filtered.test")
    );
    let reply = next
        .answer(request("new-filter-policy.test"))
        .await
        .unwrap();
    assert_eq!(reply.answers[0].ttl, 37);
    assert_eq!(
        next.pool().unwrap().range(),
        config().fake_ip_network().unwrap()
    );
    next.shutdown().await;
    current.shutdown().await;
}

#[tokio::test]
async fn incompatible_range_mode_or_disabled_dns_rejects_inheritance_without_mutation() {
    let directory = Directory::new();
    let epoch = ResourceEpoch::active();
    let current = runtime(&directory, true, epoch.clone());
    let retained = address(&current.answer(request("retained.test")).await.unwrap());
    let generation = current.pool().unwrap().generation();
    let before = fs::read(directory.cache()).unwrap();
    let mut cases = Vec::new();
    let mut options = config();
    options.fake_ip_range = Some("198.19.0.0/24".into());
    cases.push(options);
    let mut options = config();
    options.enhanced_mode = Some("redir-host".into());
    cases.push(options);
    let mut options = config();
    options.enable = false;
    cases.push(options);
    for options in cases {
        let error = match candidate(&directory, &current, &options, true, epoch.candidate()) {
            Ok(_) => panic!("incompatible Fake-IP state was accepted"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(current.pool().unwrap().generation(), generation);
        assert!(current.pool().unwrap().exists(retained.into()));
        assert_eq!(fs::read(directory.cache()).unwrap(), before);
    }
    current.shutdown().await;
}

#[tokio::test]
async fn inherited_live_state_overrides_stale_disk_and_only_new_epoch_can_flush() {
    let directory = Directory::new();
    let epoch = ResourceEpoch::active();
    let current = runtime(&directory, true, epoch.clone());
    let stale_disk = fs::read(directory.cache()).unwrap();
    let retained = address(&current.answer(request("never-saved.test")).await.unwrap());
    let next_epoch = epoch.candidate();
    let next = candidate(&directory, &current, &config(), true, next_epoch.clone()).unwrap();
    assert!(next.pool().unwrap().exists(retained.into()));
    assert_eq!(fs::read(directory.cache()).unwrap(), stale_disk);
    assert_eq!(
        next.flush_final().await.unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    next_epoch
        .publish_after(|| Ok::<_, ()>(()))
        .unwrap()
        .unwrap();
    next.flush_final().await.unwrap();
    assert!(!next.pool().unwrap().is_dirty());
    let saved = fs::read(directory.cache()).unwrap();
    let restored =
        FakeIpPool::load(config().fake_ip_network().unwrap(), directory.cache()).unwrap();
    assert!(restored.exists(retained.into()));
    let late = address(
        &current
            .answer(request("old-query-after-publication.test"))
            .await
            .unwrap(),
    );
    assert!(next.pool().unwrap().exists(late.into()));
    assert_eq!(
        current.flush_final().await.unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(fs::read(directory.cache()).unwrap(), saved);
    assert!(next.pool().unwrap().is_dirty());
    next.flush_final().await.unwrap();
    let restored =
        FakeIpPool::load(config().fake_ip_network().unwrap(), directory.cache()).unwrap();
    assert!(restored.exists(retained.into()) && restored.exists(late.into()));
    current.shutdown().await;
    next.shutdown().await;
}

#[tokio::test]
async fn shutting_down_one_generation_keeps_shared_mapping_and_other_runtime_live() {
    let directory = Directory::new();
    let epoch = ResourceEpoch::active();
    let current = runtime(&directory, false, epoch.clone());
    let retained = address(&current.answer(request("retained.test")).await.unwrap());
    let next = candidate(&directory, &current, &config(), false, epoch.candidate()).unwrap();
    next.shutdown().await;
    assert_eq!(
        next.answer(request("closed.test"))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(
        address(&current.answer(request("retained.test")).await.unwrap()),
        retained
    );
    let replacement = candidate(&directory, &current, &config(), false, epoch.candidate()).unwrap();
    current.shutdown().await;
    assert_eq!(
        address(&replacement.answer(request("retained.test")).await.unwrap()),
        retained
    );
    assert!(replacement.pool().unwrap().exists(retained.into()));
    replacement.shutdown().await;
}
