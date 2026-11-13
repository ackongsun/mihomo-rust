use super::*;
use mihomo_common::ResourceEpoch;
use std::fs;
use std::sync::atomic::AtomicU64;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-dns-resource-epoch-{}-{}",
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
        enhanced_mode: Some("fake-ip".into()),
        fake_ip_range: Some("198.18.0.0/24".into()),
        nameserver: vec!["127.0.0.1:9".into()],
        ..Dns::default()
    }
}

fn profile() -> Profile {
    Profile {
        store_fake_ip: true,
        ..Profile::default()
    }
}

fn resources(epoch: ResourceEpoch, defer_persistence: bool) -> DnsRuntimeResources {
    DnsRuntimeResources {
        resource_epoch: Some(epoch),
        defer_persistence,
        ..Default::default()
    }
}

fn runtime(directory: &Directory, epoch: ResourceEpoch, defer: bool) -> Arc<DnsRuntime> {
    DnsRuntime::from_config_with_resources(
        &config(),
        &profile(),
        &directory.0,
        resources(epoch, defer),
    )
    .unwrap()
}

fn seed(directory: &Directory) -> Ipv4Addr {
    let pool = FakeIpPool::new(config().fake_ip_network().unwrap()).unwrap();
    let address = pool.allocate("retained.test").unwrap();
    pool.flush(directory.cache()).unwrap();
    address
}

fn assert_same_file(path: &Path, bytes: &[u8], metadata: &fs::Metadata) {
    assert_eq!(fs::read(path).unwrap(), bytes);
    let current = fs::metadata(path).unwrap();
    assert_eq!(current.modified().unwrap(), metadata.modified().unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            (current.dev(), current.ino()),
            (metadata.dev(), metadata.ino())
        );
    }
}

fn activate(epoch: &ResourceEpoch) {
    epoch
        .publish_after(|| Ok::<_, io::Error>(()))
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn deferred_candidate_does_not_create_a_cache_and_flushes_after_publication() {
    let directory = Directory::new();
    let current = ResourceEpoch::active();
    let epoch = current.candidate();
    let candidate = runtime(&directory, epoch.clone(), true);
    let address = candidate
        .pool()
        .unwrap()
        .allocate("candidate.test")
        .unwrap();
    assert!(!directory.cache().exists());
    assert_eq!(
        candidate.flush_final().await.unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert!(!directory.cache().exists());
    assert!(candidate.pool().unwrap().is_dirty());
    activate(&epoch);
    candidate.flush_final().await.unwrap();
    assert!(!candidate.pool().unwrap().is_dirty());
    let saved = FakeIpPool::load(config().fake_ip_network().unwrap(), directory.cache()).unwrap();
    assert!(saved.exists(address.into()));
    candidate.shutdown().await;
}

#[tokio::test]
async fn deferred_candidate_reads_existing_mappings_without_replacing_the_cache() {
    let directory = Directory::new();
    let retained = seed(&directory);
    let before = fs::read(directory.cache()).unwrap();
    let metadata = fs::metadata(directory.cache()).unwrap();
    let current = ResourceEpoch::active();
    let candidate = runtime(&directory, current.candidate(), true);
    assert!(candidate.pool().unwrap().exists(retained.into()));
    candidate
        .pool()
        .unwrap()
        .allocate("unpublished.test")
        .unwrap();
    assert_same_file(&directory.cache(), &before, &metadata);
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    candidate.shutdown().await;
}

#[tokio::test]
async fn malformed_cache_rejects_the_candidate_without_rewriting_private_input() {
    let directory = Directory::new();
    fs::write(directory.cache(), b"synthetic-invalid-cache").unwrap();
    let before = fs::read(directory.cache()).unwrap();
    let metadata = fs::metadata(directory.cache()).unwrap();
    let current = ResourceEpoch::active();
    let result = DnsRuntime::from_config_with_resources(
        &config(),
        &profile(),
        &directory.0,
        resources(current.candidate(), true),
    );
    assert!(result.is_err());
    assert_same_file(&directory.cache(), &before, &metadata);
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[tokio::test]
async fn inactive_initial_flush_without_deferral_is_rejected_without_cache_writes() {
    for existing in [false, true] {
        let directory = Directory::new();
        if existing {
            seed(&directory);
        }
        let before = existing.then(|| fs::read(directory.cache()).unwrap());
        let current = ResourceEpoch::active();
        let result = DnsRuntime::from_config_with_resources(
            &config(),
            &profile(),
            &directory.0,
            resources(current.candidate(), false),
        );
        let error = result
            .err()
            .expect("unpublished initialization must not write");
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(fs::read(directory.cache()).ok(), before);
        assert_eq!(
            fs::read_dir(&directory.0).unwrap().count(),
            usize::from(existing)
        );
    }
}

#[tokio::test]
async fn old_final_flush_cannot_overwrite_the_new_epoch_cache_or_clear_dirty_state() {
    let directory = Directory::new();
    let epoch = ResourceEpoch::active();
    let old = runtime(&directory, epoch.clone(), false);
    old.pool().unwrap().allocate("old.test").unwrap();
    old.flush_final().await.unwrap();
    let next = epoch.candidate();
    let candidate = runtime(&directory, next.clone(), true);
    let fresh = candidate.pool().unwrap().allocate("fresh.test").unwrap();
    activate(&next);
    candidate.flush_final().await.unwrap();
    let before = fs::read(directory.cache()).unwrap();
    let metadata = fs::metadata(directory.cache()).unwrap();
    old.pool().unwrap().allocate("late-old.test").unwrap();
    assert_eq!(
        old.flush_final().await.unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert!(old.pool().unwrap().is_dirty());
    assert_same_file(&directory.cache(), &before, &metadata);
    let saved = FakeIpPool::load(config().fake_ip_network().unwrap(), directory.cache()).unwrap();
    assert!(saved.exists(fresh.into()));
    old.shutdown().await;
    candidate.shutdown().await;
}

#[tokio::test]
async fn retired_periodic_writer_rejects_before_touching_the_current_cache() {
    let directory = Directory::new();
    let epoch = ResourceEpoch::active();
    let old = runtime(&directory, epoch.clone(), false);
    let next = epoch.candidate();
    let candidate = runtime(&directory, next.clone(), true);
    candidate.pool().unwrap().allocate("current.test").unwrap();
    activate(&next);
    candidate.flush_final().await.unwrap();
    let before = fs::read(directory.cache()).unwrap();
    let metadata = fs::metadata(directory.cache()).unwrap();
    old.pool().unwrap().allocate("late-periodic.test").unwrap();
    let (_stop, stopped) = watch::channel(false);
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        old.clone().serve_persistence(stopped),
    )
    .await
    .expect("retired writer must finish within its first tick");
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert!(old.pool().unwrap().is_dirty());
    assert_same_file(&directory.cache(), &before, &metadata);
    old.shutdown().await;
    candidate.shutdown().await;
}

#[tokio::test]
async fn disabled_storage_ignores_cache_paths_even_for_a_deferred_inactive_runtime() {
    let directory = Directory::new();
    fs::create_dir(directory.cache()).unwrap();
    let current = ResourceEpoch::active();
    let candidate = DnsRuntime::from_config_with_resources(
        &config(),
        &Profile {
            store_fake_ip: false,
            ..Profile::default()
        },
        &directory.0,
        resources(current.candidate(), true),
    )
    .unwrap();
    assert!(!candidate.has_persistence());
    candidate
        .pool()
        .unwrap()
        .allocate("memory-only.test")
        .unwrap();
    candidate.flush_final().await.unwrap();
    assert!(candidate.pool().unwrap().is_dirty());
    assert!(directory.cache().is_dir());
    candidate.shutdown().await;
}

#[tokio::test]
async fn default_constructor_keeps_startup_preflight_and_independent_flush_behavior() {
    let directory = Directory::new();
    let first = DnsRuntime::from_config(&config(), &profile(), &directory.0).unwrap();
    assert!(directory.cache().is_file());
    assert!(!first.pool().unwrap().is_dirty());
    let first_address = first.pool().unwrap().allocate("first.test").unwrap();
    first.flush_final().await.unwrap();
    let independent = DnsRuntime::from_config(&config(), &profile(), &directory.0).unwrap();
    assert!(independent.pool().unwrap().exists(first_address.into()));
    independent.pool().unwrap().allocate("second.test").unwrap();
    independent.flush_final().await.unwrap();
    first
        .pool()
        .unwrap()
        .allocate("still-independent.test")
        .unwrap();
    first.flush_final().await.unwrap();
    assert!(!first.pool().unwrap().is_dirty());
    first.shutdown().await;
    independent.shutdown().await;
}
