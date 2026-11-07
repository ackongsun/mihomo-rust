use super::*;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU64, Ordering};

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "mihomo-fake-ip-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create test directory: {error}"),
            }
        }
    }

    fn cache(&self) -> PathBuf {
        self.0.join("fake-ip.cache")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn range() -> Ipv4Net {
    "198.18.0.1/16".parse().unwrap()
}

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(198, 18, 0, last)
}

// Independent fixture encoding of version 1, including intentionally invalid
// records which the production encoder must never produce.
fn fixture(prefix: Ipv4Net, cursor: Ipv4Addr, entries: &[(Ipv4Addr, &str)]) -> Vec<u8> {
    let mut bytes = b"MHFAKEIP".to_vec();
    bytes.extend_from_slice(&[1, prefix.prefix_len()]);
    bytes.extend_from_slice(&prefix.network().octets());
    bytes.extend_from_slice(&cursor.octets());
    bytes.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for (address, host) in entries {
        bytes.extend_from_slice(&address.octets());
        bytes.extend_from_slice(&(host.len() as u16).to_be_bytes());
        bytes.extend_from_slice(host.as_bytes());
    }
    bytes
}

#[test]
fn allocation_canonicalizes_names_and_reserves_the_entire_configured_range() {
    let pool = FakeIpPool::new(range()).unwrap();
    assert_eq!(pool.allocate("Example.TEST.").unwrap(), ip(4));
    assert_eq!(pool.allocate("EXAMPLE.test").unwrap(), ip(4));
    assert_eq!(&*pool.reverse(ip(4).into()).unwrap(), "example.test");
    for last in 0..=4 {
        assert!(pool.contains_range(ip(last).into()));
        assert_eq!(pool.exists(ip(last).into()), last == 4);
    }
    assert!(pool.contains_range(Ipv4Addr::new(198, 18, 255, 255).into()));
    assert!(!pool.contains_range(Ipv4Addr::LOCALHOST.into()));
    assert!(!pool.contains_range(Ipv6Addr::LOCALHOST.into()));
    assert!(pool.exists(IpAddr::V6(ip(4).to_ipv6_mapped())));
}

#[test]
fn small_range_wraps_in_go_order_and_removes_both_old_mapping_directions() {
    let pool = FakeIpPool::new("198.18.0.1/29".parse().unwrap()).unwrap();
    assert_eq!(pool.allocate("a.test").unwrap(), ip(4));
    assert_eq!(pool.allocate("b.test").unwrap(), ip(5));
    assert_eq!(pool.allocate("c.test").unwrap(), ip(6));
    assert_eq!(pool.allocate("d.test").unwrap(), ip(4));
    assert_eq!(&*pool.reverse(ip(4).into()).unwrap(), "d.test");
    assert_eq!(pool.allocate("a.test").unwrap(), ip(5));
    assert_eq!(&*pool.reverse(ip(5).into()).unwrap(), "a.test");
    for prefix in ["198.18.0.0/30", "255.255.255.255/32"] {
        assert!(FakeIpPool::new(prefix.parse().unwrap()).is_err());
    }
}

#[test]
fn forward_and_reverse_hits_refresh_one_lru_and_capacity_eviction_is_atomic() {
    for reverse in [false, true] {
        let pool = FakeIpPool::new(range()).unwrap();
        for index in 0..1000 {
            pool.allocate(&format!("{index}.test")).unwrap();
        }
        if reverse {
            assert!(pool.reverse(ip(4).into()).is_some());
        } else {
            assert_eq!(pool.allocate("0.test").unwrap(), ip(4));
        }
        // Existence checks deliberately do not refresh the LRU.
        assert!(pool.exists(ip(5).into()));
        let added = pool.allocate("next.test").unwrap();
        assert_eq!(added, Ipv4Addr::new(198, 18, 3, 236));
        assert!(pool.exists(ip(4).into()));
        assert!(!pool.exists(ip(5).into()));
        assert!(pool.exists(added.into()));
        assert_eq!(pool.state().by_host.len(), MAX_ENTRIES);
        assert_eq!(pool.state().by_ip.len(), MAX_ENTRIES);
        // Eviction does not immediately recycle its address.
        assert_ne!(pool.allocate("1.test").unwrap(), ip(5));
    }
}

#[test]
fn invalid_domains_are_rejected_before_pool_state_changes() {
    let pool = FakeIpPool::new(range()).unwrap();
    let generation = pool.generation();
    for host in [
        String::new(),
        "a..test".into(),
        "a.test..".into(),
        "bad\n.test".into(),
        "bad name.test".into(),
        "非.test".into(),
        "x".repeat(64),
        format!(
            "{}.{}.{}.{}",
            "x".repeat(63),
            "x".repeat(63),
            "x".repeat(63),
            "x".repeat(63)
        ),
    ] {
        let error = pool.allocate(&host).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "invalid Fake-IP hostname");
    }
    assert_eq!(pool.generation(), generation);
    assert_eq!(pool.allocate("_service.test").unwrap(), ip(4));
}

#[test]
fn concurrent_allocations_keep_one_bijective_bounded_mapping() {
    let pool = Arc::new(FakeIpPool::new(range()).unwrap());
    let start = Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let pool = pool.clone();
            let start = start.clone();
            std::thread::spawn(move || {
                start.wait();
                for index in 0..1000 {
                    pool.allocate(&format!("{index}.test")).unwrap();
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let state = pool.state();
    assert_eq!(state.by_host.len(), MAX_ENTRIES);
    assert_eq!(state.by_ip.len(), MAX_ENTRIES);
    for (host, address) in state.by_host.iter() {
        assert_eq!(state.by_ip.get(address), Some(host));
    }
}

#[test]
fn persistence_restores_cursor_case_and_lru_without_lifting_capacity() {
    let directory = TestDirectory::new();
    let pool = FakeIpPool::load(range(), directory.cache()).unwrap();
    assert!(pool.is_dirty());
    for index in 0..1000 {
        pool.allocate(&format!("{index}.test")).unwrap();
    }
    pool.reverse(ip(4).into()).unwrap();
    pool.flush(directory.cache()).unwrap();
    assert!(!pool.is_dirty());
    assert!(fs::metadata(directory.cache()).unwrap().len() < MAX_CACHE_BYTES as u64);

    let restored = FakeIpPool::load(range(), directory.cache()).unwrap();
    assert!(restored.is_dirty()); // Startup flush also verifies replacement permission.
    assert_eq!(&*restored.reverse(ip(4).into()).unwrap(), "0.test");
    assert_eq!(
        restored.allocate("NEXT.test").unwrap(),
        Ipv4Addr::new(198, 18, 3, 236)
    );
    assert!(!restored.exists(ip(5).into()));
    assert_eq!(restored.state().by_ip.len(), MAX_ENTRIES);
    restored.flush(directory.cache()).unwrap();
    assert!(!restored.is_dirty());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(directory.cache())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn load_strictly_rejects_corruption_duplicates_ranges_reserved_ips_and_cursor() {
    let directory = TestDirectory::new();
    let valid = fixture(range(), ip(5), &[(ip(5), "b.test"), (ip(4), "a.test")]);
    let mut corrupt = vec![
        Vec::new(),
        b"invalid cache".to_vec(),
        valid[..valid.len() - 1].to_vec(),
        fixture(range(), ip(3), &[(ip(4), "a.test")]),
        fixture(range(), Ipv4Addr::LOCALHOST, &[(ip(4), "a.test")]),
        fixture(range(), ip(5), &[(ip(4), "a.test"), (ip(4), "b.test")]),
        fixture(range(), ip(5), &[(ip(4), "a.test"), (ip(5), "a.test")]),
        fixture(range(), ip(4), &[(ip(4), "A.test")]),
        fixture(range(), ip(4), &[(ip(4), "a.test.")]),
        fixture(range(), ip(4), &[(ip(4), "a\ntest")]),
        fixture(range(), ip(4), &[(ip(1), "a.test")]),
        fixture(
            range(),
            ip(4),
            &[(Ipv4Addr::new(198, 18, 255, 255), "a.test")],
        ),
        fixture(range(), ip(4), &[(Ipv4Addr::LOCALHOST, "a.test")]),
        fixture("198.19.0.0/16".parse().unwrap(), ip(4), &[]),
    ];
    let mut trailing = valid.clone();
    trailing.push(0);
    corrupt.push(trailing);
    let mut oversized_count = valid.clone();
    oversized_count[18..20].copy_from_slice(&1001_u16.to_be_bytes());
    corrupt.push(oversized_count);
    let mut oversized_host = valid.clone();
    oversized_host[24..26].copy_from_slice(&254_u16.to_be_bytes());
    corrupt.push(oversized_host);
    let mut unsupported_version = valid.clone();
    unsupported_version[8] = 2;
    corrupt.push(unsupported_version);
    for bytes in corrupt {
        fs::write(directory.cache(), bytes).unwrap();
        let error = FakeIpPool::load(range(), directory.cache()).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "invalid Fake-IP cache");
    }
    fs::write(directory.cache(), valid).unwrap();
    assert!(FakeIpPool::load(range(), directory.cache()).is_ok());
}

#[test]
fn load_has_a_hard_file_budget_and_never_swallows_io_failures() {
    let directory = TestDirectory::new();
    File::create(directory.cache())
        .unwrap()
        .set_len(MAX_CACHE_BYTES as u64 + 1)
        .unwrap();
    let error = FakeIpPool::load(range(), directory.cache()).err().unwrap();
    assert_eq!(error.to_string(), "invalid Fake-IP cache");
    let error = FakeIpPool::load(range(), &directory.0).err().unwrap();
    assert!(!error.to_string().contains(directory.0.to_str().unwrap()));
    assert_ne!(error.kind(), io::ErrorKind::NotFound);
}

#[test]
fn failed_save_preserves_the_last_cache_and_cleans_up_its_temporary_file() {
    let directory = TestDirectory::new();
    let pool = FakeIpPool::new(range()).unwrap();
    pool.allocate("a.test").unwrap();
    pool.flush(directory.cache()).unwrap();
    let saved = fs::read(directory.cache()).unwrap();
    pool.allocate("b.test").unwrap();
    let error = pool
        .flush(directory.cache().join("impossible"))
        .unwrap_err();
    assert_eq!(error.to_string(), "cannot save Fake-IP cache");
    assert!(pool.is_dirty());
    assert_eq!(fs::read(directory.cache()).unwrap(), saved);
    // This reaches the rename failure path after creating/writing a temp file.
    let occupied = directory.0.join("occupied");
    fs::create_dir(&occupied).unwrap();
    assert!(pool.flush(occupied).is_err());
    assert!(!fs::read_dir(&directory.0).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".mihomo-fake-ip-")
    }));
}

#[test]
fn changes_during_a_save_are_not_cleared_by_an_older_snapshot() {
    let pool = FakeIpPool::new(range()).unwrap();
    let saved_generation = pool.generation();
    pool.allocate("a.test").unwrap();
    pool.mark_saved(saved_generation);
    assert!(pool.is_dirty());
    pool.mark_saved(pool.generation());
    assert!(!pool.is_dirty());
    pool.reverse(ip(4).into()).unwrap();
    assert!(pool.is_dirty());
}
