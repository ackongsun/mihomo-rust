use super::*;
use mihomo_config::parse_config_str;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-selected-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn state(enabled: bool) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(&format!("profile: {{store-selected: {enabled}}}\nproxy-groups: [{{name: chosen, type: select, proxies: [DIRECT, REJECT]}}]")).unwrap()).unwrap()
}

#[test]
fn disabled_or_uninitialized_selection_storage_never_accesses_files() {
    let directory = Directory::new();
    let impossible = directory.0.join("not-a-directory");
    fs::write(&impossible, b"synthetic").unwrap();
    let disabled = state(false);
    disabled.initialize_selected(&impossible).unwrap();
    disabled.try_select_group("chosen", "REJECT").unwrap();
    disabled.flush_selected().unwrap();
    assert!(!disabled.selected_dirty());
    let uninitialized = state(true);
    uninitialized.try_select_group("chosen", "REJECT").unwrap();
    uninitialized.flush_selected().unwrap();
    assert!(!uninitialized.selected_dirty());
    assert!(!directory.0.join("selected-cache").exists());
}

#[test]
fn startup_initializes_private_snapshot_and_restart_restores_direct_edges() {
    let directory = Directory::new();
    let snapshot = state(true);
    snapshot.initialize_selected(&directory.0).unwrap();
    assert!(!snapshot.selected_dirty());
    assert!(snapshot.select_group("chosen", "REJECT"));
    snapshot.try_select_group("GLOBAL", "chosen").unwrap();
    assert!(snapshot.selected_dirty());
    snapshot.flush_selected().unwrap();
    assert!(!snapshot.selected_dirty());
    let restored = state(true);
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("REJECT"));
    assert_eq!(restored.proxy_info("GLOBAL").unwrap().now, Some("chosen"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(directory.0.join("selected-cache"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn stale_groups_and_members_are_ignored_without_rejecting_current_configuration() {
    let directory = Directory::new();
    let entries = vec![
        ("removed".into(), "old".into()),
        ("chosen".into(), "removed-member".into()),
        ("GLOBAL".into(), "chosen".into()),
    ];
    fs::write(
        directory.0.join("selected-cache"),
        encode_entries(&entries).unwrap(),
    )
    .unwrap();
    let snapshot = state(true);
    snapshot.initialize_selected(&directory.0).unwrap();
    assert_eq!(snapshot.proxy_info("chosen").unwrap().now, Some("DIRECT"));
    assert_eq!(snapshot.proxy_info("GLOBAL").unwrap().now, Some("chosen"));
    assert_eq!(
        load(&directory.0.join("selected-cache"))
            .unwrap()
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>(),
        entries
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>()
    );
}

#[test]
fn malformed_oversized_duplicate_and_trailing_snapshots_fail_before_applying_choices() {
    let directory = Directory::new();
    let path = directory.0.join("selected-cache");
    let valid = encode_entries(&[("chosen".into(), "REJECT".into())]).unwrap();
    let mut trailing = valid.clone();
    trailing.push(0);
    let mut version = valid.clone();
    version[8] = 255;
    let duplicate = encode_entries(&[
        ("chosen".into(), "REJECT".into()),
        ("chosen".into(), "DIRECT".into()),
    ])
    .unwrap();
    let mut invalid_utf8 = valid.clone();
    invalid_utf8[13] = 255;
    let mut count = valid.clone();
    count[9..11].copy_from_slice(&258_u16.to_be_bytes());
    for bytes in [
        b"broken".to_vec(),
        trailing,
        version,
        duplicate,
        invalid_utf8,
        count,
    ] {
        fs::write(&path, &bytes).unwrap();
        let snapshot = state(true);
        let error = snapshot.initialize_selected(&directory.0).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(snapshot.proxy_info("chosen").unwrap().now, Some("DIRECT"));
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    let file = fs::File::create(&path).unwrap();
    file.set_len(MAX_CACHE_BYTES as u64 + 1).unwrap();
    assert_eq!(
        state(true)
            .initialize_selected(&directory.0)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn cache_io_failure_propagates_at_startup_but_failed_save_keeps_live_selection_and_dirty() {
    let directory = Directory::new();
    let path = directory.0.join("selected-cache");
    fs::create_dir(&path).unwrap();
    assert!(state(true).initialize_selected(&directory.0).is_err());
    fs::remove_dir(&path).unwrap();
    let snapshot = state(true);
    snapshot.initialize_selected(&directory.0).unwrap();
    snapshot.try_select_group("chosen", "REJECT").unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(snapshot.flush_selected().is_err());
    assert!(snapshot.selected_dirty());
    assert_eq!(snapshot.proxy_info("chosen").unwrap().now, Some("REJECT"));
    fs::remove_dir(&path).unwrap();
    snapshot.flush_selected().unwrap();
    assert!(!snapshot.selected_dirty());
    assert!(fs::read_dir(&directory.0)
        .unwrap()
        .all(|entry| entry.unwrap().file_name() == "selected-cache"));
}

#[test]
fn generation_prevents_a_completed_old_write_from_clearing_a_new_choice() {
    let directory = Directory::new();
    let snapshot = state(true);
    snapshot.initialize_selected(&directory.0).unwrap();
    snapshot.try_select_group("chosen", "REJECT").unwrap();
    let generation = snapshot.selected.lock().unwrap().generation;
    snapshot.try_select_group("chosen", "DIRECT").unwrap();
    snapshot.selected.lock().unwrap().mark_saved(generation);
    assert!(snapshot.selected_dirty());
    snapshot.flush_selected().unwrap();
    assert!(!snapshot.selected_dirty());
}

#[test]
fn all_257_groups_and_512_byte_utf8_names_fit_the_explicit_bounds() {
    let entries: Vec<_> = (0..MAX_GROUPS)
        .map(|index| (format!("g{index}"), "x".repeat(MAX_NAME_BYTES)))
        .collect();
    let bytes = encode_entries(&entries).unwrap();
    assert!(bytes.len() < MAX_CACHE_BYTES);
    assert_eq!(decode(&bytes).unwrap(), entries);
    let exact = vec![("界".repeat(170) + "ab", "界".repeat(170) + "cd")];
    assert_eq!(decode(&encode_entries(&exact).unwrap()).unwrap(), exact);
    assert!(encode_entries(&[("x".repeat(MAX_NAME_BYTES + 1), "DIRECT".into())]).is_err());
    let too_many: Vec<_> = (0..=MAX_GROUPS)
        .map(|index| (format!("g{index}"), "DIRECT".into()))
        .collect();
    assert!(encode_entries(&too_many).is_err());
}

#[test]
fn concurrent_live_choices_and_flushes_preserve_final_state_without_credentials() {
    let directory = Directory::new();
    let config = parse_config_str("profile: {store-selected: true}\nproxies: [{name: node, type: socks5, server: fixture.synthetic.test, port: 9, username: private-user, password: private-password}]\nproxy-groups: [{name: chosen, type: select, proxies: [DIRECT, node]}]").unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_selected(&directory.0).unwrap();
    let writer = {
        let snapshot = snapshot.clone();
        std::thread::spawn(move || {
            for _ in 0..50 {
                snapshot.flush_selected().unwrap();
            }
        })
    };
    for _ in 0..100 {
        snapshot.try_select_group("chosen", "DIRECT").unwrap();
        snapshot.try_select_group("chosen", "node").unwrap();
    }
    writer.join().unwrap();
    snapshot.flush_selected().unwrap();
    assert!(!snapshot.selected_dirty());
    let bytes = fs::read(directory.0.join("selected-cache")).unwrap();
    for secret in ["private-user", "private-password", "fixture.synthetic.test"] {
        assert!(!bytes
            .windows(secret.len())
            .any(|part| part == secret.as_bytes()));
    }
    let restored = RuntimeSnapshot::from_config(&config).unwrap();
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("node"));
}

#[test]
fn temporarily_removed_groups_recover_the_cached_choice_after_other_updates() {
    let directory = Directory::new();
    let initial = state(true);
    initial.initialize_selected(&directory.0).unwrap();
    initial.try_select_group("chosen", "REJECT").unwrap();
    initial.flush_selected().unwrap();
    let without_group =
        RuntimeSnapshot::from_config(&parse_config_str("profile: {store-selected: true}").unwrap())
            .unwrap();
    without_group.initialize_selected(&directory.0).unwrap();
    assert!(without_group.proxy_info("chosen").is_none());
    without_group.try_select_group("GLOBAL", "REJECT").unwrap();
    without_group.flush_selected().unwrap();
    let restored = state(true);
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("REJECT"));
    assert_eq!(restored.proxy_info("GLOBAL").unwrap().now, Some("REJECT"));
}

#[test]
fn temporarily_removed_members_keep_the_cached_choice_until_an_explicit_put() {
    let directory = Directory::new();
    let path = directory.0.join("selected-cache");
    let initial = state(true);
    initial.initialize_selected(&directory.0).unwrap();
    initial.try_select_group("chosen", "REJECT").unwrap();
    initial.flush_selected().unwrap();
    let config = parse_config_str("profile: {store-selected: true}\nproxy-groups: [{name: chosen, type: select, proxies: [DIRECT]}]").unwrap();
    let without_member = RuntimeSnapshot::from_config(&config).unwrap();
    without_member.initialize_selected(&directory.0).unwrap();
    assert_eq!(
        without_member.proxy_info("chosen").unwrap().now,
        Some("DIRECT")
    );
    without_member.try_select_group("GLOBAL", "REJECT").unwrap();
    without_member.flush_selected().unwrap();
    assert_eq!(
        load(&path)
            .unwrap()
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>()["chosen"],
        "REJECT"
    );
    let restored = state(true);
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("REJECT"));
    // Explicitly choosing the already-visible fallback must replace the
    // retained missing member, even though the live atomic edge is unchanged.
    let without_member = RuntimeSnapshot::from_config(&config).unwrap();
    without_member.initialize_selected(&directory.0).unwrap();
    assert!(!without_member.selected_dirty());
    without_member.try_select_group("chosen", "DIRECT").unwrap();
    assert!(without_member.selected_dirty());
    without_member.flush_selected().unwrap();
    let restored = state(true);
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("DIRECT"));
}

#[test]
fn full_retained_cache_evicts_absent_groups_before_active_groups_or_missing_members() {
    let directory = Directory::new();
    let path = directory.0.join("selected-cache");
    let mut cached = vec![("chosen".into(), "REJECT".into())];
    cached.extend((0..256).map(|index| (format!("absent{index}"), "DIRECT".into())));
    fs::write(&path, encode_entries(&cached).unwrap()).unwrap();
    let mut config = parse_config_str("profile: {store-selected: true}\nproxy-groups: [{name: chosen, type: select, proxies: [DIRECT]}]").unwrap();
    for index in 1..256 {
        config.proxy_groups.push(mihomo_config::ProxyGroup {
            name: format!("active{index}"),
            kind: "select".into(),
            proxies: vec!["DIRECT".into()],
            ..Default::default()
        });
    }
    let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
    snapshot.initialize_selected(&directory.0).unwrap();
    let cache = load(&path)
        .unwrap()
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(cache.len(), MAX_GROUPS);
    assert!(cache.keys().all(|name| snapshot.proxy_info(name).is_some()));
    assert_eq!(cache["chosen"], "REJECT");
    assert_eq!(snapshot.proxy_info("chosen").unwrap().now, Some("DIRECT"));
    assert_eq!(cache["GLOBAL"], "DIRECT");
    assert!(fs::metadata(&path).unwrap().len() <= MAX_CACHE_BYTES as u64);
    snapshot.try_select_group("active1", "DIRECT").unwrap();
    snapshot.flush_selected().unwrap();
    assert_eq!(
        load(&path)
            .unwrap()
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>()["chosen"],
        "REJECT"
    );
}

#[test]
fn old_completed_snapshot_never_discards_new_explicit_changes_or_retained_stale_records() {
    let directory = Directory::new();
    let path = directory.0.join("selected-cache");
    fs::write(
        &path,
        encode_entries(&[("absent".into(), "old-member".into())]).unwrap(),
    )
    .unwrap();
    let snapshot = state(true);
    snapshot.initialize_selected(&directory.0).unwrap();
    snapshot.try_select_group("chosen", "REJECT").unwrap();
    let (generation, old_entries) = {
        let state = snapshot.selected.lock().unwrap();
        (
            state.generation,
            state
                .entries
                .iter()
                .map(|(group, member)| (group.clone(), member.clone()))
                .collect::<Vec<_>>(),
        )
    };
    snapshot.try_select_group("chosen", "DIRECT").unwrap();
    // Model a slow writer finishing its already-captured older generation.
    atomic_replace(&path, &encode_entries(&old_entries).unwrap()).unwrap();
    snapshot.selected.lock().unwrap().mark_saved(generation);
    assert!(snapshot.selected_dirty());
    snapshot.flush_selected().unwrap();
    assert!(!snapshot.selected_dirty());
    let cache = load(&path)
        .unwrap()
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(cache["chosen"], "DIRECT");
    assert_eq!(cache["absent"], "old-member");
    let restored = state(true);
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("DIRECT"));
}
