use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mihomo_config::{parse_config_str, Config};

use crate::selected::SelectedHandoff;
use crate::{RuntimeGenerations, RuntimeSnapshot, SelectionError};

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-automatic-selection-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn cache(&self) -> PathBuf {
        self.0.join("selected-cache")
    }

    fn entries(&self) -> BTreeMap<String, String> {
        let bytes = fs::read(self.cache()).unwrap();
        assert!(bytes.len() <= 512 * 1024);
        let mut cursor = Cursor::new(bytes.as_slice());
        let mut header = [0; 9];
        cursor.read_exact(&mut header).unwrap();
        assert_eq!(&header, b"MHSELECT\x01");
        let mut size = [0; 2];
        cursor.read_exact(&mut size).unwrap();
        let count = u16::from_be_bytes(size);
        assert!(count <= 257);
        let mut entries = BTreeMap::new();
        for _ in 0..count {
            let mut names = Vec::new();
            for _ in 0..2 {
                cursor.read_exact(&mut size).unwrap();
                let length = u16::from_be_bytes(size) as usize;
                assert!((1..=512).contains(&length));
                let mut name = vec![0; length];
                cursor.read_exact(&mut name).unwrap();
                names.push(String::from_utf8(name).unwrap());
            }
            assert!(entries.insert(names.remove(0), names.remove(0)).is_none());
        }
        assert_eq!(cursor.position() as usize, bytes.len());
        entries
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(enabled: bool, kind: &str, members: &str) -> Config {
    let automatic_options = if matches!(kind, "url-test" | "fallback" | "load-balance") {
        ", tolerance: 0"
    } else {
        ""
    };
    parse_config_str(&format!(
        "profile: {{store-selected: {enabled}}}\n\
         proxies: [{{name: first, type: direct}}, {{name: second, type: direct}}]\n\
         proxy-groups: [{{name: auto, type: {kind}, proxies: [{members}]{automatic_options}}}]"
    ))
    .unwrap()
}

fn state(enabled: bool, kind: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&config(enabled, kind, "first, second")).unwrap()
}

fn assert_auto(snapshot: &RuntimeSnapshot, fixed: &str, now: &str) {
    let info = snapshot.proxy_info("auto").unwrap();
    assert_eq!(info.fixed, Some(fixed));
    assert_eq!(info.now, Some(now));
}

fn probe(snapshot: &RuntimeSnapshot, member: &str, delay: Option<u64>) {
    assert!(snapshot.record_group_probe("auto", member, delay.map(Duration::from_millis)));
}

#[test]
fn manual_selection_and_unfix_validate_group_kinds_and_direct_members() {
    for kind in ["url-test", "fallback", "select", "load-balance"] {
        let snapshot = state(false, kind);
        let selectable = kind != "load-balance";
        assert_eq!(
            snapshot.try_select_group("auto", "second"),
            if selectable {
                Ok(())
            } else {
                Err(SelectionError::NotSelector)
            }
        );
        if selectable {
            for member in ["", "unknown", "DIRECT", "auto"] {
                assert_eq!(
                    snapshot.try_select_group("auto", member),
                    Err(SelectionError::UnknownMember)
                );
            }
        }
        assert_eq!(
            snapshot.try_unfix_group("auto"),
            if matches!(kind, "url-test" | "fallback") {
                Ok(())
            } else {
                Err(SelectionError::NotSelector)
            }
        );
        assert_eq!(
            snapshot.proxy_info("auto").unwrap().fixed,
            matches!(kind, "url-test" | "fallback").then_some("")
        );
        for name in ["DIRECT", "first", "GLOBAL"] {
            assert_eq!(
                snapshot.try_unfix_group(name),
                Err(SelectionError::NotSelector)
            );
            assert_eq!(snapshot.proxy_info(name).unwrap().fixed, None);
        }
        assert_eq!(
            snapshot.try_select_group("first", "second"),
            Err(SelectionError::NotSelector)
        );
        assert_eq!(
            snapshot.try_select_group("missing", "second"),
            Err(SelectionError::UnknownGroup)
        );
        assert_eq!(
            snapshot.try_unfix_group("missing"),
            Err(SelectionError::UnknownGroup)
        );
    }
}

#[test]
fn selecting_current_automatic_member_establishes_and_persists_a_pin() {
    for kind in ["url-test", "fallback"] {
        let directory = Directory::new();
        let snapshot = state(true, kind);
        snapshot.initialize_selected(&directory.0).unwrap();
        assert_auto(&snapshot, "", "first");
        assert!(!directory.entries().contains_key("auto"));
        snapshot.try_select_group("auto", "first").unwrap();
        assert_auto(&snapshot, "first", "first");
        assert!(snapshot.selected_dirty());
        snapshot.flush_selected().unwrap();
        assert_eq!(directory.entries()["auto"], "first");
        let restarted = state(true, kind);
        restarted.initialize_selected(&directory.0).unwrap();
        assert_auto(&restarted, "first", "first");
    }
}

#[test]
fn pin_restart_unfix_restart_never_resurrects_the_cleared_choice() {
    for kind in ["url-test", "fallback"] {
        let directory = Directory::new();
        let snapshot = state(true, kind);
        snapshot.initialize_selected(&directory.0).unwrap();
        snapshot.try_select_group("auto", "second").unwrap();
        snapshot.flush_selected().unwrap();
        let restarted = state(true, kind);
        restarted.initialize_selected(&directory.0).unwrap();
        assert_auto(&restarted, "second", "second");
        restarted.try_unfix_group("auto").unwrap();
        assert_auto(&restarted, "", "first");
        assert!(restarted.selected_dirty());
        restarted.flush_selected().unwrap();
        assert!(!restarted.selected_dirty());
        assert!(!directory.entries().contains_key("auto"));
        let cleared = state(true, kind);
        cleared.initialize_selected(&directory.0).unwrap();
        assert_auto(&cleared, "", "first");
    }
}

#[test]
fn health_updates_without_manual_choice_never_become_a_pin_on_reload_or_restart() {
    for kind in ["url-test", "fallback"] {
        let directory = Directory::new();
        let configuration = config(true, kind, "first, second");
        let runtime = RuntimeGenerations::from_config(&configuration).unwrap();
        let old = runtime.pin().unwrap();
        old.snapshot().initialize_selected(&directory.0).unwrap();
        probe(old.snapshot(), "first", Some(100));
        probe(old.snapshot(), "second", Some(1));
        if kind == "fallback" {
            probe(old.snapshot(), "first", None);
        }
        assert_auto(old.snapshot(), "", "second");
        old.snapshot().flush_selected().unwrap();
        assert!(!directory.entries().contains_key("auto"));
        let candidate = runtime.compile_candidate(&configuration).unwrap();
        candidate
            .snapshot()
            .initialize_selected_from(old.snapshot(), &directory.0)
            .unwrap();
        assert_eq!(
            candidate.snapshot().proxy_info("auto").unwrap().fixed,
            Some("")
        );
        let handoff =
            SelectedHandoff::begin(old.snapshot().clone(), candidate.snapshot().clone()).unwrap();
        handoff.persistence().unwrap().persist().unwrap();
        handoff.commit();
        assert!(!directory.entries().contains_key("auto"));
        let restarted = state(true, kind);
        restarted.initialize_selected(&directory.0).unwrap();
        assert_auto(&restarted, "", "first");
    }
}

#[test]
fn url_test_keeps_the_pin_while_dead_and_reuses_it_after_recovery() {
    let snapshot = state(false, "url-test");
    probe(&snapshot, "first", Some(1));
    probe(&snapshot, "second", Some(100));
    snapshot.try_select_group("auto", "second").unwrap();
    assert_auto(&snapshot, "second", "second");
    probe(&snapshot, "second", None);
    assert_auto(&snapshot, "second", "first");
    probe(&snapshot, "second", Some(100));
    assert_auto(&snapshot, "second", "second");
    snapshot.try_unfix_group("auto").unwrap();
    assert_auto(&snapshot, "", "first");
}

#[test]
fn fallback_death_clears_runtime_pin_but_explicit_clear_removes_retained_desire() {
    let directory = Directory::new();
    let snapshot = state(true, "fallback");
    snapshot.initialize_selected(&directory.0).unwrap();
    probe(&snapshot, "first", Some(1));
    probe(&snapshot, "second", Some(1));
    snapshot.try_select_group("auto", "second").unwrap();
    snapshot.flush_selected().unwrap();
    probe(&snapshot, "second", None);
    assert_auto(&snapshot, "", "first");
    probe(&snapshot, "second", Some(1));
    assert_auto(&snapshot, "", "first");
    snapshot.flush_selected().unwrap();
    assert_eq!(directory.entries()["auto"], "second");
    let restarted = state(true, "fallback");
    restarted.initialize_selected(&directory.0).unwrap();
    assert_auto(&restarted, "second", "second");
    snapshot.try_unfix_group("auto").unwrap();
    assert!(snapshot.selected_dirty());
    snapshot.flush_selected().unwrap();
    assert!(!directory.entries().contains_key("auto"));
    let cleared = state(true, "fallback");
    cleared.initialize_selected(&directory.0).unwrap();
    assert_auto(&cleared, "", "first");
}

#[test]
fn disabled_storage_permits_pins_and_clear_without_touching_the_path() {
    for kind in ["url-test", "fallback"] {
        let directory = Directory::new();
        let impossible = directory.0.join("not-a-directory");
        fs::write(&impossible, b"synthetic").unwrap();
        let snapshot = state(false, kind);
        snapshot.initialize_selected(&impossible).unwrap();
        snapshot.try_select_group("auto", "second").unwrap();
        assert_auto(&snapshot, "second", "second");
        snapshot.try_unfix_group("auto").unwrap();
        snapshot.flush_selected().unwrap();
        assert_auto(&snapshot, "", "first");
        assert!(!snapshot.selected_dirty());
        assert_eq!(fs::read(&impossible).unwrap(), b"synthetic");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    }
}

#[test]
fn missing_desired_member_survives_other_updates_and_returns_unless_explicitly_cleared() {
    for kind in ["url-test", "fallback"] {
        for clear in [false, true] {
            let directory = Directory::new();
            let initial = state(true, kind);
            initial.initialize_selected(&directory.0).unwrap();
            initial.try_select_group("auto", "second").unwrap();
            initial.flush_selected().unwrap();
            let missing = RuntimeSnapshot::from_config(&config(true, kind, "first")).unwrap();
            missing.initialize_selected(&directory.0).unwrap();
            assert_auto(&missing, "", "first");
            missing.try_select_group("GLOBAL", "auto").unwrap();
            if clear {
                missing.try_unfix_group("auto").unwrap();
            }
            missing.flush_selected().unwrap();
            assert_eq!(
                directory.entries().get("auto").map(String::as_str),
                (!clear).then_some("second")
            );
            let returned = state(true, kind);
            returned.initialize_selected(&directory.0).unwrap();
            assert_auto(
                &returned,
                if clear { "" } else { "second" },
                if clear { "first" } else { "second" },
            );
        }
    }
}

#[test]
fn final_handoff_captures_late_pin_or_clear_and_quiesces_both_mutations() {
    for kind in ["url-test", "fallback"] {
        for clear in [false, true] {
            let directory = Directory::new();
            let configuration = config(true, kind, "first, second");
            let runtime = RuntimeGenerations::from_config(&configuration).unwrap();
            let old = runtime.pin().unwrap();
            old.snapshot().initialize_selected(&directory.0).unwrap();
            if clear {
                old.snapshot().try_select_group("auto", "second").unwrap();
                old.snapshot().flush_selected().unwrap();
            }
            let candidate = runtime.compile_candidate(&configuration).unwrap();
            candidate
                .snapshot()
                .initialize_selected_from(old.snapshot(), &directory.0)
                .unwrap();
            if clear {
                old.snapshot().try_unfix_group("auto").unwrap();
            } else {
                old.snapshot().try_select_group("auto", "second").unwrap();
            }
            let before = fs::read(directory.cache()).unwrap();
            candidate
                .snapshot()
                .resource_epoch()
                .publish_after(|| {
                    let handoff = SelectedHandoff::begin(
                        old.snapshot().clone(),
                        candidate.snapshot().clone(),
                    )?;
                    assert_auto(
                        candidate.snapshot(),
                        if clear { "" } else { "second" },
                        if clear { "first" } else { "second" },
                    );
                    assert_eq!(
                        old.snapshot().try_select_group("auto", "first"),
                        Err(SelectionError::Unavailable)
                    );
                    assert_eq!(
                        old.snapshot().try_unfix_group("auto"),
                        Err(SelectionError::Unavailable)
                    );
                    assert_eq!(fs::read(directory.cache())?, before);
                    handoff.persistence().unwrap().persist()?;
                    handoff.commit();
                    Ok::<_, std::io::Error>(())
                })
                .unwrap()
                .unwrap();
            assert!(!candidate.snapshot().selected_dirty());
            assert_eq!(
                old.snapshot().try_unfix_group("auto"),
                Err(SelectionError::Unavailable)
            );
            let restarted = state(true, kind);
            restarted.initialize_selected(&directory.0).unwrap();
            assert_auto(
                &restarted,
                if clear { "" } else { "second" },
                if clear { "first" } else { "second" },
            );
        }
    }
}

#[test]
fn aborted_handoff_reopens_pin_and_clear_on_the_predecessor() {
    for kind in ["url-test", "fallback"] {
        let directory = Directory::new();
        let configuration = config(true, kind, "first, second");
        let runtime = RuntimeGenerations::from_config(&configuration).unwrap();
        let old = runtime.pin().unwrap();
        old.snapshot().initialize_selected(&directory.0).unwrap();
        let candidate = runtime.compile_candidate(&configuration).unwrap();
        candidate
            .snapshot()
            .initialize_selected_from(old.snapshot(), &directory.0)
            .unwrap();
        let handoff =
            SelectedHandoff::begin(old.snapshot().clone(), candidate.snapshot().clone()).unwrap();
        assert_eq!(
            old.snapshot().try_select_group("auto", "second"),
            Err(SelectionError::Unavailable)
        );
        assert_eq!(
            old.snapshot().try_unfix_group("auto"),
            Err(SelectionError::Unavailable)
        );
        drop(handoff);
        old.snapshot().try_select_group("auto", "second").unwrap();
        assert_auto(old.snapshot(), "second", "second");
        old.snapshot().try_unfix_group("auto").unwrap();
        assert_auto(old.snapshot(), "", "first");
        old.snapshot().flush_selected().unwrap();
        assert!(!directory.entries().contains_key("auto"));
    }
}

#[test]
fn consecutive_core_commits_without_storage_initialization_inherit_pin_then_clear() {
    for kind in ["url-test", "fallback"] {
        let configuration = config(true, kind, "first, second");
        let runtime = RuntimeGenerations::from_config(&configuration).unwrap();
        let original = runtime.pin().unwrap();
        original
            .snapshot()
            .try_select_group("auto", "second")
            .unwrap();
        let first = runtime.compile_candidate(&configuration).unwrap();
        drop(runtime.try_commit(&original, first.clone()).unwrap());
        assert_auto(first.snapshot(), "second", "second");
        first.snapshot().try_unfix_group("auto").unwrap();
        let second = runtime.compile_candidate(&configuration).unwrap();
        drop(runtime.try_commit(&first, second.clone()).unwrap());
        assert_auto(second.snapshot(), "", "first");
        assert!(!second.snapshot().selected_dirty());
    }
}

#[test]
fn empty_member_on_disk_is_malformed_even_though_clear_uses_an_in_memory_tombstone() {
    for kind in ["url-test", "fallback"] {
        let directory = Directory::new();
        let bytes = b"MHSELECT\x01\x00\x01\x00\x04auto\x00\x00";
        fs::write(directory.cache(), bytes).unwrap();
        let snapshot = state(true, kind);
        assert_eq!(
            snapshot
                .initialize_selected(&directory.0)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_auto(&snapshot, "", "first");
        assert_eq!(fs::read(directory.cache()).unwrap(), bytes);
    }
}

#[test]
fn automatic_groups_fit_the_existing_257_group_bound_without_serializing_defaults() {
    let directory = Directory::new();
    let mut configuration = config(true, "url-test", "first, second");
    for index in 1..256 {
        configuration.proxy_groups.push(mihomo_config::ProxyGroup {
            name: format!("auto{index}"),
            kind: "fallback".into(),
            proxies: vec!["first".into(), "second".into()],
            ..Default::default()
        });
    }
    let snapshot = RuntimeSnapshot::from_config(&configuration).unwrap();
    snapshot.initialize_selected(&directory.0).unwrap();
    assert_eq!(directory.entries().len(), 1);
    for group in configuration.proxy_groups.iter().map(|group| &group.name) {
        snapshot.try_select_group(group, "second").unwrap();
    }
    snapshot.flush_selected().unwrap();
    assert_eq!(directory.entries().len(), 257);
    for group in configuration.proxy_groups.iter().map(|group| &group.name) {
        snapshot.try_unfix_group(group).unwrap();
    }
    snapshot.flush_selected().unwrap();
    assert_eq!(directory.entries().len(), 1);
}
