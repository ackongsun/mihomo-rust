use super::*;
use crate::{RuntimeGenerations, SelectionError};
use mihomo_config::{parse_config_str, Config};
use std::sync::{mpsc, Arc};
use std::time::Duration;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-selected-handoff-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn cache(&self) -> PathBuf {
        self.0.join("selected-cache")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn config(enabled: bool, members: &str) -> Config {
    parse_config_str(&format!(
        "profile: {{store-selected: {enabled}}}\nproxy-groups: [{{name: chosen, type: select, proxies: [{members}]}}]"
    ))
    .unwrap()
}
fn now(snapshot: &RuntimeSnapshot) -> String {
    snapshot.proxy_info("chosen").unwrap().now.unwrap().into()
}

#[test]
fn preparation_flag_matrix_obeys_new_storage_policy_and_never_writes() {
    for old_enabled in [false, true] {
        for new_enabled in [false, true] {
            let directory = Directory::new();
            fs::write(
                directory.cache(),
                encode_entries(&[("chosen".into(), "REJECT".into())]).unwrap(),
            )
            .unwrap();
            let runtime =
                RuntimeGenerations::from_config(&config(old_enabled, "DIRECT, REJECT")).unwrap();
            let old = runtime.pin().unwrap();
            old.snapshot().initialize_selected(&directory.0).unwrap();
            old.snapshot().try_select_group("chosen", "DIRECT").unwrap();
            let before = fs::read(directory.cache()).unwrap();
            let candidate = runtime
                .compile_candidate(&config(new_enabled, "DIRECT, REJECT"))
                .unwrap();
            candidate
                .snapshot()
                .initialize_selected_from(old.snapshot(), &directory.0)
                .unwrap();
            assert_eq!(
                now(candidate.snapshot()),
                if new_enabled && !old_enabled {
                    "REJECT"
                } else {
                    "DIRECT"
                }
            );
            assert_eq!(fs::read(directory.cache()).unwrap(), before);
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
        }
    }
}

#[test]
fn final_handoff_captures_put_during_preparation_and_retains_direct_edges() {
    let directory = Directory::new();
    let runtime = RuntimeGenerations::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    let candidate = runtime
        .compile_candidate(&config(true, "REJECT, DIRECT"))
        .unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    assert_eq!(now(candidate.snapshot()), "DIRECT");
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    let before = fs::read(directory.cache()).unwrap();
    let epoch = candidate.snapshot().resource_epoch().clone();
    epoch
        .publish_after(|| {
            let handoff =
                SelectedHandoff::begin(old.snapshot().clone(), candidate.snapshot().clone())?;
            assert_eq!(now(candidate.snapshot()), "REJECT");
            assert_eq!(fs::read(directory.cache())?, before);
            let plan = handoff.persistence().unwrap();
            assert_eq!(plan.path(), directory.cache());
            assert_eq!(
                decode(plan.bytes())?
                    .into_iter()
                    .collect::<BTreeMap<_, _>>()
                    .get("chosen")
                    .map(String::as_str),
                Some("REJECT")
            );
            plan.persist()?;
            handoff.commit();
            Ok::<_, io::Error>(())
        })
        .unwrap()
        .unwrap();
    assert!(!candidate.snapshot().selected_dirty());
    assert_eq!(
        old.snapshot().try_select_group("chosen", "DIRECT"),
        Err(SelectionError::Unavailable)
    );
}

#[test]
fn stale_desired_members_survive_new_graph_fallback_and_later_return() {
    let directory = Directory::new();
    let runtime = RuntimeGenerations::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    let candidate = runtime.compile_candidate(&config(true, "DIRECT")).unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    assert_eq!(now(candidate.snapshot()), "DIRECT");
    let handoff =
        SelectedHandoff::begin(old.snapshot().clone(), candidate.snapshot().clone()).unwrap();
    handoff.persistence().unwrap().persist().unwrap();
    handoff.commit();
    let returned = RuntimeSnapshot::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    returned.initialize_selected(&directory.0).unwrap();
    assert_eq!(now(&returned), "REJECT");
}

#[test]
fn quiescing_put_is_fast_and_failed_handoff_restores_old_writes() {
    let directory = Directory::new();
    let runtime = RuntimeGenerations::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    let candidate = runtime
        .compile_candidate(&config(true, "DIRECT, REJECT"))
        .unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    let handoff =
        SelectedHandoff::begin(old.snapshot().clone(), candidate.snapshot().clone()).unwrap();
    let (sender, receiver) = mpsc::channel();
    let snapshot = old.snapshot().clone();
    let choice = std::thread::spawn(move || {
        sender
            .send(snapshot.try_select_group("chosen", "REJECT"))
            .unwrap()
    });
    assert_eq!(
        receiver.recv_timeout(Duration::from_secs(2)).unwrap(),
        Err(SelectionError::Unavailable)
    );
    choice.join().unwrap();
    fs::remove_file(directory.cache()).unwrap();
    fs::create_dir(directory.cache()).unwrap();
    assert!(handoff.persistence().unwrap().persist().is_err());
    drop(handoff);
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    assert_eq!(now(old.snapshot()), "REJECT");
    assert!(old.snapshot().selected_dirty());
}

#[test]
fn disabling_storage_preserves_old_unflushed_choice_without_inheriting_live() {
    let directory = Directory::new();
    let runtime = RuntimeGenerations::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    let candidate = runtime
        .compile_candidate(&config(false, "DIRECT, REJECT"))
        .unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    let handoff =
        SelectedHandoff::begin(old.snapshot().clone(), candidate.snapshot().clone()).unwrap();
    assert_eq!(now(candidate.snapshot()), "DIRECT");
    handoff.persistence().unwrap().persist().unwrap();
    handoff.commit();
    let restored = RuntimeSnapshot::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(now(&restored), "REJECT");
    assert!(old.snapshot().selected_dirty());
}

#[test]
fn foreign_graph_current_candidate_and_retired_predecessor_are_rejected() {
    let directory = Directory::new();
    let runtime = RuntimeGenerations::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    let old = runtime.pin().unwrap();
    let foreign = Arc::new(RuntimeSnapshot::from_config(&config(true, "DIRECT, REJECT")).unwrap());
    assert!(foreign
        .initialize_selected_from(old.snapshot(), &directory.0)
        .is_err());
    assert!(SelectedHandoff::begin(old.snapshot().clone(), foreign).is_err());
    assert!(SelectedHandoff::begin(old.snapshot().clone(), old.snapshot().clone()).is_err());
    let candidate = runtime
        .compile_candidate(&config(true, "DIRECT, REJECT"))
        .unwrap();
    candidate
        .snapshot()
        .resource_epoch()
        .publish_after(|| Ok::<_, ()>(()))
        .unwrap()
        .unwrap();
    assert!(SelectedHandoff::begin(old.snapshot().clone(), candidate.snapshot().clone()).is_err());
    assert!(old
        .snapshot()
        .initialize_selected_from(candidate.snapshot(), &directory.0)
        .is_err());
    assert_eq!(
        old.snapshot().try_select_group("chosen", "REJECT"),
        Err(SelectionError::Unavailable)
    );
}

#[test]
fn nested_choices_use_member_names_after_route_ids_and_group_members_change() {
    let directory = Directory::new();
    let old_config = parse_config_str("profile: {store-selected: true}\nproxy-groups: [{name: chosen, type: select, proxies: [inner, DIRECT]}, {name: inner, type: select, proxies: [REJECT, DIRECT]}]").unwrap();
    let next_config = parse_config_str("profile: {store-selected: true}\nproxy-groups: [{name: added, type: select, proxies: [DIRECT, REJECT]}, {name: chosen, type: select, proxies: [DIRECT, inner]}, {name: inner, type: select, proxies: [DIRECT, REJECT]}]").unwrap();
    let runtime = RuntimeGenerations::from_config(&old_config).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    let candidate = runtime.compile_candidate(&next_config).unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    assert_ne!(
        old.snapshot().routes.lookup("inner"),
        candidate.snapshot().routes.lookup("inner")
    );
    assert_eq!(now(candidate.snapshot()), "inner");
    assert_eq!(
        candidate.snapshot().proxy_info("inner").unwrap().now,
        Some("REJECT")
    );
    let handoff =
        SelectedHandoff::begin(old.snapshot().clone(), candidate.snapshot().clone()).unwrap();
    assert_eq!(now(candidate.snapshot()), "inner");
    drop(handoff);
    assert_eq!(now(old.snapshot()), "inner");
}

#[test]
fn consecutive_commits_without_storage_initialization_inherit_the_latest_choice() {
    let runtime = RuntimeGenerations::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    let original = runtime.pin().unwrap();
    original
        .snapshot()
        .try_select_group("chosen", "REJECT")
        .unwrap();
    let first = runtime
        .compile_candidate(&config(true, "DIRECT, REJECT"))
        .unwrap();
    drop(runtime.try_commit(&original, first.clone()).unwrap());
    assert_eq!(now(first.snapshot()), "REJECT");
    assert!(first.snapshot().selected.lock().unwrap().path.is_none());
    first
        .snapshot()
        .try_select_group("chosen", "DIRECT")
        .unwrap();
    let second = runtime
        .compile_candidate(&config(true, "REJECT, DIRECT"))
        .unwrap();
    drop(runtime.try_commit(&first, second.clone()).unwrap());
    assert_eq!(now(second.snapshot()), "DIRECT");
    assert!(second.snapshot().selected.lock().unwrap().path.is_none());
    second
        .snapshot()
        .try_select_group("chosen", "REJECT")
        .unwrap();
    let third = runtime
        .compile_candidate(&config(true, "DIRECT, REJECT"))
        .unwrap();
    drop(runtime.try_commit(&second, third.clone()).unwrap());
    assert_eq!(now(third.snapshot()), "REJECT");
}

#[test]
fn uninitialized_stale_desired_choice_is_preserved_until_an_explicit_fallback_put() {
    let runtime = RuntimeGenerations::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    let missing = runtime.compile_candidate(&config(true, "DIRECT")).unwrap();
    drop(runtime.try_commit(&old, missing.clone()).unwrap());
    assert_eq!(now(missing.snapshot()), "DIRECT");
    assert_eq!(
        missing
            .snapshot()
            .selected
            .lock()
            .unwrap()
            .entries
            .get("chosen")
            .map(String::as_str),
        Some("REJECT")
    );
    missing
        .snapshot()
        .try_select_group("chosen", "DIRECT")
        .unwrap();
    let returned = runtime
        .compile_candidate(&config(true, "REJECT, DIRECT"))
        .unwrap();
    drop(runtime.try_commit(&missing, returned.clone()).unwrap());
    assert_eq!(now(returned.snapshot()), "DIRECT");
}

#[test]
fn committed_flag_matrix_preserves_disk_history_across_disabled_storage() {
    for old_enabled in [false, true] {
        for new_enabled in [false, true] {
            let directory = Directory::new();
            fs::write(
                directory.cache(),
                encode_entries(&[("chosen".into(), "REJECT".into())]).unwrap(),
            )
            .unwrap();
            let runtime =
                RuntimeGenerations::from_config(&config(old_enabled, "DIRECT, REJECT")).unwrap();
            let old = runtime.pin().unwrap();
            old.snapshot().initialize_selected(&directory.0).unwrap();
            old.snapshot().try_select_group("chosen", "DIRECT").unwrap();
            let candidate = runtime
                .compile_candidate(&config(new_enabled, "DIRECT, REJECT"))
                .unwrap();
            candidate
                .snapshot()
                .initialize_selected_from(old.snapshot(), &directory.0)
                .unwrap();
            drop(runtime.try_commit(&old, candidate.clone()).unwrap());
            assert_eq!(
                now(candidate.snapshot()),
                if new_enabled && !old_enabled {
                    "REJECT"
                } else {
                    "DIRECT"
                }
            );
            let saved = load(&directory.cache())
                .unwrap()
                .into_iter()
                .collect::<BTreeMap<_, _>>();
            assert_eq!(
                saved.get("chosen").map(String::as_str),
                Some(if old_enabled { "DIRECT" } else { "REJECT" })
            );
            assert!(!candidate.snapshot().selected_dirty());
            if !new_enabled {
                let cached = fs::read(directory.cache()).unwrap();
                candidate
                    .snapshot()
                    .try_select_group("chosen", if old_enabled { "REJECT" } else { "DIRECT" })
                    .unwrap();
                candidate.snapshot().flush_selected().unwrap();
                assert_eq!(fs::read(directory.cache()).unwrap(), cached);
                let enabled = runtime
                    .compile_candidate(&config(true, "DIRECT, REJECT"))
                    .unwrap();
                enabled
                    .snapshot()
                    .initialize_selected_from(candidate.snapshot(), &directory.0)
                    .unwrap();
                drop(runtime.try_commit(&candidate, enabled.clone()).unwrap());
                assert_eq!(
                    now(enabled.snapshot()),
                    if old_enabled { "DIRECT" } else { "REJECT" }
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn directory_sync_failure_after_default_commit_requires_recovery_and_blocks_writes() {
    use crate::GenerationCommitError;
    let directory = Directory::new();
    let runtime = RuntimeGenerations::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    let before = fs::read(directory.cache()).unwrap();
    let next_config = parse_config_str("profile: {store-selected: true}\nproxy-groups: [{name: chosen, type: select, proxies: [DIRECT, REJECT]}, {name: added, type: select, proxies: [REJECT]}]").unwrap();
    let candidate = runtime.compile_candidate(&next_config).unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    FAIL_SELECTED_DIRECTORY_SYNC.with(|failure| failure.set(true));
    assert!(matches!(
        runtime.try_commit(&old, candidate.clone()),
        Err(GenerationCommitError::RecoveryRequired)
    ));
    assert!(!FAIL_SELECTED_DIRECTORY_SYNC.with(std::cell::Cell::get));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &old));
    assert_eq!(now(old.snapshot()), "REJECT");
    assert!(old.snapshot().proxy_info("added").is_none());
    assert!(candidate.snapshot().resource_epoch().is_unpublished());
    // Rename completed before directory durability failed: the image really
    // changed even though the candidate graph was deliberately not published.
    let after = fs::read(directory.cache()).unwrap();
    assert_ne!(after, before);
    let saved = decode(&after)
        .unwrap()
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(saved.get("chosen").map(String::as_str), Some("REJECT"));
    assert_eq!(saved.get("added").map(String::as_str), Some("REJECT"));
    assert!(old.snapshot().resource_epoch().is_current().is_err());
    assert!(candidate.snapshot().resource_epoch().is_current().is_err());
    assert_eq!(
        old.snapshot().try_select_group("chosen", "DIRECT"),
        Err(SelectionError::Unavailable)
    );
    assert!(old.snapshot().flush_selected().is_err());
    assert!(candidate.snapshot().flush_selected().is_err());
    assert!(old
        .snapshot()
        .resource_epoch()
        .with_current(|| -> io::Result<()> { panic!("uncertain cache writer ran") })
        .is_err());
    assert!(matches!(
        runtime.try_commit_with(&old, candidate.clone(), |_| panic!(
            "uncertain cache publication ran"
        )),
        Err(GenerationCommitError::Unavailable)
    ));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &old));
    assert_eq!(fs::read(directory.cache()).unwrap(), after);
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn failure_before_default_commit_rename_keeps_recovery_available_for_a_retry() {
    use crate::GenerationCommitError;
    let directory = Directory::new();
    let runtime = RuntimeGenerations::from_config(&config(true, "DIRECT, REJECT")).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    let before = fs::read(directory.cache()).unwrap();
    let candidate = runtime
        .compile_candidate(&config(true, "DIRECT, REJECT"))
        .unwrap();
    candidate
        .snapshot()
        .initialize_selected_from(old.snapshot(), &directory.0)
        .unwrap();
    // A directory at the destination rejects rename before the live target
    // changes, without relying on user-specific write permissions.
    fs::remove_file(directory.cache()).unwrap();
    fs::create_dir(directory.cache()).unwrap();
    fs::write(directory.cache().join("unchanged"), b"synthetic-marker").unwrap();
    assert!(matches!(
        runtime.try_commit(&old, candidate.clone()),
        Err(GenerationCommitError::ActivationFailed)
    ));
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &old));
    assert!(old.snapshot().resource_epoch().is_current().unwrap());
    assert!(!candidate.snapshot().resource_epoch().is_current().unwrap());
    assert!(candidate.snapshot().resource_epoch().is_unpublished());
    assert_eq!(
        fs::read(directory.cache().join("unchanged")).unwrap(),
        b"synthetic-marker"
    );
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    old.snapshot().try_select_group("chosen", "DIRECT").unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    fs::remove_file(directory.cache().join("unchanged")).unwrap();
    fs::remove_dir(directory.cache()).unwrap();
    fs::write(directory.cache(), before).unwrap();
    drop(runtime.try_commit(&old, candidate.clone()).unwrap());
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &candidate));
    assert_eq!(now(candidate.snapshot()), "REJECT");
    let saved = load(&directory.cache())
        .unwrap()
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(saved.get("chosen").map(String::as_str), Some("REJECT"));
    assert!(!candidate.snapshot().selected_dirty());
}
