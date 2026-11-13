use super::*;
use crate::RuntimeGenerations;
use mihomo_config::{parse_config_str, Config};
use std::sync::Arc;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-selected-epoch-{}-{}",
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

fn config(enabled: bool, additional_group: bool) -> Config {
    let extra = if additional_group {
        ", {name: added, type: select, proxies: [DIRECT, REJECT]}"
    } else {
        ""
    };
    parse_config_str(&format!(
        "profile: {{store-selected: {enabled}}}\nproxy-groups: [{{name: chosen, type: select, proxies: [DIRECT, REJECT]}}{extra}]"
    ))
    .unwrap()
}

#[test]
fn unpublished_selected_initialization_restores_cache_without_changing_shared_bytes() {
    let directory = Directory::new();
    let runtime = RuntimeGenerations::from_config(&config(true, false)).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();
    old.snapshot().flush_selected().unwrap();
    let before = fs::read(directory.cache()).unwrap();

    let candidate = runtime.compile_candidate(&config(true, false)).unwrap();
    candidate
        .snapshot()
        .initialize_selected(&directory.0)
        .unwrap();
    assert_eq!(
        candidate.snapshot().proxy_info("chosen").unwrap().now,
        Some("REJECT")
    );
    assert!(!candidate.snapshot().selected_dirty());
    assert_eq!(fs::read(directory.cache()).unwrap(), before);
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);

    candidate
        .snapshot()
        .try_select_group("chosen", "DIRECT")
        .unwrap();
    assert!(candidate.snapshot().selected_dirty());
    let error = candidate.snapshot().flush_selected().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(fs::read(directory.cache()).unwrap(), before);
    assert!(candidate.snapshot().selected_dirty());
    assert_eq!(
        old.snapshot().proxy_info("chosen").unwrap().now,
        Some("REJECT")
    );
}

#[test]
fn candidate_defaults_are_deferred_until_publication_with_or_without_an_existing_cache() {
    for existing_cache in [false, true] {
        let directory = Directory::new();
        let runtime = RuntimeGenerations::from_config(&config(true, false)).unwrap();
        let old = runtime.pin().unwrap();
        if existing_cache {
            old.snapshot().initialize_selected(&directory.0).unwrap();
        }
        let before = fs::read(directory.cache()).ok();
        let candidate = runtime.compile_candidate(&config(true, true)).unwrap();
        candidate
            .snapshot()
            .initialize_selected(&directory.0)
            .unwrap();
        assert!(candidate.snapshot().selected_dirty());
        assert_eq!(fs::read(directory.cache()).ok(), before);
        assert_eq!(
            candidate.snapshot().flush_selected().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(fs::read(directory.cache()).ok(), before);

        drop(runtime.try_commit(&old, candidate.clone()).unwrap());
        // Commit activates the image before publishing, including defaults.
        assert!(!candidate.snapshot().selected_dirty());
        assert!(directory.cache().is_file());
        candidate.snapshot().flush_selected().unwrap();
        assert!(!candidate.snapshot().selected_dirty());
        let entries: BTreeMap<_, _> = load(&directory.cache()).unwrap().into_iter().collect();
        assert_eq!(entries.get("chosen").map(String::as_str), Some("DIRECT"));
        assert_eq!(entries.get("added").map(String::as_str), Some("DIRECT"));
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    }
}

#[test]
fn malformed_candidate_cache_is_rejected_without_publishing_choices_or_replacing_the_file() {
    let directory = Directory::new();
    fs::write(directory.cache(), b"synthetic-invalid-cache").unwrap();
    let runtime = RuntimeGenerations::from_config(&config(true, false)).unwrap();
    let original = runtime.pin().unwrap();
    let candidate = runtime.compile_candidate(&config(true, false)).unwrap();
    let error = candidate
        .snapshot()
        .initialize_selected(&directory.0)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        fs::read(directory.cache()).unwrap(),
        b"synthetic-invalid-cache"
    );
    assert_eq!(
        candidate.snapshot().proxy_info("chosen").unwrap().now,
        Some("DIRECT")
    );
    assert!(!candidate.snapshot().selected_dirty());
    assert!(Arc::ptr_eq(&runtime.pin().unwrap(), &original));
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn a_writer_started_before_publication_cannot_replace_the_new_generation_cache() {
    let directory = Directory::new();
    let runtime = RuntimeGenerations::from_config(&config(true, false)).unwrap();
    let old = runtime.pin().unwrap();
    old.snapshot().initialize_selected(&directory.0).unwrap();
    old.snapshot().try_select_group("chosen", "REJECT").unwrap();

    let candidate = runtime.compile_candidate(&config(true, true)).unwrap();
    candidate
        .snapshot()
        .initialize_selected(&directory.0)
        .unwrap();
    let old_snapshot = old.snapshot().clone();
    let waiting = old_snapshot.selected_io.lock().unwrap();
    let (started, notified) = std::sync::mpsc::sync_channel(1);
    let pending_snapshot = old_snapshot.clone();
    let writer = std::thread::spawn(move || {
        started.send(()).unwrap();
        pending_snapshot.flush_selected()
    });
    notified.recv().unwrap();
    drop(runtime.try_commit(&old, candidate.clone()).unwrap());
    candidate.snapshot().flush_selected().unwrap();
    let committed = fs::read(directory.cache()).unwrap();
    let entries: BTreeMap<_, _> = decode(&committed).unwrap().into_iter().collect();
    // The final handoff includes the predecessor's accepted, unflushed PUT.
    assert_eq!(entries.get("chosen").map(String::as_str), Some("REJECT"));
    assert_eq!(
        candidate.snapshot().proxy_info("chosen").unwrap().now,
        Some("REJECT")
    );
    assert!(entries.contains_key("added"));

    drop(waiting);
    assert_eq!(
        writer.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(fs::read(directory.cache()).unwrap(), committed);
    assert!(old_snapshot.selected_dirty());
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn disabled_candidates_and_independent_standalone_snapshots_keep_existing_storage_semantics() {
    let directory = Directory::new();
    let impossible = directory.0.join("not-a-directory");
    fs::write(&impossible, b"synthetic").unwrap();
    let runtime = RuntimeGenerations::from_config(&config(true, false)).unwrap();
    let candidate = runtime.compile_candidate(&config(false, false)).unwrap();
    candidate
        .snapshot()
        .initialize_selected(&impossible)
        .unwrap();
    candidate
        .snapshot()
        .try_select_group("chosen", "REJECT")
        .unwrap();
    candidate.snapshot().flush_selected().unwrap();
    assert!(!candidate.snapshot().selected_dirty());
    assert_eq!(fs::read(&impossible).unwrap(), b"synthetic");

    let standalone = RuntimeSnapshot::from_config(&config(true, false)).unwrap();
    standalone.initialize_selected(&directory.0).unwrap();
    assert!(directory.cache().is_file());
    assert!(!standalone.selected_dirty());
    let old = runtime.pin().unwrap();
    drop(runtime.try_commit(&old, candidate).unwrap());
    standalone.try_select_group("chosen", "REJECT").unwrap();
    standalone.flush_selected().unwrap();
    assert!(!standalone.selected_dirty());
    let restored = RuntimeSnapshot::from_config(&config(true, false)).unwrap();
    restored.initialize_selected(&directory.0).unwrap();
    assert_eq!(restored.proxy_info("chosen").unwrap().now, Some("REJECT"));
}
