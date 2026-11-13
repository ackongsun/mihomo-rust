use super::*;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        Self(
            nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-provider-activation-XXXXXX"))
                .unwrap(),
        )
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn replacement(source: &Path, target: &str, bytes: &[u8]) -> Replacement<'static> {
    fs::write(source, bytes).unwrap();
    Replacement {
        source: ReplacementSource::File {
            path: source.file_name().unwrap().into(),
            hash: *blake3::hash(bytes).as_bytes(),
            limit: 1024,
        },
        target: target.into(),
    }
}

fn old_identity(root: &Path, target: &str) -> (u64, u64, u32, SystemTime, Vec<u8>) {
    let path = root.join(target);
    let metadata = fs::metadata(&path).unwrap();
    (
        metadata.dev(),
        metadata.ino(),
        metadata.mode(),
        metadata.modified().unwrap(),
        fs::read(path).unwrap(),
    )
}

#[test]
fn activation_prepares_without_touching_live_files_then_commits_all_sources() {
    let root = Directory::new();
    let staging = Directory::new();
    fs::write(root.0.join("one"), b"old").unwrap();
    let old = old_identity(&root.0, "one");
    let plans = [
        replacement(&staging.0.join("a"), "one", b"first"),
        replacement(&staging.0.join("b"), "nested/two", b"second"),
    ];
    let mut activation = Activation::prepare(&root.0, &staging.0, &plans).unwrap();
    assert_eq!(old_identity(&root.0, "one"), old);
    assert!(!root.0.join("nested/two").exists());
    activation.apply().unwrap();
    assert_eq!(activation.stamps().len(), 2);
    assert_eq!(fs::read(root.0.join("one")).unwrap(), b"first");
    assert_eq!(fs::read(root.0.join("nested/two")).unwrap(), b"second");
    assert_eq!(
        fs::metadata(root.0.join("one")).unwrap().mode() & 0o777,
        0o600
    );
    activation.finish().unwrap();
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 2);
    assert_eq!(fs::read_dir(root.0.join("nested")).unwrap().count(), 1);
}

#[test]
fn activation_later_failure_restores_inode_permissions_mtime_and_absence() {
    let root = Directory::new();
    let staging = Directory::new();
    fs::write(root.0.join("one"), b"original").unwrap();
    fs::set_permissions(root.0.join("one"), fs::Permissions::from_mode(0o640)).unwrap();
    let old = old_identity(&root.0, "one");
    let plans = [
        replacement(&staging.0.join("a"), "one", b"first"),
        replacement(&staging.0.join("b"), "created/two", b"second"),
        replacement(&staging.0.join("c"), "three", b"third"),
    ];
    let mut activation = Activation::prepare(&root.0, &staging.0, &plans).unwrap();
    fail_activation(Some(2), false, false);
    assert!(activation.apply().is_err());
    assert!(!activation.recovery_required());
    assert_eq!(old_identity(&root.0, "one"), old);
    assert!(!root.0.join("created/two").exists());
    assert!(!root.0.join("three").exists());
    drop(activation);
    assert!(!root.0.join("created").exists());
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
}

#[test]
fn activation_preflights_every_hash_and_limit_before_creating_live_parents() {
    let root = Directory::new();
    let staging = Directory::new();
    let a = replacement(&staging.0.join("a"), "created/one", b"first");
    let b = replacement(&staging.0.join("b"), "two", b"second");
    fs::write(staging.0.join("b"), b"broken").unwrap();
    assert!(Activation::prepare(&root.0, &staging.0, &[a, b]).is_err());
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
    let mut oversized = replacement(&staging.0.join("c"), "created/one", b"large");
    let ReplacementSource::File { limit, .. } = &mut oversized.source else {
        unreachable!()
    };
    *limit = 1;
    assert!(Activation::prepare(&root.0, &staging.0, &[oversized]).is_err());
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
}

#[test]
fn activation_failed_open_of_new_directory_restores_all_missing_parents() {
    let root = Directory::new();
    let staging = Directory::new();
    let plan = replacement(&staging.0.join("a"), "created/nested/one", b"first");
    // The outer parent is already tracked; fail opening the second directory
    // after mkdir succeeds but before it can be registered for later cleanup.
    fail_activation_directory(1);
    assert!(Activation::prepare(&root.0, &staging.0, &[plan]).is_err());
    assert!(!root.0.join("created").exists());
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
}

#[test]
fn activation_rejects_aliases_symlinks_fifo_and_unsafe_paths() {
    let root = Directory::new();
    let staging = Directory::new();
    let a = replacement(&staging.0.join("a"), "nested/one", b"first");
    let b = replacement(&staging.0.join("b"), "nested/./one", b"second");
    assert!(Activation::prepare(&root.0, &staging.0, &[a, b]).is_err());
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
    symlink(&staging.0, root.0.join("escape")).unwrap();
    for target in ["../escape", "escape/one", "/absolute"] {
        let plan = replacement(&staging.0.join("a"), target, b"first");
        assert!(Activation::prepare(&root.0, &staging.0, &[plan]).is_err());
    }
    symlink(staging.0.join("a"), root.0.join("link")).unwrap();
    nix::unistd::mkfifo(&root.0.join("fifo"), Mode::S_IRUSR).unwrap();
    for target in ["link", "fifo"] {
        let plan = replacement(&staging.0.join("a"), target, b"first");
        assert!(Activation::prepare(&root.0, &staging.0, &[plan]).is_err());
    }
}

#[test]
fn activation_rechecks_all_target_identities_before_first_live_rename() {
    let root = Directory::new();
    let staging = Directory::new();
    fs::write(root.0.join("one"), b"old one").unwrap();
    fs::write(root.0.join("two"), b"old two").unwrap();
    let plans = [
        replacement(&staging.0.join("a"), "one", b"first"),
        replacement(&staging.0.join("b"), "two", b"second"),
    ];
    let old = old_identity(&root.0, "one");
    let mut activation = Activation::prepare(&root.0, &staging.0, &plans).unwrap();
    fs::write(root.0.join("two"), b"externally changed").unwrap();
    assert!(activation.apply().is_err());
    assert_eq!(old_identity(&root.0, "one"), old);
    assert_eq!(fs::read(root.0.join("two")).unwrap(), b"externally changed");
}

#[test]
fn activation_explicit_rollback_restores_successfully_applied_batch() {
    let root = Directory::new();
    let staging = Directory::new();
    fs::write(root.0.join("one"), b"original").unwrap();
    let old = old_identity(&root.0, "one");
    let plans = [replacement(&staging.0.join("a"), "one", b"new")];
    let mut activation = Activation::prepare(&root.0, &staging.0, &plans).unwrap();
    activation.apply().unwrap();
    activation.rollback().unwrap();
    assert_eq!(old_identity(&root.0, "one"), old);
    drop(activation);
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
}

#[test]
fn activation_failed_rollback_reports_recovery_and_keeps_private_journal_and_backup() {
    let root = Directory::new();
    let staging = Directory::new();
    fs::write(root.0.join("one"), b"original").unwrap();
    let plans = [
        replacement(&staging.0.join("a"), "one", b"first"),
        replacement(&staging.0.join("b"), "two", b"second"),
    ];
    let mut activation = Activation::prepare(&root.0, &staging.0, &plans).unwrap();
    fail_activation(Some(1), true, false);
    let error = activation.apply().unwrap_err();
    assert!(is_recovery_required(&error));
    assert!(activation.recovery_required());
    let journal = activation.recovery_path().to_owned();
    assert_eq!(fs::metadata(&journal).unwrap().mode() & 0o777, 0o700);
    drop(activation);
    assert!(journal.join("journal").is_file());
    assert!(fs::read_dir(&root.0)
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| {
            entry.file_name().to_string_lossy().ends_with(".backup")
                && fs::read(entry.path()).unwrap() == b"original"
        }));
}

#[test]
fn activation_cleanup_failure_does_not_undo_committed_files() {
    let root = Directory::new();
    let staging = Directory::new();
    fs::write(root.0.join("one"), b"original").unwrap();
    let plans = [replacement(&staging.0.join("a"), "one", b"new")];
    let mut activation = Activation::prepare(&root.0, &staging.0, &plans).unwrap();
    activation.apply().unwrap();
    fail_activation(None, false, true);
    assert!(activation.finish().is_err());
    assert_eq!(fs::read(root.0.join("one")).unwrap(), b"new");
    assert!(fs::read_dir(&root.0)
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| { entry.path().is_dir() && entry.path().join("journal").is_file() }));
}
