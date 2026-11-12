use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mihomo_config::RuleProviderConfig;

use crate::provider_store::{inspect, read, relative_path, write};

#[cfg(unix)]
fn assert_write_identity(
    written: crate::provider_store::FileStamp,
    inspected: crate::provider_store::FileStamp,
) {
    // Rename can update ctime after write has taken its final fallible stamp.
    assert_eq!(written.modified, inspected.modified);
    assert_eq!(written.len, inspected.len);
    assert_eq!((written.dev, written.ino), (inspected.dev, inspected.ino));
}

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        loop {
            let path = std::env::temp_dir().join(format!(
                "mihomo-provider-store-{}-{}",
                std::process::id(),
                NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("cannot create synthetic test directory: {error}"),
            }
        }
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(yaml: &str) -> RuleProviderConfig {
    let config: RuleProviderConfig = serde_yaml::from_str(yaml).unwrap();
    config.validate().unwrap();
    config
}

#[test]
fn provider_store_paths_match_go_raw_url_md5_and_custom_cache_semantics() {
    let inline = config("type: inline\nbehavior: domain");
    assert!(relative_path(&inline).is_none());
    let file = config("type: file\nbehavior: domain\npath: rules/synthetic.yaml");
    assert_eq!(
        relative_path(&file),
        Some(PathBuf::from("rules/synthetic.yaml"))
    );
    let http =
        config("type: http\nbehavior: domain\nurl: https://example.test/rules?token=synthetic");
    assert_eq!(
        relative_path(&http),
        Some(PathBuf::from("rules/218199100548e44680c182f3466f63a6"))
    );
    let mut custom = http;
    custom.path = Some("rules/custom.mrs".into());
    assert_eq!(
        relative_path(&custom),
        Some(PathBuf::from("rules/custom.mrs"))
    );
}

#[cfg(unix)]
#[test]
fn provider_store_reads_exact_limits_and_returns_metadata_from_the_open_file() {
    let directory = Directory::new();
    fs::write(directory.0.join("rules"), b"abcd").unwrap();
    let source = read(&directory.0, Path::new("rules"), 4).unwrap();
    assert_eq!(source.bytes, b"abcd");
    assert!(source.bytes.capacity() <= 5);
    assert_eq!(source.modified, source.stamp.modified);
    assert_eq!(source.stamp.len, 4);
    assert_eq!(
        source.stamp,
        inspect(&directory.0, Path::new("rules")).unwrap()
    );
    assert!(read(&directory.0, Path::new("rules"), 3).is_err());
    fs::write(directory.0.join("empty"), []).unwrap();
    assert!(read(&directory.0, Path::new("empty"), 1)
        .unwrap()
        .bytes
        .is_empty());
    assert!(read(&directory.0, Path::new("empty"), 0).is_err());
    assert!(read(&directory.0, Path::new("empty"), 4 * 1024 * 1024 + 1).is_err());
    assert!(read(&directory.0, Path::new("missing"), 4).is_err());
    fs::write(directory.0.join("private"), b"private-provider-sentinel").unwrap();
    let source = read(&directory.0, Path::new("private"), 100).unwrap();
    assert!(!format!("{source:?}").contains("private-provider-sentinel"));
}

#[cfg(unix)]
#[test]
fn provider_store_accepts_the_source_ceiling_and_preserves_cache_on_preflight_failure() {
    let directory = Directory::new();
    let path = Path::new("rules/cache");
    let mut bytes = vec![0; 4 * 1024 * 1024];
    let written = write(&directory.0, path, &bytes).unwrap();
    let old = inspect(&directory.0, path).unwrap();
    assert_write_identity(written, old);
    assert_eq!(old.len, bytes.len() as u64);
    let source = read(&directory.0, path, bytes.len()).unwrap();
    assert_eq!(source.bytes.len(), bytes.len());
    assert!(source.bytes.capacity() <= bytes.len() + 1);
    bytes.push(0);
    assert!(write(&directory.0, path, &bytes).is_err());
    assert_eq!(inspect(&directory.0, path).unwrap(), old);
}

#[cfg(unix)]
#[test]
fn provider_store_atomic_replacement_changes_stamp_and_keeps_private_file_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let directory = Directory::new();
    let path = Path::new("rules/nested/cache");
    let first = write(&directory.0, path, b"first").unwrap();
    assert_write_identity(first, inspect(&directory.0, path).unwrap());
    let old_file = fs::File::open(directory.0.join(path)).unwrap();
    let second = write(&directory.0, path, b"other").unwrap();
    assert_ne!(first, second);
    assert_write_identity(second, inspect(&directory.0, path).unwrap());
    assert_eq!(fs::read(directory.0.join(path)).unwrap(), b"other");
    assert_eq!(old_file.metadata().unwrap().len(), 5);
    assert_eq!(
        fs::metadata(directory.0.join(path))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_dir(directory.0.join("rules/nested"))
            .unwrap()
            .count(),
        1
    );
}

#[cfg(unix)]
#[test]
fn provider_store_failed_commit_preserves_old_cache_and_cleans_the_temporary_file() {
    let directory = Directory::new();
    let path = Path::new("rules/cache");
    write(&directory.0, path, b"old").unwrap();
    let old = inspect(&directory.0, path).unwrap();
    crate::provider_store::fail_next_commit();
    assert!(write(&directory.0, path, b"replacement").is_err());
    assert_eq!(fs::read(directory.0.join(path)).unwrap(), b"old");
    assert_eq!(inspect(&directory.0, path).unwrap(), old);
    assert_eq!(fs::read_dir(directory.0.join("rules")).unwrap().count(), 1);
    write(&directory.0, path, b"new").unwrap();
}

#[cfg(unix)]
#[test]
fn provider_store_rejects_invalid_paths_and_oversized_writes_before_creating_parents() {
    let directory = Directory::new();
    for path in [
        "",
        ".",
        "../private-provider-sentinel",
        "new/../private-provider-sentinel",
        "/private-provider-sentinel",
        "new/private-provider-sentinel\0",
        "new/private-provider-sentinel\n",
    ] {
        let error = write(&directory.0, Path::new(path), b"value").unwrap_err();
        assert!(!error.to_string().contains("private-provider-sentinel"));
        assert!(read(&directory.0, Path::new(path), 4).is_err());
        assert!(inspect(&directory.0, Path::new(path)).is_err());
    }
    for path in [format!("new/{}", "x".repeat(256)), "new/".repeat(300)] {
        assert!(write(&directory.0, Path::new(&path), b"value").is_err());
    }
    assert!(write(
        &directory.0,
        Path::new("new/cache"),
        &vec![0; 4 * 1024 * 1024 + 1]
    )
    .is_err());
    assert!(fs::read_dir(&directory.0).unwrap().next().is_none());
}

#[cfg(unix)]
#[test]
fn provider_store_parent_and_leaf_symlinks_cannot_escape_the_root() {
    use std::os::unix::fs::symlink;

    let directory = Directory::new();
    let outside = Directory::new();
    fs::write(outside.0.join("private-provider-sentinel"), b"outside").unwrap();
    symlink(&outside.0, directory.0.join("parent")).unwrap();
    symlink(
        outside.0.join("private-provider-sentinel"),
        directory.0.join("leaf"),
    )
    .unwrap();
    for path in [
        Path::new("parent/private-provider-sentinel"),
        Path::new("leaf"),
    ] {
        assert!(inspect(&directory.0, path).is_err());
        assert!(read(&directory.0, path, 100).is_err());
        let error = write(&directory.0, path, b"changed").unwrap_err();
        assert!(!error.to_string().contains("private-provider-sentinel"));
    }
    assert_eq!(
        fs::read(outside.0.join("private-provider-sentinel")).unwrap(),
        b"outside"
    );
    assert_eq!(fs::read_dir(&outside.0).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn provider_store_directories_and_fifos_are_rejected_without_blocking() {
    use std::time::Duration;

    let directory = Directory::new();
    fs::create_dir(directory.0.join("folder")).unwrap();
    let fifo = directory.0.join("fifo");
    nix::unistd::mkfifo(
        fifo.as_path(),
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    for path in [Path::new("folder"), Path::new("fifo")] {
        assert!(write(&directory.0, path, b"data").is_err());
    }
    let root = directory.0.clone();
    let (sent, received) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        for name in ["folder", "fifo"] {
            assert!(inspect(&root, Path::new(name)).is_err());
            assert!(read(&root, Path::new(name), 4096).is_err());
        }
        sent.send(()).unwrap();
    });
    received
        .recv_timeout(Duration::from_secs(2))
        .expect("FIFO must be opened nonblocking and rejected");
    thread.join().unwrap();
}

#[cfg(unix)]
#[test]
fn provider_store_stamp_detects_equal_length_changes_even_when_mtime_is_restored() {
    use std::io::Write;
    use std::time::{Duration, Instant};

    let directory = Directory::new();
    let path = Path::new("rules");
    fs::write(directory.0.join(path), b"first").unwrap();
    let before = inspect(&directory.0, path).unwrap();
    // Some Linux filesystems timestamp writes on the coarse kernel clock.
    // Establish a new filesystem tick before the one mutation under test.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        fs::write(directory.0.join("clock"), []).unwrap();
        let clock = inspect(&directory.0, Path::new("clock")).unwrap();
        if (clock.ctime, clock.ctime_nsec) != (before.ctime, before.ctime_nsec) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "filesystem clock did not advance"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(directory.0.join(path))
        .unwrap();
    file.write_all(b"other").unwrap();
    file.sync_all().unwrap();
    file.set_times(fs::FileTimes::new().set_modified(before.modified))
        .unwrap();
    let after = inspect(&directory.0, path).unwrap();
    assert_eq!(after.modified, before.modified);
    assert_eq!(
        (after.len, after.dev, after.ino),
        (before.len, before.dev, before.ino)
    );
    assert_ne!(
        (after.ctime, after.ctime_nsec),
        (before.ctime, before.ctime_nsec)
    );
    assert_ne!(after, before);
    let source = read(&directory.0, path, 5).unwrap();
    assert_eq!(source.bytes, b"other");
    assert_eq!(source.stamp, after);
}
