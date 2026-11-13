use super::*;
use crate::suffix::{AppendCount, SuffixScheme};
use tempfile::tempdir;

fn writer(path: &Path) -> io::Result<FileRotate<AppendCount>> {
    FileRotate::try_new(
        path,
        AppendCount::new(2),
        ContentLimit::Bytes(4),
        Compression::None,
        None,
    )
}

#[test]
fn constructor_returns_errors_for_invalid_paths_and_limits() {
    let dir = tempdir().unwrap();
    assert!(writer(dir.path()).is_err());
    let blocking = dir.path().join("blocking");
    fs::write(&blocking, b"x").unwrap();
    assert!(writer(&blocking.join("log")).is_err());
    assert!(FileRotate::try_new(
        dir.path().join("zero"),
        AppendCount::new(1),
        ContentLimit::Bytes(0),
        Compression::None,
        None
    )
    .is_err());
    assert!(AppendCount::new(2).try_scan_suffixes(&blocking).is_ok());
    assert!(AppendCount::new(2)
        .try_scan_suffixes(&blocking.join("missing"))
        .is_err());
}

#[test]
fn missing_directory_is_recreated_and_reopen_failures_propagate() {
    let dir = tempdir().unwrap();
    let logs = dir.path().join("logs");
    let path = logs.join("log");
    let mut output = writer(&path).unwrap();
    output.write_all(b"abc").unwrap();
    fs::remove_dir_all(&logs).unwrap();
    output.write_all(b"d").unwrap();
    output.flush().unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"d");
    fs::remove_dir_all(&logs).unwrap();
    fs::write(&logs, b"blocking").unwrap();
    assert!(output.write_all(b"e").is_err());
}

#[test]
fn rotation_collision_and_suffix_overflow_return_errors() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("log");
    let mut output = writer(&path).unwrap();
    fs::create_dir(dir.path().join("log.1")).unwrap();
    assert!(output.rotate().is_err());
    assert_eq!(fs::read(&path).unwrap(), b"");
    let mut suffix = AppendCount::new(2);
    assert!(suffix.rotate_file(&path, None, &Some(usize::MAX)).is_err());
}

#[cfg(unix)]
#[test]
fn constructor_and_reopen_reject_nonregular_files() {
    use std::os::unix::fs::symlink;
    let dir = tempdir().unwrap();
    let path = dir.path().join("log");
    let target = dir.path().join("target");
    fs::write(&target, b"untouched").unwrap();
    symlink(&target, &path).unwrap();
    assert!(writer(&path).is_err());
    fs::remove_file(&path).unwrap();
    let mut output = writer(&path).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(output.write_all(b"x").is_err());
    assert_eq!(fs::read(&target).unwrap(), b"untouched");
}

#[cfg(unix)]
#[test]
fn supplied_open_options_preserve_custom_flags() {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = tempdir().unwrap();
    let path = dir.path().join("log");
    fs::write(&path, b"existing").unwrap();
    let mut options = OpenOptions::new();
    options
        .read(true)
        .create(true)
        .append(true)
        .custom_flags(libc::O_EXCL);
    assert!(FileRotate::try_new(
        &path,
        AppendCount::new(2),
        ContentLimit::Bytes(4),
        Compression::None,
        Some(options)
    )
    .is_err());
    assert_eq!(fs::read(path).unwrap(), b"existing");
}
