//! A shared rotating sink; the existing tracing worker owns its cloned writer.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use file_rotate::{compression::Compression, suffix::AppendCount, ContentLimit, FileRotate};

const MAX_NUMERIC_BACKUPS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) path: PathBuf,
    pub(crate) max_size: u64,
    pub(crate) backups: usize,
}

pub(crate) struct Prepared {
    settings: Settings,
}

struct State {
    writer: FileRotate<AppendCount>,
    settings: Settings,
}

#[derive(Clone)]
pub(crate) struct Writer {
    state: Arc<Mutex<State>>,
}

impl Writer {
    pub(crate) fn path(&self) -> io::Result<PathBuf> {
        Ok(self.lock()?.settings.path.clone())
    }

    pub(crate) fn open(settings: Settings) -> io::Result<Self> {
        let settings = preflight(settings).map_err(redact)?;
        let writer = open_rotator(&settings).map_err(redact)?;
        Ok(Self {
            state: Arc::new(Mutex::new(State { writer, settings })),
        })
    }

    pub(crate) fn prepare(&self, settings: Settings) -> io::Result<Prepared> {
        // Serialize preflight opens with writes and rotation, including parent aliases.
        let _state = self.lock()?;
        let settings = preflight(settings).map_err(redact)?;
        Ok(Prepared { settings })
    }

    pub(crate) fn commit(
        &self,
        prepared: Prepared,
        apply_filter: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let mut state = self.lock()?;
        // Construct only while the worker is suspended. In particular, two
        // rotators must never mutate the same file family concurrently.
        let settings = preflight(prepared.settings).map_err(redact)?;
        if state.settings == settings {
            return apply_filter().map_err(redact);
        }
        let replacement = open_rotator(&settings).map_err(redact)?;
        apply_filter().map_err(redact)?;
        *state = State {
            writer: replacement,
            settings,
        };
        Ok(())
    }

    fn lock(&self) -> io::Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("log writer is unavailable"))
    }
}

impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.lock()?.writer.write(bytes).map_err(redact)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.lock()?.writer.flush().map_err(redact)
    }
}

fn open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).create(true).append(true);
    #[cfg(unix)]
    {
        use nix::fcntl::OFlag;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits());
    }
    options
}

fn open_rotator(settings: &Settings) -> io::Result<FileRotate<AppendCount>> {
    FileRotate::try_new(
        &settings.path,
        AppendCount::new(settings.backups),
        ContentLimit::Bytes(usize::try_from(settings.max_size).map_err(|_| invalid())?),
        Compression::None,
        Some(open_options()),
    )
}

fn preflight(mut settings: Settings) -> io::Result<Settings> {
    if settings.max_size == 0
        || settings.max_size > usize::MAX as u64
        || settings.backups > MAX_NUMERIC_BACKUPS
    {
        return Err(invalid());
    }
    let filename = settings.path.file_name().ok_or_else(invalid)?.to_owned();
    let parent = settings
        .path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    // OpenWrt commonly aliases /var/log. Resolve its parent while retaining
    // no-follow protection for the base file and every numeric backup.
    settings.path = fs::canonicalize(parent)?.join(filename);
    match fs::symlink_metadata(&settings.path) {
        Ok(metadata) => {
            validate_metadata(&metadata)?;
            // Existing leaf case determines the original backup family on
            // case-insensitive filesystems. Do not create a base before scanning.
            settings.path = fs::canonicalize(&settings.path)?;
            validate_existing(&settings.path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let base_filename = settings
        .path
        .file_name()
        .ok_or_else(invalid)?
        .as_encoded_bytes();
    let mut backups = BTreeSet::new();
    for entry in fs::read_dir(settings.path.parent().ok_or_else(invalid)?)? {
        let entry = entry?;
        let filename = entry.file_name();
        let filename = filename.as_encoded_bytes();
        let (filename, canonical_compression) = match split_extension(filename) {
            Some((stem, extension)) if crate::log_resources::names_equal(extension, b"gz") => {
                (stem, extension == b"gz")
            }
            _ => (filename, true),
        };
        let Some((prefix, suffix)) = split_extension(filename) else {
            continue;
        };
        if !crate::log_resources::names_equal(base_filename, prefix) {
            continue;
        }
        let Ok(suffix) = std::str::from_utf8(suffix) else {
            continue;
        };
        let numeric = suffix.strip_prefix('+').unwrap_or(suffix);
        if numeric.is_empty() || !numeric.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        // The library scans byte-exact prefixes and `.gz`. Reject filesystem
        // aliases it would miss instead of acknowledging an unusable log sink.
        if prefix != base_filename || !canonical_compression {
            return Err(invalid());
        }
        let number = suffix.parse::<usize>().map_err(|_| invalid())?;
        if number == 0 || number == usize::MAX || number.to_string() != suffix {
            return Err(invalid());
        }
        if !backups.insert(number) || backups.len() > MAX_NUMERIC_BACKUPS {
            return Err(invalid());
        }
        validate_existing(&entry.path())?;
    }
    validate_existing(&settings.path)?;
    let file = open_options().open(&settings.path)?;
    let opened_metadata = file.metadata()?;
    validate_metadata(&opened_metadata)?;
    let canonical = fs::canonicalize(&settings.path)?;
    // Resolve existing leaf case as well as the parent, so case aliases keep
    // rotating the original backup family on case-insensitive filesystems.
    validate_existing(&settings.path)?;
    let canonical_metadata = fs::symlink_metadata(&canonical)?;
    validate_metadata(&canonical_metadata)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_metadata.dev() != canonical_metadata.dev()
            || opened_metadata.ino() != canonical_metadata.ino()
        {
            return Err(invalid());
        }
    }
    settings.path = canonical;
    Ok(settings)
}

fn split_extension(filename: &[u8]) -> Option<(&[u8], &[u8])> {
    let dot = filename.iter().rposition(|byte| *byte == b'.')?;
    Some((&filename[..dot], &filename[dot + 1..]))
}

fn validate_existing(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_metadata(&metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn validate_metadata(metadata: &fs::Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() > 1 {
            return Err(invalid());
        }
    }
    Ok(())
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid log file settings or type",
    )
}

fn redact(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), "log file operation failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "mihomo-sink-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }
        fn settings(&self, name: &str) -> Settings {
            Settings {
                path: self.0.join(name),
                max_size: 8,
                backups: 2,
            }
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn path_and_same_path_settings_publish_only_after_filter_succeeds() {
        let dir = Temp::new();
        let original = dir.settings("old");
        let mut writer = Writer::open(original.clone()).unwrap();
        writer.write_all(b"before").unwrap();
        let next = dir.settings("new");
        let prepared = writer.prepare(next.clone()).unwrap();
        assert!(writer
            .commit(prepared, || Err(io::Error::other("filter")))
            .is_err());
        assert_eq!(writer.state.lock().unwrap().settings, original);
        writer.write_all(b"x").unwrap();
        assert_eq!(fs::read(&original.path).unwrap(), b"beforex");
        assert!(fs::read(&next.path).unwrap().is_empty());
        let prepared = writer.prepare(next.clone()).unwrap();
        writer.commit(prepared, || Ok(())).unwrap();
        writer.write_all(b"12345678").unwrap();
        let mut smaller = next.clone();
        smaller.max_size = 4;
        smaller.backups = 1;
        let prepared = writer.prepare(smaller.clone()).unwrap();
        assert_eq!(fs::read(&next.path).unwrap(), b"12345678");
        writer.commit(prepared, || Ok(())).unwrap();
        assert_eq!(fs::read(&next.path).unwrap(), b"12345678");
        writer.write_all(b"9").unwrap();
        writer.flush().unwrap();
        assert_eq!(fs::read(&next.path).unwrap(), b"9");
        assert_eq!(
            fs::read(next.path.with_file_name("new.1")).unwrap(),
            b"12345678"
        );
        assert_eq!(writer.state.lock().unwrap().settings, smaller);
    }

    #[test]
    fn failed_commit_and_prepare_preserve_active_writer() {
        let dir = Temp::new();
        let settings = dir.settings("old");
        let mut writer = Writer::open(settings.clone()).unwrap();
        let next = dir.settings("next");
        let prepared = writer.prepare(next.clone()).unwrap();
        fs::remove_file(&next.path).unwrap();
        fs::create_dir(&next.path).unwrap();
        let mut called = false;
        assert!(writer
            .commit(prepared, || {
                called = true;
                Ok(())
            })
            .is_err());
        assert!(!called);
        assert!(writer.prepare(next).is_err());
        writer.write_all(b"ok").unwrap();
        assert_eq!(fs::read(&settings.path).unwrap(), b"ok");
    }

    #[test]
    fn numeric_family_is_bounded_and_canonical() {
        for suffix in [
            "0",
            "01",
            "+1",
            "01.gz",
            &usize::MAX.to_string(),
            "99999999999999999999999999999999999999999",
        ] {
            let dir = Temp::new();
            fs::write(dir.0.join(format!("log.{suffix}")), b"backup").unwrap();
            assert!(Writer::open(dir.settings("log")).is_err(), "{suffix}");
        }
        let dir = Temp::new();
        for n in 1..=256 {
            fs::write(dir.0.join(format!("log.{n}")), b"x").unwrap();
        }
        assert!(Writer::open(dir.settings("log")).is_ok());
        fs::write(dir.0.join("log.257.gz"), b"x").unwrap();
        assert!(Writer::open(dir.settings("log")).is_err());
    }

    #[test]
    fn reject_duplicate_numeric_backup_representations() {
        let dir = Temp::new();
        fs::write(dir.0.join("log.1"), b"plain").unwrap();
        fs::write(dir.0.join("log.1.gz"), b"compressed").unwrap();
        assert!(Writer::open(dir.settings("log")).is_err());
        assert!(!dir.0.join("log").exists());
        assert_eq!(fs::read(dir.0.join("log.1")).unwrap(), b"plain");
        assert_eq!(fs::read(dir.0.join("log.1.gz")).unwrap(), b"compressed");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn case_alias_retains_existing_base_and_backup_family() {
        let dir = Temp::new();
        let original = dir.settings("core.log");
        fs::write(&original.path, b"12345678").unwrap();
        fs::write(dir.0.join("core.log.1"), b"older").unwrap();
        let alias = dir.settings("CORE.log");
        // APFS also supports case-sensitive volumes, where these are distinct files.
        if !alias.path.try_exists().unwrap() {
            return;
        }
        let mut writer = Writer::open(original.clone()).unwrap();
        let prepared = writer.prepare(alias).unwrap();
        writer.commit(prepared, || Ok(())).unwrap();
        assert_eq!(writer.state.lock().unwrap().settings.path, original.path);
        writer.write_all(b"x").unwrap();
        writer.flush().unwrap();
        assert_eq!(fs::read(&original.path).unwrap(), b"x");
        assert_eq!(fs::read(dir.0.join("core.log.1")).unwrap(), b"12345678");
        assert_eq!(fs::read(dir.0.join("core.log.2")).unwrap(), b"older");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reject_backup_case_and_unicode_aliases_without_creating_or_changing_logs() {
        for backup_name in ["É.log.1", "e\u{301}.log.1", "é.log.1.GZ"] {
            for existing_base in [false, true] {
                let dir = Temp::new();
                let settings = dir.settings("é.log");
                if existing_base {
                    fs::write(&settings.path, b"base").unwrap();
                }
                let backup = dir.0.join(backup_name);
                fs::write(&backup, b"backup").unwrap();
                assert!(Writer::open(settings.clone()).is_err(), "{backup_name}");
                assert_eq!(fs::read(&backup).unwrap(), b"backup");
                if existing_base {
                    assert_eq!(fs::read(&settings.path).unwrap(), b"base");
                } else {
                    assert!(!settings.path.exists());
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn distinct_case_backup_names_remain_unrelated() {
        let dir = Temp::new();
        fs::write(dir.0.join("LOG.1"), b"unrelated").unwrap();
        fs::write(dir.0.join("log.1.GZ"), b"unrelated-compression").unwrap();
        assert!(Writer::open(dir.settings("log")).is_ok());
        assert_eq!(fs::read(dir.0.join("LOG.1")).unwrap(), b"unrelated");
        assert_eq!(
            fs::read(dir.0.join("log.1.GZ")).unwrap(),
            b"unrelated-compression"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reject_links_and_nonregular_family_but_allow_parent_aliases() {
        use std::os::unix::fs::symlink;
        for name in ["log", "log.200", "log.201.gz"] {
            let dir = Temp::new();
            let target = dir.0.join("target");
            fs::write(&target, b"untouched").unwrap();
            let path = dir.0.join(name);
            symlink(&target, &path).unwrap();
            assert!(Writer::open(dir.settings("log")).is_err());
            fs::remove_file(&path).unwrap();
            fs::hard_link(&target, &path).unwrap();
            assert!(Writer::open(dir.settings("log")).is_err());
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            assert!(Writer::open(dir.settings("log")).is_err());
            fs::remove_dir(&path).unwrap();
            nix::unistd::mkfifo(
                &path,
                nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
            )
            .unwrap();
            assert!(Writer::open(dir.settings("log")).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"untouched");
        }
        let dir = Temp::new();
        fs::create_dir(dir.0.join("actual")).unwrap();
        symlink(dir.0.join("actual"), dir.0.join("alias")).unwrap();
        let mut writer = Writer::open(dir.settings("alias/log")).unwrap();
        writer.write_all(b"ok").unwrap();
        assert_eq!(
            writer.state.lock().unwrap().settings.path,
            dir.0.join("actual/log")
        );
        assert_eq!(fs::read(dir.0.join("actual/log")).unwrap(), b"ok");
    }

    #[test]
    fn clones_serialize_writes_with_commit() {
        let dir = Temp::new();
        let old = dir.settings("old");
        let next = dir.settings("new");
        let mut writer = Writer::open(old.clone()).unwrap();
        let prepared = writer.prepare(next.clone()).unwrap();
        let clone = writer.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (continue_tx, continue_rx) = std::sync::mpsc::channel();
        let switching = std::thread::spawn(move || {
            clone.commit(prepared, || {
                entered_tx.send(()).unwrap();
                continue_rx.recv().unwrap();
                Ok(())
            })
        });
        entered_rx.recv().unwrap();
        assert!(writer.state.try_lock().is_err());
        continue_tx.send(()).unwrap();
        switching.join().unwrap().unwrap();
        writer.write_all(b"after").unwrap();
        assert!(fs::read(&old.path).unwrap().is_empty());
        assert_eq!(fs::read(&next.path).unwrap(), b"after");
    }
}
