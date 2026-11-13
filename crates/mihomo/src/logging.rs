//! Library-owned size rotation and asynchronous tracing output.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use file_rotate::{compression::Compression, suffix::AppendCount, ContentLimit, FileRotate};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{layer::SubscriberExt, EnvFilter, Layer};

pub fn init(
    path: PathBuf,
    max_size: u64,
    backups: usize,
    filter: EnvFilter,
) -> Result<WorkerGuard> {
    let file = open_writer(path, max_size, backups)?;
    let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(1024)
        .lossy(true)
        .finish(file);
    let subscriber = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer)
                .with_ansi(false)
                .with_target(true)
                .with_filter(filter),
        )
        .with(mihomo_log::layer(mihomo_log::LogBus::global()));
    tracing::subscriber::set_global_default(subscriber).context("installing tracing subscriber")?;
    Ok(guard)
}

fn open_writer(path: PathBuf, max_size: u64, backups: usize) -> Result<FileRotate<AppendCount>> {
    let path = if path
        .parent()
        .is_some_and(|parent| parent.as_os_str().is_empty())
    {
        Path::new(".").join(path)
    } else {
        path
    };
    // FileRotate does not return constructor I/O errors. Check the required
    // resources first so ordinary startup failures propagate without panicking.
    let preflight = || -> io::Result<()> {
        let parent = path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let prefix = format!(
            "{}.",
            path.file_name().unwrap_or_default().to_string_lossy()
        );
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(suffix) = name.strip_prefix(&prefix) {
                let suffix = suffix.strip_suffix(".gz").unwrap_or(suffix);
                if suffix.parse::<usize>().is_ok() && !entry.file_type()?.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid log backup type",
                    ));
                }
            }
        }
        OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)?;
        Ok(())
    };
    preflight().map_err(|error| io::Error::new(error.kind(), "opening log file failed"))?;
    Ok(FileRotate::new(
        path,
        AppendCount::new(backups),
        ContentLimit::Bytes(max_size as usize),
        Compression::None,
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "mihomo-file-rotate-{}-{}",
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

    #[test]
    fn library_splits_at_the_byte_limit_and_keeps_the_configured_backups() {
        let directory = Directory::new();
        let path = directory.0.join("core.log");
        let mut writer = open_writer(path.clone(), 8, 2).unwrap();
        writer.write_all(b"aaaaaaaabbbbbbbbccccccccdddd").unwrap();
        writer.flush().unwrap();
        assert_eq!(
            fs::read(directory.0.join("core.log.1")).unwrap(),
            b"cccccccc"
        );
        assert_eq!(
            fs::read(directory.0.join("core.log.2")).unwrap(),
            b"bbbbbbbb"
        );
        assert_eq!(fs::read(path).unwrap(), b"dddd");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 3);
    }

    #[test]
    fn zero_backups_keeps_only_the_active_file() {
        let directory = Directory::new();
        let path = directory.0.join("core.log");
        let mut writer = open_writer(path.clone(), 8, 0).unwrap();
        writer.write_all(b"12345678tail").unwrap();
        writer.flush().unwrap();
        assert_eq!(fs::read(path).unwrap(), b"tail");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    }

    #[test]
    fn existing_bytes_are_appended_and_count_toward_the_limit() {
        let directory = Directory::new();
        let path = directory.0.join("core.log");
        fs::write(&path, b"123456").unwrap();
        let mut writer = open_writer(path.clone(), 8, 1).unwrap();
        writer.write_all(b"789next").unwrap();
        writer.flush().unwrap();
        assert_eq!(
            fs::read(directory.0.join("core.log.1")).unwrap(),
            b"12345678"
        );
        assert_eq!(fs::read(path).unwrap(), b"9next");
    }

    #[test]
    fn open_preflight_returns_redacted_errors_instead_of_library_panics() {
        let directory = Directory::new();
        let path = directory.0.join("private-log-path");
        fs::create_dir(&path).unwrap();
        let error = open_writer(path, 8, 1).err().unwrap();
        assert!(!format!("{error:#}").contains("private-log-path"));
        let parent = directory.0.join("private-parent");
        fs::write(&parent, b"not a directory").unwrap();
        let error = open_writer(parent.join("core.log"), 8, 1).err().unwrap();
        assert!(!format!("{error:#}").contains("private-parent"));
    }

    #[test]
    fn missing_parent_directories_are_created_without_altering_literal_names() {
        let directory = Directory::new();
        let path = directory.0.join("nested").join("core{}.log");
        let mut writer = open_writer(path.clone(), 8, 1).unwrap();
        writer.write_all(b"literal").unwrap();
        writer.flush().unwrap();
        assert_eq!(fs::read(path).unwrap(), b"literal");
    }

    #[test]
    fn backup_directory_conflicts_are_rejected_before_library_rotation() {
        for suffix in [".1", ".2.gz"] {
            let directory = Directory::new();
            let path = directory.0.join("core.log");
            fs::create_dir(directory.0.join(format!("core.log{suffix}"))).unwrap();
            let error = open_writer(path.clone(), 8, 2).err().unwrap();
            assert!(!format!("{error:#}").contains("core.log"));
            assert!(!path.exists());
        }
    }

    #[test]
    fn tracing_worker_drains_formatted_utf8_records_on_shutdown() {
        let directory = Directory::new();
        let path = directory.0.join("core.log");
        let file = open_writer(path.clone(), 65536, 2).unwrap();
        let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .buffered_lines_limit(1024)
            .lossy(true)
            .finish(file);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(writer)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(value = 42, "中文日志");
            tracing::warn!("last record");
        });
        drop(guard);
        let text = fs::read_to_string(path).unwrap();
        assert!(text.contains("中文日志"));
        assert!(text.contains("value=42"));
        assert!(text.contains("last record"));
        assert_eq!(text.lines().count(), 2);
    }
}
