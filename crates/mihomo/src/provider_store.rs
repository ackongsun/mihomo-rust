use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use md5::{Digest, Md5};
use mihomo_config::{RuleProviderConfig, RuleProviderType};

const MAXIMUM_SOURCE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub modified: SystemTime,
    pub len: u64,
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub ctime: i64,
    #[cfg(unix)]
    pub ctime_nsec: i64,
}

pub(crate) struct SourceFile {
    pub bytes: Vec<u8>,
    pub modified: SystemTime,
    pub stamp: FileStamp,
}

impl std::fmt::Debug for SourceFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SourceFile")
            .field("bytes", &self.bytes.len())
            .field("stamp", &self.stamp)
            .finish_non_exhaustive()
    }
}

pub(crate) fn relative_path(config: &RuleProviderConfig) -> Option<PathBuf> {
    match config.kind {
        RuleProviderType::Inline => None,
        RuleProviderType::File => config
            .path
            .as_deref()
            .filter(|path| !path.is_empty())
            .map(PathBuf::from),
        RuleProviderType::Http => {
            if let Some(path) = config.path.as_deref().filter(|path| !path.is_empty()) {
                Some(PathBuf::from(path))
            } else {
                config.url.as_ref().map(|url| {
                    PathBuf::from("rules").join(format!("{:x}", Md5::digest(url.as_bytes())))
                })
            }
        }
    }
}

#[cfg(unix)]
use nix::{
    errno::Errno,
    fcntl::{openat, renameat, AtFlags, OFlag},
    sys::stat::{fstatat, mkdirat, Mode, SFlag},
    unistd::{unlinkat, UnlinkatFlags},
};
#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::fs::{File, Metadata, OpenOptions};
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
};
#[cfg(unix)]
use std::path::Component;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
static NEXT_TEMPORARY: AtomicUsize = AtomicUsize::new(0);

#[cfg(unix)]
impl FileStamp {
    fn from_metadata(metadata: &Metadata) -> io::Result<Self> {
        if !metadata.is_file() {
            return Err(invalid("provider source must be a regular file"));
        }
        Ok(Self {
            modified: metadata.modified()?,
            len: metadata.len(),
            dev: metadata.dev(),
            ino: metadata.ino(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        })
    }
}

#[cfg(unix)]
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(unix)]
fn components(relative: &Path) -> io::Result<Vec<CString>> {
    let text = relative
        .to_str()
        .ok_or_else(|| invalid("invalid provider relative path"))?;
    if text.is_empty() || text.len() > 1024 || text.chars().any(char::is_control) {
        return Err(invalid("invalid provider relative path"));
    }
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) if name.as_bytes().len() <= 255 => {
                parts.push(
                    CString::new(name.as_bytes())
                        .map_err(|_| invalid("invalid provider relative path"))?,
                );
            }
            Component::CurDir => {}
            _ => return Err(invalid("invalid provider relative path")),
        }
    }
    if parts.is_empty() {
        return Err(invalid("provider relative path requires a filename"));
    }
    Ok(parts)
}

#[cfg(unix)]
fn open_at(parent: &File, name: &CString, flags: OFlag, mode: Mode) -> io::Result<File> {
    openat(parent, name.as_c_str(), flags | OFlag::O_CLOEXEC, mode)
        .map(File::from)
        .map_err(io::Error::from)
}

#[cfg(unix)]
fn parent(root: &Path, relative: &Path, create: bool) -> io::Result<(File, CString)> {
    // Complete lexical validation precedes any mkdir or temporary creation.
    let mut parts = components(relative)?;
    let leaf = parts.pop().expect("validated nonempty components");
    let root = root.canonicalize()?;
    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags((flags | OFlag::O_CLOEXEC).bits())
        .open(root)?;
    for component in parts {
        directory = match open_at(
            &directory,
            &component,
            flags | OFlag::O_RDONLY,
            Mode::empty(),
        ) {
            Ok(next) => next,
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                match mkdirat(&directory, component.as_c_str(), Mode::S_IRWXU) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                open_at(
                    &directory,
                    &component,
                    flags | OFlag::O_RDONLY,
                    Mode::empty(),
                )?
            }
            Err(error) => return Err(error),
        };
    }
    Ok((directory, leaf))
}

#[cfg(unix)]
fn open_source(root: &Path, relative: &Path) -> io::Result<(File, FileStamp)> {
    let (directory, leaf) = parent(root, relative, false)?;
    let file = open_at(
        &directory,
        &leaf,
        OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW,
        Mode::empty(),
    )?;
    let stamp = FileStamp::from_metadata(&file.metadata()?)?;
    Ok((file, stamp))
}

#[cfg(unix)]
pub(crate) fn inspect(root: &Path, relative: &Path) -> io::Result<FileStamp> {
    Ok(open_source(root, relative)?.1)
}

#[cfg(unix)]
pub(crate) fn read(root: &Path, relative: &Path, limit: usize) -> io::Result<SourceFile> {
    if limit == 0 || limit > MAXIMUM_SOURCE_BYTES {
        return Err(invalid("invalid provider source limit"));
    }
    let maximum = limit + 1;
    let (file, before) = open_source(root, relative)?;
    if before.len > limit as u64 {
        return Err(invalid("provider source exceeds the byte limit"));
    }
    let mut source = file.take(maximum as u64);
    let mut bytes = Vec::new();
    let mut block = [0; 8192];
    loop {
        let count = source.read(&mut block)?;
        if count == 0 {
            break;
        }
        let length = bytes.len() + count;
        if length > limit {
            return Err(invalid("provider source exceeds the byte limit"));
        }
        if length > bytes.capacity() {
            let capacity = bytes
                .capacity()
                .saturating_mul(2)
                .max(8192)
                .max(length)
                .min(maximum);
            bytes
                .try_reserve_exact(capacity - bytes.len())
                .map_err(|_| io::Error::other("cannot allocate provider source buffer"))?;
            if bytes.capacity() > maximum {
                return Err(io::Error::other(
                    "provider source allocation exceeds the byte limit",
                ));
            }
        }
        bytes.extend_from_slice(&block[..count]);
    }
    let file = source.into_inner();
    let stamp = FileStamp::from_metadata(&file.metadata()?)?;
    if stamp != before || stamp.len != bytes.len() as u64 {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "provider source changed while reading",
        ));
    }
    Ok(SourceFile {
        bytes,
        modified: stamp.modified,
        stamp,
    })
}

#[cfg(unix)]
fn check_target(directory: &File, leaf: &CString) -> io::Result<()> {
    let metadata = match fstatat(directory, leaf.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(metadata) => metadata,
        Err(Errno::ENOENT) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if SFlag::from_bits_truncate(metadata.st_mode) != SFlag::S_IFREG {
        return Err(invalid("provider cache target must be a regular file"));
    }
    Ok(())
}

/// The returned stamp precedes rename; rename itself can advance its ctime.
/// Its modification time, size and file identity describe the committed file.
#[cfg(unix)]
pub(crate) fn write(root: &Path, relative: &Path, bytes: &[u8]) -> io::Result<FileStamp> {
    if bytes.len() > MAXIMUM_SOURCE_BYTES {
        return Err(invalid("provider source exceeds the byte limit"));
    }
    let (directory, leaf) = parent(root, relative, true)?;
    check_target(&directory, &leaf)?;
    let mut temporary = None;
    for _ in 0..64 {
        let name = CString::new(format!(
            ".mihomo-rule-provider-{}-{}.tmp",
            std::process::id(),
            NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
        ))
        .expect("generated ASCII temporary name");
        match open_at(
            &directory,
            &name,
            OFlag::O_WRONLY
                | OFlag::O_CREAT
                | OFlag::O_EXCL
                | OFlag::O_NONBLOCK
                | OFlag::O_NOFOLLOW,
            Mode::S_IRUSR | Mode::S_IWUSR,
        ) {
            Ok(file) => {
                temporary = Some((name, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let (name, mut file) = temporary.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "provider temporary-file slots exhausted",
        )
    })?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        let stamp = FileStamp::from_metadata(&file.metadata()?)?;
        check_target(&directory, &leaf)?;
        #[cfg(test)]
        if FAIL_NEXT_COMMIT.with(|failure| failure.replace(false)) {
            return Err(io::Error::other("synthetic provider commit failure"));
        }
        renameat(&directory, name.as_c_str(), &directory, leaf.as_c_str())
            .map_err(io::Error::from)?;
        // Rename is the final fallible operation: returning an error after it
        // would incorrectly report an unchanged cache to the runtime owner.
        Ok(stamp)
    })();
    if result.is_err() {
        let _ = unlinkat(&directory, name.as_c_str(), UnlinkatFlags::NoRemoveDir);
    }
    result
}

#[cfg(all(test, unix))]
thread_local! {
    static FAIL_NEXT_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, unix))]
pub(crate) fn fail_next_commit() {
    FAIL_NEXT_COMMIT.with(|failure| failure.set(true));
}

#[cfg(not(unix))]
pub(crate) fn inspect(_root: &Path, _relative: &Path) -> io::Result<FileStamp> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "provider filesystem storage requires Unix",
    ))
}

#[cfg(not(unix))]
pub(crate) fn read(_root: &Path, _relative: &Path, _limit: usize) -> io::Result<SourceFile> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "provider filesystem storage requires Unix",
    ))
}

#[cfg(not(unix))]
pub(crate) fn write(_root: &Path, _relative: &Path, _bytes: &[u8]) -> io::Result<FileStamp> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "provider filesystem storage requires Unix",
    ))
}
