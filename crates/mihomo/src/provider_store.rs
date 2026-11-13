use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use md5::{Digest, Md5};
use mihomo_config::{RuleProviderConfig, RuleProviderType};

const MAXIMUM_SOURCE_BYTES: usize = 4 * 1024 * 1024;

/// Sources are relative to the private staging root; targets are relative to
/// the live configuration root. Neither path may traverse a symlink.
#[derive(Clone)]
pub(crate) struct Replacement<'a> {
    pub source: ReplacementSource<'a>,
    pub target: PathBuf,
}

#[derive(Clone)]
pub(crate) enum ReplacementSource<'a> {
    File {
        path: PathBuf,
        hash: [u8; 32],
        limit: usize,
    },
    Bytes(&'a [u8]),
}

#[derive(Debug)]
struct RecoveryRequired;

impl std::fmt::Display for RecoveryRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("provider cache recovery required; further writes must stop")
    }
}

impl std::error::Error for RecoveryRequired {}

pub(crate) fn is_recovery_required(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|error| error.is::<RecoveryRequired>())
}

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
use std::io::{Read, Seek, SeekFrom, Write};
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

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ActivationState {
    Prepared,
    Applying,
    Applied,
    RolledBack,
    RecoveryRequired,
    Finished,
}

#[cfg(unix)]
struct ReplacementFile {
    path: PathBuf,
    directory: File,
    leaf: CString,
    temporary: CString,
    backup: CString,
    original: Option<FileStamp>,
    replacement: Option<FileStamp>,
    old_moved: bool,
    installed: bool,
}

#[cfg(unix)]
struct CreatedDirectory {
    parent: File,
    name: CString,
    identity: (u64, u64),
}

/// All live renames are explicit and synchronous. The caller must hold its
/// publication fence through apply and, if publication fails, rollback.
/// Dropping an applied transaction preserves its recovery material rather
/// than silently changing live files after the caller releases that fence.
#[cfg(unix)]
pub(crate) struct Activation {
    root: PathBuf,
    recovery: PathBuf,
    files: Vec<ReplacementFile>,
    created: Vec<CreatedDirectory>,
    stamps: Vec<FileStamp>,
    state: ActivationState,
}

#[cfg(unix)]
fn identity(file: &File) -> io::Result<(u64, u64)> {
    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(unix)]
fn target_stamp(directory: &File, leaf: &CString) -> io::Result<Option<FileStamp>> {
    match open_at(
        directory,
        leaf,
        OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(file) => FileStamp::from_metadata(&file.metadata()?).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn activation_slot(directory: &File, suffix: &str) -> io::Result<(CString, File)> {
    for _ in 0..64 {
        let name = CString::new(format!(
            ".mihomo-rule-provider-{}-{}.{suffix}",
            std::process::id(),
            NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
        ))
        .expect("generated ASCII temporary name");
        match open_at(
            directory,
            &name,
            OFlag::O_WRONLY
                | OFlag::O_CREAT
                | OFlag::O_EXCL
                | OFlag::O_NONBLOCK
                | OFlag::O_NOFOLLOW,
            Mode::S_IRUSR | Mode::S_IWUSR,
        ) {
            Ok(file) => return Ok((name, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "provider temporary-file slots exhausted",
    ))
}

#[cfg(unix)]
fn verify_source(
    source: &mut File,
    expected: FileStamp,
    limit: usize,
    expected_hash: &[u8; 32],
    mut output: Option<&mut File>,
) -> io::Result<()> {
    source.seek(SeekFrom::Start(0))?;
    if FileStamp::from_metadata(&source.metadata()?)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "staged provider source changed",
        ));
    }
    let mut hash = blake3::Hasher::new();
    let mut total = 0;
    let mut block = [0; 8192];
    loop {
        let count = source.read(&mut block)?;
        if count == 0 {
            break;
        }
        total += count;
        if total > limit {
            return Err(invalid("provider source exceeds the byte limit"));
        }
        hash.update(&block[..count]);
        if let Some(output) = output.as_mut() {
            output.write_all(&block[..count])?;
        }
    }
    if expected.len != total as u64
        || FileStamp::from_metadata(&source.metadata()?)? != expected
        || hash.finalize().as_bytes() != expected_hash
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged provider source verification failed",
        ));
    }
    Ok(())
}

#[cfg(unix)]
impl Activation {
    pub(crate) fn prepare(
        root: &Path,
        staging_root: &Path,
        plans: &[Replacement<'_>],
    ) -> io::Result<Self> {
        // 64 providers, each at most 4 MiB. Old caches are renamed, never
        // copied or retained in memory, and need not satisfy the new limit.
        if plans.len() > 65 {
            return Err(invalid("too many provider cache replacements"));
        }
        let mut total = 0_u64;
        let mut files = 0;
        let mut byte_sources = 0;
        let mut sources = Vec::with_capacity(plans.len());
        for plan in plans {
            components(&plan.target)?;
            match &plan.source {
                ReplacementSource::File { path, hash, limit } => {
                    files += 1;
                    if files > 64 || *limit == 0 || *limit > MAXIMUM_SOURCE_BYTES {
                        return Err(invalid("invalid provider activation source limit"));
                    }
                    let (mut source, stamp) = open_source(staging_root, path)?;
                    if stamp.len > *limit as u64 {
                        return Err(invalid("provider source exceeds the byte limit"));
                    }
                    total = total
                        .checked_add(stamp.len)
                        .filter(|total| *total <= 64 * MAXIMUM_SOURCE_BYTES as u64)
                        .ok_or_else(|| invalid("provider activation exceeds the byte limit"))?;
                    verify_source(&mut source, stamp, *limit, hash, None)?;
                    sources.push(Some((source, stamp)));
                }
                ReplacementSource::Bytes(bytes) => {
                    byte_sources += 1;
                    if byte_sources > 1 || bytes.len() > 512 * 1024 {
                        return Err(invalid("selected cache exceeds the byte limit"));
                    }
                    sources.push(None);
                }
            }
        }
        let root = root.canonicalize()?;
        let recovery = nix::unistd::mkdtemp(&root.join(".mihomo-provider-activation-XXXXXX"))?;
        let mut activation = Self {
            root,
            recovery,
            files: Vec::with_capacity(plans.len()),
            created: Vec::new(),
            stamps: Vec::with_capacity(plans.len()),
            state: ActivationState::Prepared,
        };
        let mut targets = std::collections::HashSet::new();
        for (plan, source) in plans.iter().zip(sources) {
            let (directory, leaf) = activation.parent(&plan.target)?;
            let directory_identity = identity(&directory)?;
            if !targets.insert((directory_identity, leaf.clone())) {
                return Err(invalid("duplicate provider cache target"));
            }
            let original = target_stamp(&directory, &leaf)?;
            let (temporary, mut output) = activation_slot(&directory, "new")?;
            let (backup, _) = match activation_slot(&directory, "backup") {
                Ok(slot) => slot,
                Err(error) => {
                    let _ = unlinkat(&directory, temporary.as_c_str(), UnlinkatFlags::NoRemoveDir);
                    return Err(error);
                }
            };
            activation.files.push(ReplacementFile {
                path: plan.target.clone(),
                directory,
                leaf,
                temporary,
                backup,
                original,
                replacement: None,
                old_moved: false,
                installed: false,
            });
            match (&plan.source, source) {
                (ReplacementSource::File { hash, limit, .. }, Some((mut source, stamp))) => {
                    verify_source(&mut source, stamp, *limit, hash, Some(&mut output))?;
                }
                (ReplacementSource::Bytes(bytes), None) => output.write_all(bytes)?,
                _ => unreachable!("preflight source matches replacement"),
            }
            output.sync_all()?;
            activation
                .files
                .last_mut()
                .expect("inserted replacement")
                .replacement = Some(FileStamp::from_metadata(&output.metadata()?)?);
        }
        activation.journal("prepared")?;
        Ok(activation)
    }

    fn parent(&mut self, relative: &Path) -> io::Result<(File, CString)> {
        let mut parts = components(relative)?;
        let leaf = parts.pop().expect("validated nonempty components");
        let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
        let mut directory = OpenOptions::new()
            .read(true)
            .custom_flags((flags | OFlag::O_CLOEXEC).bits())
            .open(&self.root)?;
        for component in parts {
            directory = match open_at(
                &directory,
                &component,
                flags | OFlag::O_RDONLY,
                Mode::empty(),
            ) {
                Ok(next) => next,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    // Reserve cleanup ownership before mkdir: descriptor
                    // exhaustion must not leave an untracked live directory.
                    let cleanup_parent = directory.try_clone()?;
                    let created = match mkdirat(&directory, component.as_c_str(), Mode::S_IRWXU) {
                        Ok(()) => true,
                        Err(Errno::EEXIST) => false,
                        Err(error) => return Err(error.into()),
                    };
                    let opened = (|| {
                        #[cfg(test)]
                        if created
                            && FAIL_ACTIVATION.with(|failure| {
                                let mut failure = failure.borrow_mut();
                                match &mut failure.directory {
                                    Some(0) => {
                                        failure.directory = None;
                                        true
                                    }
                                    Some(remaining) => {
                                        *remaining -= 1;
                                        false
                                    }
                                    None => false,
                                }
                            })
                        {
                            return Err(io::Error::other(
                                "synthetic provider directory-open failure",
                            ));
                        }
                        let next = open_at(
                            &directory,
                            &component,
                            flags | OFlag::O_RDONLY,
                            Mode::empty(),
                        )?;
                        let identity = identity(&next)?;
                        Ok((next, identity))
                    })();
                    let (next, identity) = match opened {
                        Ok(opened) => opened,
                        Err(error) => {
                            if created {
                                let _ = unlinkat(
                                    &cleanup_parent,
                                    component.as_c_str(),
                                    UnlinkatFlags::RemoveDir,
                                );
                            }
                            return Err(error);
                        }
                    };
                    if created {
                        self.created.push(CreatedDirectory {
                            parent: cleanup_parent,
                            name: component,
                            identity,
                        });
                    }
                    next
                }
                Err(error) => return Err(error),
            };
        }
        Ok((directory, leaf))
    }

    fn journal(&self, state: &str) -> io::Result<()> {
        // Preserve the last complete recovery plan if rewriting the status
        // fails part-way through (e.g. ENOSPC during rollback).
        let temporary = self.recovery.join("journal.tmp");
        let mut journal = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC).bits())
            .open(&temporary)?;
        writeln!(journal, "provider-cache-activation-v1 {state}")?;
        for file in &self.files {
            writeln!(
                journal,
                "{}\t{}\t{}\t{}",
                file.path.display(),
                file.temporary.to_string_lossy(),
                file.backup.to_string_lossy(),
                if file.original.is_some() {
                    "existing"
                } else {
                    "absent"
                },
            )?;
        }
        journal.sync_all()?;
        std::fs::rename(temporary, self.recovery.join("journal"))
    }

    pub(crate) fn apply(&mut self) -> io::Result<()> {
        if self.state != ActivationState::Prepared {
            return Err(invalid("provider activation is not prepared"));
        }
        // Check all targets and their pinned parents before the first live
        // mutation, including absent targets and aliases through renamed dirs.
        for file in &self.files {
            let (directory, _) = parent(&self.root, &file.path, false)?;
            if identity(&directory)? != identity(&file.directory)?
                || target_stamp(&file.directory, &file.leaf)? != file.original
            {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "provider cache changed before activation",
                ));
            }
        }
        self.state = ActivationState::Applying;
        let result = self.apply_files();
        if let Err(error) = result {
            self.rollback()?;
            return Err(error);
        }
        self.state = ActivationState::Applied;
        Ok(())
    }

    fn apply_files(&mut self) -> io::Result<()> {
        for file in &mut self.files {
            if file.original.is_some() {
                renameat(
                    &file.directory,
                    file.leaf.as_c_str(),
                    &file.directory,
                    file.backup.as_c_str(),
                )?;
                file.old_moved = true;
            }
            #[cfg(test)]
            if FAIL_ACTIVATION.with(|failure| {
                failure
                    .borrow_mut()
                    .apply
                    .take_if(|at| *at == self.stamps.len())
                    .is_some()
            }) {
                return Err(io::Error::other("synthetic provider activation failure"));
            }
            renameat(
                &file.directory,
                file.temporary.as_c_str(),
                &file.directory,
                file.leaf.as_c_str(),
            )?;
            file.installed = true;
            let stamp = target_stamp(&file.directory, &file.leaf)?
                .ok_or_else(|| io::Error::other("provider replacement disappeared"))?;
            let expected = file.replacement.expect("prepared replacement");
            if (stamp.dev, stamp.ino) != (expected.dev, expected.ino) {
                return Err(io::Error::other(
                    "provider replacement changed during activation",
                ));
            }
            self.stamps.push(stamp);
        }
        Ok(())
    }

    pub(crate) fn rollback(&mut self) -> io::Result<()> {
        if self.state == ActivationState::Finished {
            return Err(invalid(
                "committed provider activation cannot be rolled back",
            ));
        }
        let mut failed = false;
        for file in self.files.iter_mut().rev() {
            if !file.old_moved && !file.installed {
                continue;
            }
            #[cfg(test)]
            if FAIL_ACTIVATION.with(|failure| std::mem::take(&mut failure.borrow_mut().rollback)) {
                failed = true;
                continue;
            }
            let result = if file.old_moved {
                // A backup is the original inode, not a copied approximation
                // of its data, permissions or timestamps. Rename changes ctime.
                target_stamp(&file.directory, &file.backup).and_then(|stamp| {
                    let original = file.original.expect("moved original");
                    if stamp
                        .is_none_or(|stamp| (stamp.dev, stamp.ino) != (original.dev, original.ino))
                    {
                        return Err(io::Error::other("provider backup identity changed"));
                    }
                    renameat(
                        &file.directory,
                        file.backup.as_c_str(),
                        &file.directory,
                        file.leaf.as_c_str(),
                    )
                    .map_err(io::Error::from)
                })
            } else {
                unlinkat(
                    &file.directory,
                    file.leaf.as_c_str(),
                    UnlinkatFlags::NoRemoveDir,
                )
                .map_err(io::Error::from)
            };
            if result.is_err() {
                failed = true;
            } else {
                file.old_moved = false;
                file.installed = false;
            }
        }
        self.stamps.clear();
        if failed {
            self.state = ActivationState::RecoveryRequired;
            // The prepared journal was synced before any live rename. Keep it
            // even when refreshing its status also fails (e.g. disk full).
            let _ = self.journal("recovery-required");
            Err(io::Error::other(RecoveryRequired))
        } else {
            self.state = ActivationState::RolledBack;
            Ok(())
        }
    }

    pub(crate) fn stamps(&self) -> &[FileStamp] {
        &self.stamps
    }

    #[cfg(test)]
    pub(crate) fn recovery_required(&self) -> bool {
        self.state == ActivationState::RecoveryRequired
    }

    #[cfg(test)]
    pub(crate) fn recovery_path(&self) -> &Path {
        &self.recovery
    }

    /// Call only after Core publication succeeds. Cleanup failures describe
    /// committed files with remaining recovery material; they never roll back.
    pub(crate) fn finish(mut self) -> io::Result<()> {
        if self.state != ActivationState::Applied {
            return Err(invalid("provider activation is not applied"));
        }
        self.journal("committed")?;
        #[cfg(test)]
        if FAIL_ACTIVATION.with(|failure| std::mem::take(&mut failure.borrow_mut().cleanup)) {
            return Err(io::Error::other(
                "synthetic provider activation cleanup failure",
            ));
        }
        self.cleanup_files()?;
        std::fs::remove_file(self.recovery.join("journal"))?;
        match std::fs::remove_file(self.recovery.join("journal.tmp")) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        std::fs::remove_dir(&self.recovery)?;
        self.state = ActivationState::Finished;
        Ok(())
    }

    fn cleanup_files(&self) -> io::Result<()> {
        let mut failure = None;
        for file in &self.files {
            for name in [&file.temporary, &file.backup] {
                if let Err(error) =
                    unlinkat(&file.directory, name.as_c_str(), UnlinkatFlags::NoRemoveDir)
                {
                    if error != Errno::ENOENT {
                        failure.get_or_insert(io::Error::from(error));
                    }
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(unix)]
impl Drop for Activation {
    fn drop(&mut self) {
        if !matches!(
            self.state,
            ActivationState::Prepared | ActivationState::RolledBack
        ) {
            return;
        }
        if self.cleanup_files().is_err() {
            return;
        }
        for directory in self.created.iter().rev() {
            let current = open_at(
                &directory.parent,
                &directory.name,
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
                Mode::empty(),
            );
            if current
                .and_then(|file| identity(&file))
                .is_ok_and(|identity| identity == directory.identity)
            {
                let _ = unlinkat(
                    &directory.parent,
                    directory.name.as_c_str(),
                    UnlinkatFlags::RemoveDir,
                );
            }
        }
        let _ = std::fs::remove_file(self.recovery.join("journal"));
        let _ = std::fs::remove_file(self.recovery.join("journal.tmp"));
        let _ = std::fs::remove_dir(&self.recovery);
    }
}

#[cfg(all(test, unix))]
#[derive(Default)]
struct ActivationFailure {
    apply: Option<usize>,
    rollback: bool,
    cleanup: bool,
    directory: Option<usize>,
}

#[cfg(all(test, unix))]
thread_local! {
    static FAIL_ACTIVATION: std::cell::RefCell<ActivationFailure> = const {
        std::cell::RefCell::new(ActivationFailure { apply: None, rollback: false, cleanup: false, directory: None })
    };
}

#[cfg(all(test, unix))]
pub(crate) fn fail_activation(apply: Option<usize>, rollback: bool, cleanup: bool) {
    FAIL_ACTIVATION.with(|failure| {
        *failure.borrow_mut() = ActivationFailure {
            apply,
            rollback,
            cleanup,
            directory: None,
        };
    });
}

#[cfg(all(test, unix))]
fn fail_activation_directory(index: usize) {
    FAIL_ACTIVATION.with(|failure| failure.borrow_mut().directory = Some(index));
}

#[cfg(all(test, unix))]
#[path = "provider_activation_tests.rs"]
mod activation_tests;

#[cfg(not(unix))]
pub(crate) struct Activation;

#[cfg(not(unix))]
impl Activation {
    pub(crate) fn prepare(
        _root: &Path,
        _staging_root: &Path,
        _plans: &[Replacement<'_>],
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "provider filesystem storage requires Unix",
        ))
    }

    pub(crate) fn apply(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "provider filesystem storage requires Unix",
        ))
    }

    pub(crate) fn rollback(&mut self) -> io::Result<()> {
        self.apply()
    }

    pub(crate) fn stamps(&self) -> &[FileStamp] {
        &[]
    }
    #[cfg(test)]
    pub(crate) fn recovery_required(&self) -> bool {
        false
    }
    #[cfg(test)]
    pub(crate) fn recovery_path(&self) -> &Path {
        Path::new("")
    }
    pub(crate) fn finish(self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "provider filesystem storage requires Unix",
        ))
    }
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
