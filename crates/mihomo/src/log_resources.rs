//! Read-only admission for log families and generation-owned resource paths.
use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};

use mihomo_core::RuntimeSnapshot;

const FIXED_RESOURCES: &[&str] = &[
    "config.yaml",
    "cache.db",
    "selected-cache",
    "fake-ip-cache",
    "Country.mmdb",
    "geoip.db",
    "geoip.metadb",
    "GeoSite.dat",
];

fn failed(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, "logging resource validation failed")
}

fn conflict() -> io::Error {
    failed(io::ErrorKind::InvalidInput)
}

/// Resolve existing parent aliases without creating missing directories. A
/// missing suffix is lexical only after its real longest ancestor is known.
/// Existing `..` is resolved by the filesystem; missing `..` is ambiguous.
fn normalized(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| failed(error.kind()))?
            .join(path)
    };
    let leaf = absolute.file_name().ok_or_else(conflict)?.to_owned();
    let mut parent = absolute.parent().ok_or_else(conflict)?;
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(parent) {
            Ok(mut existing) => {
                if !fs::metadata(&existing)
                    .map_err(|error| failed(error.kind()))?
                    .is_dir()
                {
                    return Err(conflict());
                }
                for name in missing.iter().rev() {
                    existing.push(name);
                }
                existing.push(leaf);
                return Ok(existing);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if parent.components().any(|part| part == Component::ParentDir) {
                    return Err(conflict());
                }
                // A dangling parent symlink is not a missing directory whose
                // future location can safely be inferred from its spelling.
                match fs::symlink_metadata(parent) {
                    Ok(_) => return Err(conflict()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(failed(error.kind())),
                }
                missing.push(parent.file_name().ok_or_else(conflict)?.to_owned());
                parent = parent.parent().ok_or_else(conflict)?;
            }
            Err(error) => return Err(failed(error.kind())),
        }
    }
}

pub(crate) fn names_equal(left: &[u8], right: &[u8]) -> bool {
    #[cfg(target_os = "macos")]
    {
        caseless::canonical_caseless_match_str(
            &String::from_utf8_lossy(left),
            &String::from_utf8_lossy(right),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        left == right
    }
}

fn same_path(left: &Path, right: &Path) -> bool {
    names_equal(
        left.as_os_str().as_encoded_bytes(),
        right.as_os_str().as_encoded_bytes(),
    )
}

/// Covers all future numeric backups, including legacy compressed/noncanonical
/// spellings; the sink separately validates existing canonical backup names.
fn in_family(base: &Path, other: &Path) -> bool {
    if !base
        .parent()
        .zip(other.parent())
        .is_some_and(|(left, right)| same_path(left, right))
    {
        return false;
    }
    let (Some(base), Some(other)) = (base.file_name(), other.file_name()) else {
        return false;
    };
    let (base, mut other) = (base.as_encoded_bytes(), other.as_encoded_bytes());
    if names_equal(base, other) {
        return true;
    }
    if let Some((prefix, _)) =
        split_last_dot(other).filter(|(_, suffix)| names_equal(suffix, b"gz"))
    {
        other = prefix;
    }
    split_last_dot(other).is_some_and(|(prefix, suffix)| {
        names_equal(base, prefix)
            && std::str::from_utf8(suffix)
                .ok()
                .is_some_and(|suffix| suffix.parse::<usize>().is_ok())
    })
}

fn split_last_dot(name: &[u8]) -> Option<(&[u8], &[u8])> {
    name.iter()
        .rposition(|byte| *byte == b'.')
        .map(|index| (&name[..index], &name[index + 1..]))
}

/// A log base/backup is a file namespace, never another resource's parent.
/// Conversely, preparing log directories must not occupy a protected file.
fn overlaps_file(log: &Path, protected: &Path) -> bool {
    protected
        .ancestors()
        .any(|ancestor| in_family(log, ancestor))
        || log
            .ancestors()
            .any(|ancestor| same_path(ancestor, protected))
}

fn metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failed(error.kind())),
    }
}

fn inode(_metadata: &fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((_metadata.dev(), _metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

struct Location {
    path: PathBuf,
    inode: Option<(u64, u64)>,
}

fn log_locations(log_paths: &[PathBuf]) -> io::Result<Vec<Location>> {
    let mut logs: Vec<Location> = Vec::new();
    for path in log_paths {
        let path = normalized(path)?;
        let existing = metadata(&path)?;
        if let Some(existing) = &existing {
            if !existing.is_file() {
                return Err(conflict());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if existing.nlink() > 1 {
                    return Err(conflict());
                }
            }
        }
        let identity = existing.as_ref().and_then(inode);
        for previous in &logs {
            if !same_path(&previous.path, &path)
                && (overlaps_file(&previous.path, &path)
                    || overlaps_file(&path, &previous.path)
                    || identity.is_some_and(|identity| previous.inode == Some(identity)))
            {
                return Err(conflict());
            }
        }
        logs.push(Location {
            path,
            inode: identity,
        });
    }
    Ok(logs)
}

fn protect(logs: &[Location], paths: impl IntoIterator<Item = PathBuf>) -> io::Result<()> {
    for path in paths {
        let path = normalized(&path)?;
        let identity = metadata(&path)?.as_ref().and_then(inode);
        for log in logs {
            if overlaps_file(&log.path, &path) || log.inode.is_some_and(|log| identity == Some(log))
            {
                return Err(conflict());
            }
        }
    }
    Ok(())
}

fn geo_alias(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        ["Country.mmdb", "geoip.db", "geoip.metadb", "GeoSite.dat"]
            .iter()
            .any(|alias| name.eq_ignore_ascii_case(alias))
    })
}

fn protect_geo_aliases(logs: &[Location], directory: &Path) -> io::Result<()> {
    let anchor = normalized(&directory.join("geoip.metadb"))?;
    let root = anchor.parent().ok_or_else(conflict)?;
    // GeoIP reserves its case-insensitive root filenames before they exist.
    // A log's ancestor must not turn one of those future files into a directory.
    for log in logs {
        if log.path.ancestors().any(|path| {
            path.parent().is_some_and(|parent| same_path(parent, root))
                && path.file_name().is_some_and(geo_alias)
        }) {
            return Err(conflict());
        }
    }
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(failed(error.kind())),
    };
    // GeoIP's loader recognizes these spellings case-insensitively even on
    // Linux. Stream only the run directory and inspect matching entries; never
    // scan a log backup directory or retain an unbounded list of its entries.
    for entry in entries {
        let entry = entry.map_err(|error| failed(error.kind()))?;
        if !geo_alias(&entry.file_name()) {
            continue;
        }
        if entry
            .file_type()
            .map_err(|error| failed(error.kind()))?
            .is_dir()
        {
            continue;
        }
        protect(logs, std::iter::once(entry.path()))?;
    }
    Ok(())
}

/// `log_paths` are Config::resolved_log_file outputs: relative values retain
/// their filesystem/CWD meaning. Provider paths are relative to `directory`.
/// Check every supplied generation against every old/new log family without
/// scanning backups or mutating the active rotator's directory.
pub(crate) fn validate(
    directory: &Path,
    log_paths: &[PathBuf],
    snapshots: &[&RuntimeSnapshot],
) -> io::Result<()> {
    let logs = log_locations(log_paths)?;
    let protected = FIXED_RESOURCES
        .iter()
        .map(|name| directory.join(name))
        .chain(snapshots.iter().flat_map(|snapshot| {
            snapshot
                .rule_provider_plans()
                .iter()
                .filter_map(|(_, plan)| {
                    crate::provider_store::relative_path(plan).map(|path| directory.join(path))
                })
        }));
    protect(&logs, protected)?;
    protect_geo_aliases(&logs, directory)
}

/// Protect the bounded set of current/candidate explicit HTTP config sources.
/// The caller passes effective absolute source paths, never unused payload paths.
pub(crate) fn validate_sources(log_paths: &[PathBuf], sources: &[PathBuf]) -> io::Result<()> {
    protect(&log_locations(log_paths)?, sources.iter().cloned())
}

#[cfg(all(test, unix))]
#[path = "log_resources_tests.rs"]
mod tests;
