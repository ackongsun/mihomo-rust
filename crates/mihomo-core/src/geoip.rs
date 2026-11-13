use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mihomo_geodata::CountryMatcher;

use crate::RuntimeSnapshot;

impl RuntimeSnapshot {
    /// Load a required local MMDB once before listeners start. Rules using only
    /// LAN do not need a file; pure configuration compilation never reads one.
    pub fn initialize_geoip(&self, directory: &Path) -> io::Result<()> {
        if !self.rules.needs_geoip()
            && !self.providers.inline_needs_geoip()
            && !self
                .dns_plan
                .as_ref()
                .is_some_and(|(config, _)| config.config().fallback_needs_geoip())
        {
            return Ok(());
        }
        self.geoip
            .get_or_init(|| {
                database_path(directory)
                    .and_then(CountryMatcher::load)
                    .map(Arc::new)
            })
            .as_ref()
            .map(|_| ())
            .map_err(copy_error)
    }

    pub(super) fn ensure_geoip(&self, directory: &Path) -> io::Result<()> {
        if let Some(result) = self.geoip.get() {
            return result.as_ref().map(|_| ()).map_err(copy_error);
        }
        // Failed candidate preflight must not poison future update attempts.
        let matcher = Arc::new(CountryMatcher::load(database_path(directory)?)?);
        let _ = self.geoip.set(Ok(matcher));
        self.geoip
            .get()
            .expect("initialized GEOIP resource")
            .as_ref()
            .map(|_| ())
            .map_err(copy_error)
    }

    pub(super) fn geoip_matches(&self, ip: IpAddr, country: &str) -> io::Result<bool> {
        self.geoip
            .get()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "GEOIP database is not initialized",
                )
            })?
            .as_ref()
            .map_err(copy_error)?
            .matches(ip, country)
    }
}

fn copy_error(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), error.to_string())
}

/// Go scans directory names in lexical order, matching these aliases without
/// case sensitivity. Retain only the best candidate rather than collecting the
/// directory into an unbounded list. Directories are skipped as upstream does.
fn database_path(directory: &Path) -> io::Result<PathBuf> {
    let mut selected = None;
    let entries = std::fs::read_dir(directory)
        .map_err(|error| io::Error::new(error.kind(), "cannot read GEOIP resource directory"))?;
    for entry in entries {
        let entry = entry
            .map_err(|error| io::Error::new(error.kind(), "cannot read GEOIP directory entry"))?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(|name| {
            ["Country.mmdb", "geoip.db", "geoip.metadb"]
                .iter()
                .any(|alias| name.eq_ignore_ascii_case(alias))
        }) {
            continue;
        }
        if entry
            .file_type()
            .map_err(|error| io::Error::new(error.kind(), "cannot inspect GEOIP resource entry"))?
            .is_dir()
        {
            continue;
        }
        if selected.as_ref().is_none_or(|previous| &name < previous) {
            selected = Some(name);
        }
    }
    Ok(directory.join(selected.unwrap_or_else(|| "geoip.metadb".into())))
}
