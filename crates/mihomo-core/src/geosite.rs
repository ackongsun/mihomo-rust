//! Generation-owned local GeoSite resources. Pure compilation never opens files.
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mihomo_common::FlowMetadata;
use mihomo_config::ConfigError;
use mihomo_geodata::geosite::GeoSiteCatalog;
use mihomo_rules::{Rule, RuleSet};

use crate::RuntimeSnapshot;

pub(super) fn selectors(
    rules: &RuleSet,
    dns_selectors: &[String],
) -> Result<Vec<String>, ConfigError> {
    let mut selectors = Vec::new();
    let mut retain = |value: &str| {
        if !selectors.iter().any(|previous| previous == value) {
            if selectors.len() == 64 {
                return Err(ConfigError::validation(
                    "geosite",
                    "at most 64 distinct GeoSite selectors are allowed",
                ));
            }
            selectors.push(value.to_owned());
        }
        Ok(())
    };
    for rule in rules.rules() {
        if let Rule::GeoSite { category, .. } = rule {
            retain(category)?;
        }
    }
    for value in dns_selectors {
        retain(value)?;
    }
    Ok(selectors)
}

impl RuntimeSnapshot {
    /// Prepare all required categories before starting listeners or DNS. A
    /// failed candidate does not cache its error or modify another generation.
    pub fn initialize_geosite(&self, directory: &Path) -> io::Result<()> {
        if self.geosite_selectors.is_empty() || self.geosite.get().is_some() {
            return Ok(());
        }
        let catalog = Arc::new(GeoSiteCatalog::load(
            database_path(directory)?,
            &self.geosite_selectors,
        )?);
        let _ = self.geosite.set(catalog);
        Ok(())
    }

    pub(super) fn inline_rule_matches(
        &self,
        rule: &Rule,
        flow: &FlowMetadata,
        resolved: Option<std::net::IpAddr>,
    ) -> io::Result<bool> {
        if let Rule::GeoSite { category, .. } = rule {
            let Some(host) = flow.routing_host().filter(|host| !host.is_empty()) else {
                return Ok(false);
            };
            return self
                .geosite
                .get()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        "GeoSite database is not initialized",
                    )
                })?
                .matches(category, host);
        }
        rule.matches_with_geoip(flow, resolved, |ip, country| {
            self.geoip_matches(ip, country)
        })
    }
}

/// Match Go's case-insensitive resource aliases without retaining an unbounded
/// directory listing. The resource owner never creates or downloads this file.
fn database_path(directory: &Path) -> io::Result<PathBuf> {
    let mut selected = None;
    let entries = std::fs::read_dir(directory)
        .map_err(|error| io::Error::new(error.kind(), "cannot read GeoSite resource directory"))?;
    for (index, entry) in entries.enumerate() {
        if index == 4096 {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "GeoSite resource directory limit exceeded",
            ));
        }
        let entry = entry
            .map_err(|error| io::Error::new(error.kind(), "cannot read GeoSite resource entry"))?;
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|name| name.eq_ignore_ascii_case("GeoSite.dat"))
        {
            continue;
        }
        if entry
            .file_type()
            .map_err(|error| io::Error::new(error.kind(), "cannot inspect GeoSite resource entry"))?
            .is_dir()
        {
            continue;
        }
        if selected.as_ref().is_none_or(|previous| &name < previous) {
            selected = Some(name);
        }
    }
    Ok(directory.join(selected.unwrap_or_else(|| "GeoSite.dat".into())))
}
