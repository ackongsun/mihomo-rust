//! Bounded manual selections and automatic-group pins. The runtime owns one
//! blocking writer; live selection never performs filesystem IO.
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use mihomo_routing::GroupKind;

use crate::RuntimeSnapshot;

const MAX_GROUPS: usize = 257;
const MAX_NAME_BYTES: usize = 512;
const MAX_CACHE_BYTES: usize = 512 * 1024;
const MAGIC: &[u8; 8] = b"MHSELECT";
const VERSION: u8 = 1;

#[cfg(all(test, unix))]
thread_local! {
    static FAIL_SELECTED_DIRECTORY_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Rename has installed the new image, but directory durability is unknown.
// Keep this typed marker credential-free through the normal save wrapper.
#[derive(Debug)]
struct SelectedRecoveryRequired;

impl std::fmt::Display for SelectedRecoveryRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("cannot save selected cache")
    }
}

impl std::error::Error for SelectedRecoveryRequired {}

pub(super) fn recovery_required(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<SelectedRecoveryRequired>())
}

#[derive(Default)]
pub(super) struct SelectedState {
    path: Option<PathBuf>,
    // Retained choices plus explicit changes not yet saved. Keeping one
    // authoritative bounded map avoids overwriting newer changes after IO.
    // An active automatic group's empty value records an explicit unfix;
    // only nonempty choices are serialized in the existing v1 cache format.
    entries: BTreeMap<String, String>,
    pub(super) generation: u64,
    pub(super) dirty: bool,
    pub(super) quiescing: bool,
}

impl SelectedState {
    pub(super) fn record_choice(&mut self, group: &str, member: &str) -> bool {
        if (self.path.is_none() && !self.entries.contains_key(group))
            || self.entries.get(group).is_some_and(|old| old == member)
        {
            return false;
        }
        // Initialization or inheritance reserves active selectors. A pure
        // core commit can inherit entries before a cache path is configured;
        // later explicit choices must update those retained desired names too.
        self.entries.insert(group.to_string(), member.to_string());
        true
    }

    fn mark_saved(&mut self, generation: u64) {
        if self.generation == generation {
            self.dirty = false;
        }
    }
}

impl RuntimeSnapshot {
    /// Restore the private startup snapshot for resource routing without
    /// creating or replacing the selection cache. Listener admission still
    /// precedes the normal writable persistence initialization.
    pub fn restore_selected_for_resources(&self, directory: &Path) -> io::Result<()> {
        if !self.store_selected {
            return Ok(());
        }
        let _writer = self
            .selected_io
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let retained: BTreeMap<_, _> = load(&directory.join("selected-cache"))?
            .into_iter()
            .collect();
        for (group, _) in self.active_selections() {
            if let Some(member) = retained.get(&group) {
                self.routes.select(&group, member);
            }
        }
        Ok(())
    }

    /// Restore and prepare persistence. Active startup validates a writable
    /// cache; an unpublished candidate only reads it and defers new defaults.
    /// Disabled storage never inspects the path.
    pub fn initialize_selected(&self, directory: &Path) -> io::Result<()> {
        if !self.store_selected {
            return Ok(());
        }
        let _writer = self
            .selected_io
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.resource_epoch().is_current()? {
            // Publication takes epoch -> selected; never hold selected while
            // waiting for the fence, including startup initialization.
            self.resource_epoch()
                .with_current(|| self.initialize_selected_inner(directory, true))
                .map_err(save_error)
        } else {
            self.initialize_selected_inner(directory, false)
        }
    }

    fn initialize_selected_inner(&self, directory: &Path, writable: bool) -> io::Result<()> {
        let mut state = self
            .selected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.path.is_some() {
            return Ok(());
        }
        let path = directory.join("selected-cache");
        let mut retained: BTreeMap<_, _> = load(&path)?.into_iter().collect();
        let mut dirty = false;
        let active = self.active_selections();
        let active_names: HashSet<_> = active.iter().map(|(group, _)| group.as_str()).collect();
        for (group, member) in &active {
            if retained.contains_key(group) {
                continue;
            }
            if retained.len() == MAX_GROUPS {
                // Bounded Rust policy: only discard an absent group's record
                // when space is needed for an active selector. A missing
                // member of an active group remains retained until explicit PUT.
                let stale = retained
                    .keys()
                    .find(|name| !active_names.contains(name.as_str()))
                    .cloned()
                    .ok_or_else(invalid_cache)?;
                retained.remove(&stale);
            }
            retained.insert(group.clone(), member.clone());
            dirty = true;
        }
        let entries: Vec<_> = retained
            .iter()
            .map(|(group, member)| (group.clone(), member.clone()))
            .collect();
        let bytes = encode_choices(&entries)?;
        if writable {
            atomic_replace(&path, &bytes).map_err(save_error)?;
            dirty = false;
        }
        for (group, _) in &active {
            if let Some(member) = retained.get(group) {
                // A stale member fails to select and leaves the live default;
                // its cached name is deliberately retained for a later config.
                self.routes.select(group, member);
            }
        }
        state.entries = retained;
        state.path = Some(path);
        state.dirty = dirty;
        Ok(())
    }

    /// Initialize a private reload candidate and restore live desired choices
    /// for provider/resource routing. This never writes the active cache.
    pub fn initialize_selected_from(
        &self,
        previous: &RuntimeSnapshot,
        directory: &Path,
    ) -> io::Result<()> {
        self.validate_selected_predecessor(previous)?;
        self.initialize_selected(directory)?;
        self.inherit_selected(previous)
    }

    fn validate_selected_predecessor(&self, previous: &RuntimeSnapshot) -> io::Result<()> {
        if !self.resource_epoch().is_unpublished()
            || !previous.resource_epoch().is_current()?
            || !self
                .resource_epoch()
                .shares_fence(previous.resource_epoch())
            || !Arc::ptr_eq(self.connections(), previous.connections())
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "selection handoff requires an unpublished candidate and its current predecessor",
            ));
        }
        Ok(())
    }

    fn inherit_selected(&self, previous: &RuntimeSnapshot) -> io::Result<()> {
        if !self.store_selected || !previous.store_selected {
            return Ok(());
        }
        let mut retained = {
            let state = previous
                .selected
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut retained = state.entries.clone();
            // Pure core users can select before enabling persistence. Preserve
            // their direct edges too, without replacing stale desired names.
            for (group, member) in previous.active_selections() {
                retained.entry(group).or_insert(member);
            }
            retained
        };
        let active = self.default_selections();
        let names: HashSet<_> = active.iter().map(|(group, _)| group.as_str()).collect();
        for (group, member) in &active {
            if retained.contains_key(group) {
                continue;
            }
            if retained.len() == MAX_GROUPS {
                let stale = retained
                    .keys()
                    .find(|name| !names.contains(name.as_str()))
                    .cloned()
                    .ok_or_else(invalid_cache)?;
                retained.remove(&stale);
            }
            retained.insert(group.clone(), member.clone());
        }
        // Complete bounded validation before changing even the private graph.
        encode_choices(
            &retained
                .iter()
                .map(|(g, m)| (g.clone(), m.clone()))
                .collect::<Vec<_>>(),
        )?;
        let mut state = self
            .selected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (group, fallback) in &active {
            let member = retained.get(group).unwrap_or(fallback);
            if !self.routes.select(group, member) {
                // Final synchronization may invalidate an earlier inherited
                // choice; fall back within the new graph, never an old RouteId.
                self.routes.select(group, fallback);
            }
        }
        if state.entries != retained {
            state.entries = retained;
            state.generation = state.generation.wrapping_add(1);
            state.dirty = state.path.is_some();
        }
        Ok(())
    }

    fn default_selections(&self) -> Vec<(String, String)> {
        self.routes
            .names()
            .iter()
            .enumerate()
            .filter_map(|(index, group)| {
                let id = index as mihomo_outbound::RouteId;
                let member = match self.routes.group_kind(id)? {
                    GroupKind::Select => {
                        self.routes.names()[self.routes.group_member_at(id, 0)? as usize].clone()
                    }
                    GroupKind::UrlTest | GroupKind::Fallback => String::new(),
                    GroupKind::LoadBalance => return None,
                };
                Some((group.clone(), member))
            })
            .collect()
    }

    pub fn selected_dirty(&self) -> bool {
        let state = self
            .selected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.path.is_some() && state.dirty
    }

    /// Synchronous, serialized snapshot IO. Call from startup or the runtime's
    /// owned blocking writer, not an async request task. Failure leaves dirty
    /// and the current live choice intact. Concurrent choices need not wait IO.
    pub fn flush_selected(&self) -> io::Result<()> {
        let _writer = self
            .selected_io
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (path, generation, entries) = {
            let state = self
                .selected
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(path) = state.path.as_ref().filter(|_| state.dirty) else {
                return Ok(());
            };
            (
                path.clone(),
                state.generation,
                state
                    .entries
                    .iter()
                    .map(|(group, member)| (group.clone(), member.clone()))
                    .collect::<Vec<_>>(),
            )
        };
        let bytes = encode_choices(&entries)?;
        self.resource_epoch()
            .with_current(|| atomic_replace(&path, &bytes))
            .map_err(save_error)?;
        self.selected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mark_saved(generation);
        Ok(())
    }

    fn active_selections(&self) -> Vec<(String, String)> {
        self.routes
            .names()
            .iter()
            .enumerate()
            .filter_map(|(index, group)| {
                let id = index as mihomo_outbound::RouteId;
                let member = match self.routes.group_kind(id)? {
                    GroupKind::Select => {
                        self.routes.names()[self.routes.selected_member(id)? as usize].clone()
                    }
                    GroupKind::UrlTest | GroupKind::Fallback => {
                        self.routes.fixed(group)?.to_owned()
                    }
                    GroupKind::LoadBalance => return None,
                };
                Some((group.clone(), member))
            })
            .collect()
    }
}

/// An immutable bounded cache image. The caller must own the publication
/// fence before persisting; this method deliberately never reacquires it.
pub struct SelectedPersistence {
    path: PathBuf,
    bytes: Vec<u8>,
    generation: u64,
}

impl SelectedPersistence {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn persist(&self) -> io::Result<()> {
        atomic_replace(&self.path, &self.bytes).map_err(save_error)
    }
}

/// Quiesces only selector mutations while the coordinator activates files.
/// Dropping a failed handoff reopens the predecessor; no selected lock spans IO.
pub struct SelectedHandoff {
    previous: Arc<RuntimeSnapshot>,
    candidate: Arc<RuntimeSnapshot>,
    persistence: Option<SelectedPersistence>,
    candidate_saved: bool,
    committed: bool,
}

impl SelectedHandoff {
    /// Called after publication validation, inside the shared epoch fence.
    pub fn begin(
        previous: Arc<RuntimeSnapshot>,
        candidate: Arc<RuntimeSnapshot>,
    ) -> io::Result<Self> {
        candidate.validate_selected_predecessor(&previous)?;
        {
            let mut state = previous
                .selected
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.quiescing {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "selection handoff is in progress",
                ));
            }
            state.quiescing = true;
        }
        let mut handoff = Self {
            previous,
            candidate,
            persistence: None,
            candidate_saved: false,
            committed: false,
        };
        handoff.candidate.inherit_selected(&handoff.previous)?;
        let source = if handoff.candidate.store_selected {
            handoff.candidate_saved = true;
            &handoff.candidate
        } else {
            &handoff.previous
        };
        let state = source
            .selected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(path) = state
            .path
            .as_ref()
            .filter(|_| handoff.candidate_saved || state.dirty)
        {
            let entries = state
                .entries
                .iter()
                .map(|(g, m)| (g.clone(), m.clone()))
                .collect::<Vec<_>>();
            handoff.persistence = Some(SelectedPersistence {
                path: path.clone(),
                bytes: encode_choices(&entries)?,
                generation: state.generation,
            });
        }
        drop(state);
        Ok(handoff)
    }

    pub fn persistence(&self) -> Option<&SelectedPersistence> {
        self.persistence.as_ref()
    }

    /// Called only after file activation and runtime publication succeeded.
    pub fn commit(mut self) {
        if self.candidate_saved {
            if let Some(plan) = &self.persistence {
                self.candidate
                    .selected
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .mark_saved(plan.generation);
            }
        }
        self.committed = true;
    }
}

impl Drop for SelectedHandoff {
    fn drop(&mut self) {
        if !self.committed {
            self.previous
                .selected
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .quiescing = false;
        }
    }
}

fn encode_choices(entries: &[(String, String)]) -> io::Result<Vec<u8>> {
    if entries.len() > MAX_GROUPS || entries.iter().any(|(group, _)| !valid_name(group)) {
        return Err(invalid_cache());
    }
    // Empty automatic choices are absence on disk. Keep their runtime entries
    // through handoff, so a previous cache record cannot be restored later.
    let persisted: Vec<_> = entries
        .iter()
        .filter(|(_, member)| !member.is_empty())
        .cloned()
        .collect();
    encode_entries(&persisted)
}

fn encode_entries(entries: &[(String, String)]) -> io::Result<Vec<u8>> {
    if entries.len() > MAX_GROUPS {
        return Err(invalid_cache());
    }
    let mut bytes = Vec::with_capacity(11 + entries.len() * 32);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for (group, member) in entries {
        for name in [group, member] {
            if !valid_name(name) {
                return Err(invalid_cache());
            }
            bytes.extend_from_slice(&(name.len() as u16).to_be_bytes());
            bytes.extend_from_slice(name.as_bytes());
        }
    }
    if bytes.len() > MAX_CACHE_BYTES {
        return Err(invalid_cache());
    }
    Ok(bytes)
}

fn load(path: &Path) -> io::Result<Vec<(String, String)>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(read_error(error)),
    };
    if file.metadata().map_err(read_error)?.len() > MAX_CACHE_BYTES as u64 {
        return Err(invalid_cache());
    }
    let mut bytes = Vec::new();
    file.take(MAX_CACHE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    decode(&bytes)
}

fn decode(bytes: &[u8]) -> io::Result<Vec<(String, String)>> {
    if bytes.len() > MAX_CACHE_BYTES {
        return Err(invalid_cache());
    }
    let mut input = Input(bytes);
    if input.take(8)? != MAGIC || input.take(1)? != [VERSION] {
        return Err(invalid_cache());
    }
    let count = input.number()?;
    if count > MAX_GROUPS {
        return Err(invalid_cache());
    }
    let mut entries = Vec::with_capacity(count);
    let mut groups = HashSet::with_capacity(count);
    for _ in 0..count {
        let group = input.name()?;
        let member = input.name()?;
        if !groups.insert(group.clone()) {
            return Err(invalid_cache());
        }
        entries.push((group, member));
    }
    if !input.0.is_empty() {
        return Err(invalid_cache());
    }
    Ok(entries)
}

struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn take(&mut self, length: usize) -> io::Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(length).ok_or_else(invalid_cache)?;
        self.0 = rest;
        Ok(value)
    }
    fn number(&mut self) -> io::Result<usize> {
        let bytes = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
    }
    fn name(&mut self) -> io::Result<String> {
        let length = self.number()?;
        if length == 0 || length > MAX_NAME_BYTES {
            return Err(invalid_cache());
        }
        let name = std::str::from_utf8(self.take(length)?).map_err(|_| invalid_cache())?;
        if !valid_name(name) {
            return Err(invalid_cache());
        }
        Ok(name.to_string())
    }
}
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_BYTES && !name.contains('\0')
}

// Keep this small selector snapshot independent from DNS pool internals. The
// same atomic save sequence is used without widening the DNS crate's API.
fn atomic_replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = None;
    for _ in 0..16 {
        let temporary_path = parent.join(format!(
            ".mihomo-selected-{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temporary_path) {
            Ok(file) => {
                temporary = Some((temporary_path, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    let (temporary_path, mut file) = temporary.ok_or_else(|| {
        io::Error::new(io::ErrorKind::AlreadyExists, "cannot create selected cache")
    })?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary_path, path)?;
        #[cfg(unix)]
        {
            #[cfg(test)]
            if FAIL_SELECTED_DIRECTORY_SYNC.with(|failure| failure.replace(false)) {
                return Err(io::Error::other(SelectedRecoveryRequired));
            }
            File::open(parent)
                .and_then(|parent| parent.sync_all())
                .map_err(|error| io::Error::new(error.kind(), SelectedRecoveryRequired))?;
        }
        Ok(())
    })();
    let _ = fs::remove_file(temporary_path);
    result
}
fn invalid_cache() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid selected cache")
}
fn read_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), "cannot read selected cache")
}
fn save_error(error: io::Error) -> io::Error {
    if recovery_required(&error) {
        error
    } else {
        io::Error::new(error.kind(), "cannot save selected cache")
    }
}

#[cfg(test)]
mod tests {
    include!("selected_tests.rs");
}

#[cfg(test)]
#[path = "selected_epoch_tests.rs"]
mod epoch_tests;

#[cfg(test)]
#[path = "selected_handoff_tests.rs"]
mod handoff_tests;
