//! Immutable provider generations with bounded storage retained by flow pins.
use std::mem::{align_of, size_of};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use crate::{Error, ProviderData, Result};

const MAX_PROVIDERS: usize = 64;
const MAX_ACTIVE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RETAINED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryLimits {
    pub active_bytes: usize,
    pub retained_bytes: usize,
}

impl Default for RegistryLimits {
    fn default() -> Self {
        Self {
            active_bytes: MAX_ACTIVE_BYTES,
            retained_bytes: MAX_RETAINED_BYTES,
        }
    }
}

impl RegistryLimits {
    fn validate(self) -> Result<()> {
        if self.active_bytes == 0
            || self.active_bytes > MAX_ACTIVE_BYTES
            || self.retained_bytes == 0
            || self.retained_bytes > MAX_RETAINED_BYTES
            || self.active_bytes > self.retained_bytes
        {
            return Err(Error::Limit("invalid registry limits"));
        }
        Ok(())
    }
}

struct Budget {
    used: AtomicUsize,
    limit: usize,
}

impl Budget {
    fn reserve(self: &Arc<Self>, bytes: usize) -> Result<Permit> {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            let next = used
                .checked_add(bytes)
                .filter(|&next| next <= self.limit)
                .ok_or(Error::Limit("retained provider generations"))?;
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(current) => used = current,
            }
        }
        Ok(Permit {
            budget: self.clone(),
            bytes,
        })
    }
}

struct Permit {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

pub struct Version {
    data: ProviderData,
    updated_at: SystemTime,
    permit: Permit,
}

impl Version {
    pub fn data(&self) -> &ProviderData {
        &self.data
    }

    pub fn updated_at(&self) -> SystemTime {
        self.updated_at
    }
}

pub struct Catalog {
    generation: u64,
    ready: bool,
    versions: Box<[Option<Arc<Version>>]>,
    needs_process: bool,
    needs_geoip: bool,
    active_bytes: usize,
    _permit: Permit,
}

impl Catalog {
    /// Monotonic publication identity within this registry; no pin is needed
    /// in a DNS cache key to keep this value valid.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn len(&self) -> usize {
        self.versions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.versions.is_empty()
    }

    pub fn is_ready(&self) -> bool {
        self.ready
    }

    pub fn version(&self, index: usize) -> Option<&Version> {
        self.versions.get(index).and_then(Option::as_deref)
    }

    pub fn needs_process(&self) -> bool {
        self.needs_process
    }

    pub fn needs_geoip(&self) -> bool {
        self.needs_geoip
    }
}

struct Shared {
    current: RwLock<Arc<Catalog>>,
    budget: Arc<Budget>,
}

impl Shared {
    fn pin(&self) -> Arc<Catalog> {
        // Only an already-built Arc is ever assigned under this lock. Even a
        // poisoned guard still contains a complete immutable generation.
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[derive(Clone)]
pub struct RegistryReader {
    shared: Arc<Shared>,
}

impl RegistryReader {
    /// Read the publication identity without retaining a provider generation.
    pub fn generation(&self) -> u64 {
        self.shared
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation
    }
    /// Bootstrap users may inspect seeded providers before all slots exist.
    pub fn pin(&self) -> Arc<Catalog> {
        self.shared.pin()
    }

    /// Ordinary routing must not mistake an incomplete registry for empty rules.
    pub fn pin_serving(&self) -> Result<Arc<Catalog>> {
        let catalog = self.pin();
        if !catalog.ready {
            return Err(Error::Invalid("rule providers are not ready"));
        }
        Ok(catalog)
    }

    #[cfg(test)]
    pub(crate) fn retained_bytes(&self) -> usize {
        self.shared.budget.used.load(Ordering::Acquire)
    }
}

/// A single publication owner. Readers only clone the read handle and pins.
pub struct RegistryWriter {
    shared: Arc<Shared>,
    limits: RegistryLimits,
}

impl RegistryWriter {
    pub fn new(count: usize, limits: RegistryLimits) -> Result<(Self, RegistryReader)> {
        limits.validate()?;
        if count > MAX_PROVIDERS {
            return Err(Error::Limit("too many rule providers"));
        }
        // Keep the small Shared/Budget baseline charged until the budget's last
        // owner is gone. This deliberately overcounts when only old pins remain.
        let baseline = arc_bytes::<Shared>()?
            .checked_add(arc_bytes::<Budget>()?)
            .ok_or(Error::Limit("registry storage"))?;
        let active_bytes = baseline
            .checked_add(catalog_bytes(count)?)
            .ok_or(Error::Limit("registry storage"))?;
        if active_bytes > limits.active_bytes || baseline > limits.retained_bytes {
            return Err(Error::Limit("active provider storage"));
        }
        let budget = Arc::new(Budget {
            used: AtomicUsize::new(baseline),
            limit: limits.retained_bytes,
        });
        let current = allocate_catalog(&budget, count, count == 0, active_bytes, None, None)?;
        let shared = Arc::new(Shared {
            current: RwLock::new(current),
            budget,
        });
        Ok((
            Self {
                shared: shared.clone(),
                limits,
            },
            RegistryReader { shared },
        ))
    }

    /// Reserve and allocate the complete replacement before any cache write.
    /// Holding this transaction also prevents another writer operation.
    pub fn prepare_update(
        &mut self,
        index: usize,
        data: ProviderData,
        updated_at: SystemTime,
    ) -> Result<PreparedUpdate<'_>> {
        let current = self.shared.pin();
        let old = current
            .versions
            .get(index)
            .ok_or(Error::Invalid("unknown rule-provider index"))?;
        let version_bytes = arc_bytes::<Version>()?
            .checked_add(data.memory_bytes())
            .ok_or(Error::Limit("provider version storage"))?;
        let old_bytes = old.as_ref().map_or(0, |version| version.permit.bytes);
        let active_bytes = current
            .active_bytes
            .checked_sub(old_bytes)
            .and_then(|bytes| bytes.checked_add(version_bytes))
            .ok_or(Error::Limit("active provider storage"))?;
        if active_bytes > self.limits.active_bytes {
            return Err(Error::Limit("active provider storage"));
        }
        let permit = self.shared.budget.reserve(version_bytes)?;
        let version = Arc::new(Version {
            data,
            updated_at,
            permit,
        });
        let catalog = allocate_catalog(
            &self.shared.budget,
            current.len(),
            current.ready,
            active_bytes,
            Some(&current),
            Some((index, &version)),
        )?;
        Ok(PreparedUpdate {
            writer: self,
            catalog,
        })
    }

    pub fn mark_ready(&mut self) -> Result<()> {
        let current = self.shared.pin();
        if current.ready {
            return Ok(());
        }
        if current.versions.iter().any(Option::is_none) {
            return Err(Error::Invalid("rule providers are not ready"));
        }
        let catalog = allocate_catalog(
            &self.shared.budget,
            current.len(),
            true,
            current.active_bytes,
            Some(&current),
            None,
        )?;
        *self
            .shared
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = catalog;
        Ok(())
    }
}

pub struct PreparedUpdate<'a> {
    writer: &'a mut RegistryWriter,
    catalog: Arc<Catalog>,
}

impl PreparedUpdate<'_> {
    /// All fallible work and quota admission completed during preparation.
    pub fn commit(self) {
        *self
            .writer
            .shared
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.catalog;
    }
}

fn allocate_catalog(
    budget: &Arc<Budget>,
    count: usize,
    ready: bool,
    active_bytes: usize,
    previous: Option<&Catalog>,
    replacement: Option<(usize, &Arc<Version>)>,
) -> Result<Arc<Catalog>> {
    let generation = previous
        .map_or(0, |catalog| catalog.generation)
        .checked_add(1)
        .ok_or(Error::Limit("provider publication generation"))?;
    let permit = budget.reserve(catalog_bytes(count)?)?;
    let mut versions = Vec::new();
    versions
        .try_reserve_exact(count)
        .map_err(|_| Error::Limit("catalog allocation"))?;
    for index in 0..count {
        let version = match replacement {
            Some((target, version)) if index == target => Some(version.clone()),
            _ => previous.and_then(|catalog| catalog.versions[index].clone()),
        };
        versions.push(version);
    }
    let needs_process = versions
        .iter()
        .flatten()
        .any(|version| version.data.needs_process());
    let needs_geoip = versions
        .iter()
        .flatten()
        .any(|version| version.data.needs_geoip());
    Ok(Arc::new(Catalog {
        generation,
        ready,
        versions: versions.into_boxed_slice(),
        needs_process,
        needs_geoip,
        active_bytes,
        _permit: permit,
    }))
}

fn catalog_bytes(count: usize) -> Result<usize> {
    let object = arc_bytes::<Catalog>()?;
    count
        .checked_mul(size_of::<Option<Arc<Version>>>())
        .and_then(|slots| object.checked_add(slots))
        .ok_or(Error::Limit("catalog storage"))
}

fn arc_bytes<T>() -> Result<usize> {
    // Strong/weak counters plus worst-case padding before the stored object.
    size_of::<T>()
        .checked_add(size_of::<usize>() * 2)
        .and_then(|bytes| bytes.checked_add(align_of::<T>() - 1))
        .ok_or(Error::Limit("Arc object storage"))
}
