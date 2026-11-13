//! Ordered DNS policy blocks with Go DomainTrie branch precedence.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::io;
use std::mem::{size_of, size_of_val};
use std::sync::Arc;

use mihomo_config::{valid_policy_domain, NameserverPolicy};
use mihomo_geodata::geosite::{validate_selector, GeoSiteCatalog};
use mihomo_transport::dns_exchange::{DnsEndpoint, DnsPolicy, DnsPolicySelection};

const MAX_ENTRIES: usize = 256;
const MAX_KEY_BYTES: usize = 1024;
const MAX_ENDPOINTS: usize = 8;
const MAX_ENDPOINT_BYTES: usize = 4096;
const MAX_SOURCE_BYTES: usize = 1024 * 1024;
const MAX_COMPILED_BYTES: usize = 4 * 1024 * 1024;
const MAX_LABELS: usize = 512;
const ARC_HEADER_BYTES: usize = 2 * size_of::<usize>();

/// Implemented by the core registry using host-only, no-resolve metadata.
/// A query pins one registry generation across every rule-set policy block.
pub trait PolicyRuleSets: Send + Sync {
    fn generation(&self) -> u64 {
        0
    }
    fn validate(&self, names: &[String]) -> io::Result<()>;
    fn pin(&self, domain: &str, initial: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>>;
}

pub trait PinnedPolicyRuleSets: Send {
    fn generation(&self) -> u64 {
        0
    }
    fn matches(&self, names: &[String]) -> bool;
}

struct Pattern {
    // Reversed labels are shared by the apex and recursive terminals of +.
    labels: Arc<[String]>,
    recursive: bool,
    endpoints: Arc<[DnsEndpoint]>,
}

enum Block {
    Domains(Box<[Pattern]>),
    GeoSites {
        selectors: Box<[String]>,
        endpoints: Arc<[DnsEndpoint]>,
    },
    RuleSets {
        names: Box<[String]>,
        endpoints: Arc<[DnsEndpoint]>,
    },
}

struct Compiled {
    blocks: Box<[Block]>,
    has_rule_sets: bool,
}

pub struct CompiledPolicy {
    compiled: Arc<Compiled>,
    backend: Option<Arc<dyn PolicyRuleSets>>,
    geosite: Option<Arc<GeoSiteCatalog>>,
    initial: bool,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid DNS policy or resource bound exceeded",
    )
}

fn missing_geosite() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "DNS policy GeoSite database is required",
    )
}

fn charge(used: &mut usize, amount: usize, limit: usize) -> io::Result<()> {
    *used = used.checked_add(amount).ok_or_else(invalid)?;
    if *used > limit {
        return Err(invalid());
    }
    Ok(())
}

fn lowercase(value: &str) -> String {
    // Go strings.ToLower uses Unicode simple lowercase, without multi-rune
    // expansion (notably U+0130) or contextual final-sigma transformations.
    value
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .collect()
}

fn flush_domains(blocks: &mut Vec<Block>, patterns: &mut Vec<Pattern>) {
    if !patterns.is_empty() {
        blocks.push(Block::Domains(std::mem::take(patterns).into_boxed_slice()));
    }
}

impl CompiledPolicy {
    pub fn new(
        policy: &NameserverPolicy,
        backend: Option<Arc<dyn PolicyRuleSets>>,
    ) -> io::Result<Self> {
        Self::compile(policy, backend, None, false)
    }

    pub fn new_with_geosite(
        policy: &NameserverPolicy,
        backend: Option<Arc<dyn PolicyRuleSets>>,
        geosite: Option<Arc<GeoSiteCatalog>>,
    ) -> io::Result<Self> {
        Self::compile(policy, backend, geosite, true)
    }

    fn compile(
        policy: &NameserverPolicy,
        backend: Option<Arc<dyn PolicyRuleSets>>,
        geosite: Option<Arc<GeoSiteCatalog>>,
        require_geosite: bool,
    ) -> io::Result<Self> {
        if policy.0.len() > MAX_ENTRIES {
            return Err(invalid());
        }
        let mut source_bytes = 0;
        let mut seen = HashSet::new();
        // Check the complete source before parsing endpoints or expanding aliases.
        for (key, servers) in &policy.0 {
            if key.len() > MAX_KEY_BYTES || servers.len() > MAX_ENDPOINTS || !seen.insert(key) {
                return Err(invalid());
            }
            charge(&mut source_bytes, key.len(), MAX_SOURCE_BYTES)?;
            for server in servers {
                if server.len() > MAX_ENDPOINT_BYTES {
                    return Err(invalid());
                }
                charge(&mut source_bytes, server.len(), MAX_SOURCE_BYTES)?;
            }
        }

        // Count owned retained storage, including Arc allocation headers and
        // String capacity. Builder temporaries and the externally owned rule
        // registry are not retained by the compiled representation.
        let mut compiled_bytes = size_of::<Self>() + ARC_HEADER_BYTES + size_of::<Compiled>();
        let mut blocks = Vec::new();
        let mut patterns = Vec::new();
        let mut has_rule_sets = false;
        for (key, servers) in &policy.0 {
            let prefix = key.to_ascii_lowercase();
            let endpoints: Arc<[DnsEndpoint]> = servers
                .iter()
                .map(|server| {
                    DnsEndpoint::parse(server).map_err(|error| {
                        io::Error::new(error.kind(), "invalid DNS policy endpoint")
                    })
                })
                .collect::<io::Result<Vec<_>>>()?
                .into();
            // One group is shared across aliases and +. terminals. Charge its
            // allocation once here, rather than once per Arc clone below.
            charge(
                &mut compiled_bytes,
                ARC_HEADER_BYTES + size_of_val(endpoints.as_ref()),
                MAX_COMPILED_BYTES,
            )?;
            for endpoint in endpoints.iter() {
                let owned = match endpoint {
                    DnsEndpoint::Https(endpoint) => {
                        ARC_HEADER_BYTES
                            + size_of_val(endpoint.as_ref())
                            + endpoint.host.capacity()
                            + endpoint.authority.capacity()
                            + endpoint.path.capacity()
                    }
                    DnsEndpoint::Tls(endpoint) => {
                        ARC_HEADER_BYTES + size_of_val(endpoint.as_ref()) + endpoint.host.capacity()
                    }
                    DnsEndpoint::Plain { .. } => 0,
                };
                charge(&mut compiled_bytes, owned, MAX_COMPILED_BYTES)?;
            }
            if prefix.starts_with("geosite:") {
                flush_domains(&mut blocks, &mut patterns);
                let selectors: Box<[String]> = key[8..].split(',').map(str::to_owned).collect();
                for selector in &selectors {
                    validate_selector(selector)?;
                    if require_geosite {
                        geosite
                            .as_ref()
                            .ok_or_else(missing_geosite)?
                            .matches(selector, "")?;
                    }
                }
                charge(
                    &mut compiled_bytes,
                    size_of::<Block>()
                        + selectors
                            .iter()
                            .map(|selector| size_of::<String>() + selector.capacity())
                            .sum::<usize>(),
                    MAX_COMPILED_BYTES,
                )?;
                blocks.push(Block::GeoSites {
                    selectors,
                    endpoints,
                });
                continue;
            }
            if prefix.starts_with("rule-set:") {
                flush_domains(&mut blocks, &mut patterns);
                // Keep complete provider names after the first prefix. Unlike
                // Go's legacy comma branch, a second colon is not truncated.
                let names: Box<[String]> = key[9..].split(',').map(str::to_owned).collect();
                if names.iter().any(String::is_empty) {
                    return Err(invalid());
                }
                let backend = backend.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "DNS policy rule-set backend is required",
                    )
                })?;
                backend.validate(&names)?;
                charge(
                    &mut compiled_bytes,
                    size_of::<Block>()
                        + names
                            .iter()
                            .map(|name| size_of::<String>() + name.capacity())
                            .sum::<usize>(),
                    MAX_COMPILED_BYTES,
                )?;
                blocks.push(Block::RuleSets { names, endpoints });
                has_rule_sets = true;
                continue;
            }
            if patterns.is_empty() {
                charge(&mut compiled_bytes, size_of::<Block>(), MAX_COMPILED_BYTES)?;
            }
            for alias in key.split(',') {
                if !valid_policy_domain(alias) || alias.split('.').count() > MAX_LABELS {
                    return Err(invalid());
                }
                let (suffix, recursive, apex) = if let Some(suffix) = alias.strip_prefix("+.") {
                    (suffix, true, true)
                } else if let Some(suffix) = alias.strip_prefix('.') {
                    (suffix, true, false)
                } else {
                    (alias, false, false)
                };
                let labels: Arc<[String]> = suffix.rsplit('.').map(lowercase).collect();
                charge(
                    &mut compiled_bytes,
                    ARC_HEADER_BYTES
                        + labels
                            .iter()
                            .map(|label| size_of::<String>() + label.capacity())
                            .sum::<usize>()
                        + size_of::<Pattern>() * if apex { 2 } else { 1 },
                    MAX_COMPILED_BYTES,
                )?;
                if apex {
                    patterns.push(Pattern {
                        labels: Arc::clone(&labels),
                        recursive: false,
                        endpoints: Arc::clone(&endpoints),
                    });
                }
                patterns.push(Pattern {
                    labels,
                    recursive,
                    endpoints: Arc::clone(&endpoints),
                });
            }
        }
        flush_domains(&mut blocks, &mut patterns);
        Ok(Self {
            compiled: Arc::new(Compiled {
                blocks: blocks.into_boxed_slice(),
                has_rule_sets,
            }),
            backend,
            geosite,
            initial: false,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.compiled.blocks.is_empty()
    }

    pub fn has_rule_sets(&self) -> bool {
        self.compiled.has_rule_sets
    }

    pub fn for_initial(&self) -> Self {
        Self {
            compiled: Arc::clone(&self.compiled),
            backend: self.backend.clone(),
            geosite: self.geosite.clone(),
            initial: true,
        }
    }
}

impl Pattern {
    fn matches(&self, domain: &[&str]) -> bool {
        (if self.recursive {
            domain.len() > self.labels.len()
        } else {
            domain.len() == self.labels.len()
        }) && self
            .labels
            .iter()
            .zip(domain)
            .all(|(expected, actual)| expected == "*" || expected.as_str() == *actual)
    }

    fn precedence(&self, other: &Self) -> Ordering {
        // Go's depth-first search explores literal, then *, then recursive dot,
        // and backtracks if a branch has no terminal. Among matching terminals,
        // this is lexicographic branch order on reversed labels. A longer path
        // beats the shorter path's recursive dot. Equal paths overwrite in
        // insertion order, independently for the two terminals produced by +.
        for (left, right) in self.labels.iter().zip(other.labels.iter()) {
            let order = (right == "*").cmp(&(left == "*"));
            if order != Ordering::Equal {
                return order;
            }
        }
        self.labels.len().cmp(&other.labels.len())
    }
}

impl DnsPolicy for CompiledPolicy {
    fn select(&self, domain: &str) -> io::Result<Option<Arc<[DnsEndpoint]>>> {
        Ok(self.select_for_cache(domain)?.endpoints)
    }

    fn generation(&self) -> u64 {
        if self.has_rule_sets() {
            self.backend
                .as_ref()
                .map_or(0, |backend| backend.generation())
        } else {
            0
        }
    }

    fn select_for_cache(&self, domain: &str) -> io::Result<DnsPolicySelection> {
        if domain.len() > MAX_KEY_BYTES || domain.split('.').count() > MAX_LABELS {
            return Err(invalid());
        }
        let normalized = lowercase(domain);
        let labels: Vec<_> = normalized.rsplit('.').collect();
        let plain_valid = !domain.starts_with('.') && valid_policy_domain(domain);
        let mut pinned = None;
        let mut generation = 0;
        for block in &self.compiled.blocks {
            let endpoints = match block {
                Block::Domains(patterns) => {
                    if !plain_valid {
                        continue;
                    }
                    let mut best: Option<&Pattern> = None;
                    for pattern in patterns.iter().filter(|pattern| pattern.matches(&labels)) {
                        if best.is_none_or(|best| pattern.precedence(best) != Ordering::Less) {
                            best = Some(pattern);
                        }
                    }
                    best.map(|pattern| &pattern.endpoints)
                }
                Block::GeoSites {
                    selectors,
                    endpoints,
                } => {
                    let catalog = self.geosite.as_ref().ok_or_else(missing_geosite)?;
                    let mut matched = false;
                    for selector in selectors {
                        if catalog.matches(selector, domain)? {
                            matched = true;
                            break;
                        }
                    }
                    matched.then_some(endpoints)
                }
                Block::RuleSets { names, endpoints } => {
                    if pinned.is_none() {
                        // Construction requires a backend for every RuleSets block.
                        let backend = self.backend.as_ref().ok_or_else(invalid)?;
                        let snapshot = backend.pin(domain, self.initial)?;
                        generation = snapshot.generation();
                        pinned = Some(snapshot);
                    }
                    pinned
                        .as_ref()
                        .filter(|pinned| pinned.matches(names))
                        .map(|_| endpoints)
                }
            };
            if let Some(endpoints) = endpoints.filter(|endpoints| !endpoints.is_empty()) {
                return Ok(DnsPolicySelection {
                    endpoints: Some(Arc::clone(endpoints)),
                    generation,
                });
            }
        }
        Ok(DnsPolicySelection {
            endpoints: None,
            generation,
        })
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
