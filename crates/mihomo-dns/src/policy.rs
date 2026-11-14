//! Ordered DNS policy blocks with Go DomainTrie branch precedence.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::io;
use std::mem::{size_of, size_of_val};
use std::sync::Arc;

use mihomo_config::{valid_policy_domain, NameserverPolicy};
use mihomo_geodata::geosite::{validate_selector, GeoSiteCatalog};
use mihomo_transport::dns_exchange::{DnsEndpoint, DnsPolicy, DnsPolicySelection};

use crate::diagnostics::{self, CompileReason};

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
    /// Ordered Fake-IP rules retain the original presentation-key case for
    /// classical DOMAIN/SUFFIX/KEYWORD. Domain providers keep their own trie
    /// case behavior. Existing policy implementations can reuse their pin.
    fn pin_rule_filter(&self, domain: &str) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        self.pin(domain, false)
    }
}

pub trait PinnedPolicyRuleSets: Send {
    fn generation(&self) -> u64 {
        0
    }
    /// Membership for this pin's host and immutable resource generation. The
    /// result must be stable for repeated names during this pin's lifetime.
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

pub(super) struct PolicyPlan {
    compiled: Arc<Compiled>,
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
    diagnostics::error(
        io::ErrorKind::NotFound,
        "dns.nameserver-policy",
        CompileReason::ResourceBinding,
    )
}

fn validate_rule_set_names(
    names: &[String],
    backend: Option<&dyn PolicyRuleSets>,
) -> io::Result<()> {
    let backend = backend.ok_or_else(|| {
        diagnostics::error(
            io::ErrorKind::InvalidInput,
            "dns.nameserver-policy",
            CompileReason::InvalidRuleSetReference,
        )
    })?;
    backend.validate(names).map_err(|error| {
        diagnostics::context(
            error,
            "dns.nameserver-policy",
            CompileReason::InvalidRuleSetReference,
        )
    })
}

fn charge(used: &mut usize, amount: usize, limit: usize) -> io::Result<()> {
    let limit_error = || {
        diagnostics::error(
            io::ErrorKind::InvalidInput,
            "dns.nameserver-policy",
            CompileReason::ResourceLimit,
        )
    };
    *used = used.checked_add(amount).ok_or_else(limit_error)?;
    if *used > limit {
        return Err(limit_error());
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
        PolicyPlan::compile(policy)?.bind(backend, None, false)
    }

    pub fn new_with_geosite(
        policy: &NameserverPolicy,
        backend: Option<Arc<dyn PolicyRuleSets>>,
        geosite: Option<Arc<GeoSiteCatalog>>,
    ) -> io::Result<Self> {
        PolicyPlan::compile(policy)?.bind(backend, geosite, true)
    }
}

impl PolicyPlan {
    pub(super) fn compile(policy: &NameserverPolicy) -> io::Result<Self> {
        Self::compile_inner(policy).map_err(|error| {
            diagnostics::context(error, "dns.nameserver-policy", CompileReason::InvalidPolicy)
        })
    }

    fn compile_inner(policy: &NameserverPolicy) -> io::Result<Self> {
        if policy.0.len() > MAX_ENTRIES {
            return Err(diagnostics::error(
                io::ErrorKind::InvalidInput,
                "dns.nameserver-policy",
                CompileReason::ResourceLimit,
            ));
        }
        let mut source_bytes = 0;
        let mut seen = HashSet::new();
        // Check the complete source before parsing endpoints or expanding aliases.
        for (key, servers) in &policy.0 {
            if key.len() > MAX_KEY_BYTES || servers.len() > MAX_ENDPOINTS {
                return Err(diagnostics::error(
                    io::ErrorKind::InvalidInput,
                    "dns.nameserver-policy",
                    CompileReason::ResourceLimit,
                ));
            }
            if !seen.insert(key) {
                return Err(invalid());
            }
            charge(&mut source_bytes, key.len(), MAX_SOURCE_BYTES)?;
            for server in servers {
                if server.len() > MAX_ENDPOINT_BYTES {
                    return Err(diagnostics::error(
                        io::ErrorKind::InvalidInput,
                        "dns.nameserver-policy",
                        CompileReason::ResourceLimit,
                    ));
                }
                charge(&mut source_bytes, server.len(), MAX_SOURCE_BYTES)?;
            }
        }

        // Count owned retained storage, including Arc allocation headers and
        // String capacity. Builder temporaries and the externally owned rule
        // registry are not retained by the compiled representation.
        let mut compiled_bytes =
            size_of::<CompiledPolicy>() + ARC_HEADER_BYTES + size_of::<Compiled>();
        let mut blocks = Vec::new();
        let mut patterns = Vec::new();
        let mut has_rule_sets = false;
        for (key, servers) in &policy.0 {
            let prefix = key.to_ascii_lowercase();
            let endpoints: Arc<[DnsEndpoint]> = servers
                .iter()
                .map(|server| {
                    DnsEndpoint::parse(server).map_err(|error| {
                        diagnostics::context(
                            error,
                            "dns.nameserver-policy",
                            CompileReason::InvalidEndpoint,
                        )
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
        })
    }

    pub(super) fn endpoints(&self) -> impl Iterator<Item = &DnsEndpoint> {
        self.compiled.blocks.iter().flat_map(|block| {
            let (patterns, endpoints): (&[Pattern], &[DnsEndpoint]) = match block {
                Block::Domains(patterns) => (patterns.as_ref(), &[]),
                Block::GeoSites { endpoints, .. } | Block::RuleSets { endpoints, .. } => {
                    (&[], endpoints.as_ref())
                }
            };
            patterns
                .iter()
                .flat_map(|pattern| pattern.endpoints.iter())
                .chain(endpoints)
        })
    }

    pub(super) fn validate_rule_sets(
        &self,
        backend: Option<&dyn PolicyRuleSets>,
    ) -> io::Result<()> {
        for block in self.compiled.blocks.iter() {
            if let Block::RuleSets { names, .. } = block {
                validate_rule_set_names(names, backend)?;
            }
        }
        Ok(())
    }

    pub(super) fn bind(
        &self,
        backend: Option<Arc<dyn PolicyRuleSets>>,
        geosite: Option<Arc<GeoSiteCatalog>>,
        require_geosite: bool,
    ) -> io::Result<CompiledPolicy> {
        self.bind_inner(backend, geosite, require_geosite)
            .map_err(|error| {
                diagnostics::context(
                    error,
                    "dns.nameserver-policy",
                    CompileReason::ResourceBinding,
                )
            })
    }

    fn bind_inner(
        &self,
        backend: Option<Arc<dyn PolicyRuleSets>>,
        geosite: Option<Arc<GeoSiteCatalog>>,
        require_geosite: bool,
    ) -> io::Result<CompiledPolicy> {
        // Keep resource validation in policy order; no serving catalog is
        // pinned until a query actually reaches a rule-set block.
        for block in self.compiled.blocks.iter() {
            match block {
                Block::GeoSites { selectors, .. } if require_geosite => {
                    let catalog = geosite.as_ref().ok_or_else(missing_geosite)?;
                    for selector in selectors {
                        catalog.matches(selector, "")?;
                    }
                }
                Block::RuleSets { names, .. } => {
                    validate_rule_set_names(names, backend.as_deref())?;
                }
                _ => {}
            }
        }
        Ok(CompiledPolicy {
            compiled: self.compiled.clone(),
            backend,
            geosite,
            initial: false,
        })
    }
}

impl CompiledPolicy {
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

#[cfg(test)]
mod plan_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct Backend {
        valid: AtomicBool,
        validations: AtomicUsize,
        pins: AtomicUsize,
    }

    impl Backend {
        fn new(valid: bool) -> Arc<Self> {
            Arc::new(Self {
                valid: AtomicBool::new(valid),
                validations: AtomicUsize::new(0),
                pins: AtomicUsize::new(0),
            })
        }
    }

    struct Pinned;

    impl PinnedPolicyRuleSets for Pinned {
        fn matches(&self, names: &[String]) -> bool {
            names.iter().any(|name| name == "match")
        }
    }

    impl PolicyRuleSets for Backend {
        fn validate(&self, _: &[String]) -> io::Result<()> {
            self.validations.fetch_add(1, Ordering::Relaxed);
            if self.valid.load(Ordering::Relaxed) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "synthetic provider is unavailable",
                ))
            }
        }

        fn pin(&self, _: &str, _: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
            self.pins.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(Pinned))
        }
    }

    fn source(entries: &[(&str, &str)]) -> NameserverPolicy {
        NameserverPolicy(
            entries
                .iter()
                .map(|(name, endpoint)| ((*name).into(), vec![(*endpoint).into()]))
                .collect(),
        )
    }

    fn catalog(host: &str) -> Arc<GeoSiteCatalog> {
        catalog_for("fixture", host)
    }

    fn catalog_for(category: &str, host: &str) -> Arc<GeoSiteCatalog> {
        fn field(tag: u8, value: &[u8]) -> Vec<u8> {
            assert!(value.len() < 128);
            let mut bytes = vec![tag, value.len() as u8];
            bytes.extend(value);
            bytes
        }
        let mut domain = vec![8, 3];
        domain.extend(field(18, host.as_bytes()));
        let mut site = field(10, category.as_bytes());
        site.extend(field(18, &domain));
        Arc::new(GeoSiteCatalog::from_bytes(&field(10, &site), &[category.into()]).unwrap())
    }

    fn selected(policy: &CompiledPolicy, host: &str) -> Arc<[DnsEndpoint]> {
        policy.select(host).unwrap().unwrap()
    }

    #[test]
    fn pure_plan_reuses_compilation_while_binding_each_owners_resources_and_order() {
        let plan = PolicyPlan::compile(&source(&[
            ("first.test", "127.0.0.1"),
            ("geosite:fixture", "127.0.0.2"),
            ("rule-set:match", "127.0.0.3"),
            ("late.test", "127.0.0.4"),
        ]))
        .unwrap();
        let first_backend = Backend::new(true);
        let second_backend = Backend::new(true);
        let first = plan
            .bind(
                Some(first_backend.clone()),
                Some(catalog("alpha.test")),
                true,
            )
            .unwrap();
        let second = plan
            .bind(
                Some(second_backend.clone()),
                Some(catalog("beta.test")),
                true,
            )
            .unwrap();
        assert_eq!(
            plan.endpoints().cloned().collect::<Vec<_>>(),
            [
                DnsEndpoint::parse("127.0.0.1").unwrap(),
                DnsEndpoint::parse("127.0.0.2").unwrap(),
                DnsEndpoint::parse("127.0.0.3").unwrap(),
                DnsEndpoint::parse("127.0.0.4").unwrap(),
            ]
        );
        assert!(Arc::ptr_eq(&plan.compiled, &first.compiled));
        assert!(Arc::ptr_eq(&first.compiled, &second.compiled));
        for backend in [&first_backend, &second_backend] {
            assert_eq!(backend.validations.load(Ordering::Relaxed), 1);
            assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
        }
        assert_eq!(
            selected(&first, "first.test").as_ref(),
            &[DnsEndpoint::parse("127.0.0.1").unwrap()]
        );
        assert_eq!(
            selected(&first, "alpha.test").as_ref(),
            &[DnsEndpoint::parse("127.0.0.2").unwrap()]
        );
        assert_eq!(
            selected(&second, "beta.test").as_ref(),
            &[DnsEndpoint::parse("127.0.0.2").unwrap()]
        );
        assert_eq!(
            selected(&second, "alpha.test").as_ref(),
            &[DnsEndpoint::parse("127.0.0.3").unwrap()]
        );
        assert_eq!(
            selected(&first, "late.test").as_ref(),
            &[DnsEndpoint::parse("127.0.0.3").unwrap()]
        );
        assert_eq!(first_backend.pins.load(Ordering::Relaxed), 1);
        assert_eq!(second_backend.pins.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn every_bind_rechecks_required_definitions_and_catalog_without_query_pins() {
        let plan = PolicyPlan::compile(&source(&[
            ("rule-set:match", "127.0.0.1"),
            ("geosite:fixture", "127.0.0.2"),
        ]))
        .unwrap();
        assert_eq!(
            plan.validate_rule_sets(None).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let backend = Backend::new(true);
        plan.validate_rule_sets(Some(backend.as_ref())).unwrap();
        let bound = plan
            .bind(Some(backend.clone()), Some(catalog("alpha.test")), true)
            .unwrap();
        backend.valid.store(false, Ordering::Relaxed);
        assert_eq!(
            plan.bind(Some(backend.clone()), Some(catalog("alpha.test")), true)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotFound
        );
        backend.valid.store(true, Ordering::Relaxed);
        assert_eq!(
            plan.bind(Some(backend.clone()), None, true)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert!(plan
            .bind(
                Some(backend.clone()),
                Some(catalog_for("other", "other.test")),
                true
            )
            .is_err());
        assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
        assert!(Arc::ptr_eq(&plan.compiled, &bound.compiled));

        let lazy = plan.bind(Some(backend.clone()), None, false).unwrap();
        assert!(lazy.geosite.is_none());
        assert!(!lazy.initial);
        assert_eq!(backend.pins.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn pure_compile_keeps_syntax_and_source_limits_without_requiring_bindings() {
        for policy in [
            source(&[("rule-set:", "127.0.0.1")]),
            source(&[("geosite:!", "127.0.0.1")]),
            source(&[("rule-set:match", "ftp://invalid.test")]),
            source(&[("same.test", "127.0.0.1"), ("same.test", "127.0.0.2")]),
            source(&[(&"x".repeat(MAX_KEY_BYTES + 1), "127.0.0.1")]),
        ] {
            assert!(PolicyPlan::compile(&policy).is_err());
        }
        let entries = NameserverPolicy(
            (0..=MAX_ENTRIES)
                .map(|index| (format!("{index}.test"), vec!["127.0.0.1".into()]))
                .collect(),
        );
        assert!(PolicyPlan::compile(&entries).is_err());
        assert!(PolicyPlan::compile(&source(&[
            ("geosite:fixture", "127.0.0.1"),
            ("rule-set:unbound", "127.0.0.2")
        ]))
        .is_ok());
        assert!(CompiledPolicy::new(&source(&[("rule-set:match", "127.0.0.1")]), None).is_err());
        assert!(CompiledPolicy::new_with_geosite(
            &source(&[("geosite:fixture", "127.0.0.1")]),
            None,
            None
        )
        .is_err());
    }
}
