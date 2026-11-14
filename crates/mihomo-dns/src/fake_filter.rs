//! Ordered Fake-IP rules, separate from routing's deliberately stricter grammar.
use std::io;
use std::sync::Arc;

use hickory_resolver::proto::rr::Name;
use mihomo_config::{
    fake_ip_rule_provider_names, parse_fake_ip_rule, validate_fake_ip_rules, Dns, EnhancedMode,
    FakeIpFilterMode, FakeIpRule, FakeIpRuleAction, FakeIpRuleKind,
};
use mihomo_geodata::geosite::GeoSiteCatalog;
use mihomo_regexp::{CompiledRegexSet, QueryBudget, RegexSet};

use crate::diagnostics::{self, CompileReason};
use crate::filter::{go_lower, DomainFilter, FakeFilterPlan};
use crate::policy::{PinnedPolicyRuleSets, PolicyRuleSets};

pub(super) enum FakeIpFilterPlan {
    List(FakeFilterPlan),
    Rules(Box<RulePlan>),
}

pub(super) enum FakeIpFilter {
    List(DomainFilter),
    Rules(Box<RuleFilter>),
}

struct Entry {
    matcher: Matcher,
    action: FakeIpRuleAction,
}

enum Matcher {
    Domain(String),
    Suffix(String),
    Keyword(String),
    Wildcard(String),
    Regex(usize),
    GeoSite(usize),
    RuleSet(usize),
    Match,
}

pub(super) struct RulePlan {
    entries: Arc<[Entry]>,
    names: Arc<[String]>,
    selectors: Arc<[String]>,
    regex: CompiledRegexSet,
}

pub(super) struct RuleFilter {
    entries: Arc<[Entry]>,
    names: Arc<[String]>,
    selectors: Arc<[String]>,
    catalog: Option<Arc<GeoSiteCatalog>>,
    backend: Option<Arc<dyn PolicyRuleSets>>,
    regex: RegexSet,
}

fn parsed(source: &[String]) -> io::Result<Vec<FakeIpRule<'_>>> {
    validate_fake_ip_rules(source).map_err(|_| invalid())?;
    source
        .iter()
        .map(|line| parse_fake_ip_rule(line).map_err(|_| invalid()))
        .collect()
}

fn regex(source: &[FakeIpRule<'_>]) -> io::Result<CompiledRegexSet> {
    let patterns: Vec<_> = source
        .iter()
        .filter(|rule| rule.kind == FakeIpRuleKind::DomainRegex)
        .map(|rule| rule.payload.as_ref())
        .collect();
    CompiledRegexSet::compile(&patterns)
        .map_err(|error| diagnostics::regex(error, io::ErrorKind::InvalidInput))
}

impl FakeIpFilterPlan {
    pub(super) fn validate(config: &Dns) -> io::Result<()> {
        Self::validate_inner(config).map_err(|error| {
            diagnostics::context(error, "dns.fake-ip-filter", CompileReason::InvalidFilter)
        })
    }

    fn validate_inner(config: &Dns) -> io::Result<()> {
        if !config.enable {
            return Ok(());
        }
        match config.resolved_filter_mode().map_err(|_| invalid())? {
            FakeIpFilterMode::Rule => {
                regex(&parsed(&config.fake_ip_filter)?)?;
                Ok(())
            }
            _ => DomainFilter::validate_fake(&config.fake_ip_filter),
        }
    }

    pub(super) fn compile(config: &Dns) -> io::Result<Self> {
        Self::compile_inner(config).map_err(|error| {
            diagnostics::context(error, "dns.fake-ip-filter", CompileReason::InvalidFilter)
        })
    }

    fn compile_inner(config: &Dns) -> io::Result<Self> {
        let active = config.enable
            && config.resolved_enhanced_mode().map_err(|_| invalid())?
                == Some(EnhancedMode::FakeIp);
        if !active {
            Self::validate(config)?;
            return Ok(Self::List(FakeFilterPlan::compile(&[], false)?));
        }
        let mode = config.resolved_filter_mode().map_err(|_| invalid())?;
        if mode == FakeIpFilterMode::Rule {
            return Ok(Self::Rules(Box::new(RulePlan::compile(
                &config.fake_ip_filter,
            )?)));
        }
        Ok(Self::List(FakeFilterPlan::compile(
            &config.fake_ip_filter,
            mode == FakeIpFilterMode::Whitelist,
        )?))
    }

    pub(super) fn validate_rule_sets(
        &self,
        backend: Option<&dyn PolicyRuleSets>,
    ) -> io::Result<()> {
        match self {
            Self::List(plan) => plan.validate_rule_sets(backend),
            Self::Rules(plan) => plan.validate_rule_sets(backend),
        }
        .map_err(|error| {
            diagnostics::context(
                error,
                "dns.fake-ip-filter",
                CompileReason::InvalidRuleSetReference,
            )
        })
    }

    pub(super) fn bind(
        &self,
        catalog: Option<Arc<GeoSiteCatalog>>,
        backend: Option<Arc<dyn PolicyRuleSets>>,
    ) -> io::Result<FakeIpFilter> {
        match self {
            Self::List(plan) => plan.bind(catalog, backend).map(FakeIpFilter::List),
            Self::Rules(plan) => plan
                .bind(catalog, backend)
                .map(|filter| FakeIpFilter::Rules(Box::new(filter))),
        }
        .map_err(|error| {
            diagnostics::context(error, "dns.fake-ip-filter", CompileReason::ResourceBinding)
        })
    }
}

impl RulePlan {
    fn compile(source: &[String]) -> io::Result<Self> {
        let names: Arc<[String]> = fake_ip_rule_provider_names(source)
            .map_err(|_| invalid())?
            .into();
        let parsed = parsed(source)?;
        let regex = regex(&parsed)?;
        let mut regex_index = 0;
        let mut selectors = Vec::new();
        let mut entries = Vec::with_capacity(parsed.len());
        for rule in parsed {
            let payload = rule.payload.as_ref();
            let matcher = match rule.kind {
                FakeIpRuleKind::Domain => Matcher::Domain(go_lower(payload)),
                FakeIpRuleKind::DomainSuffix => Matcher::Suffix(go_lower(payload)),
                FakeIpRuleKind::DomainKeyword => Matcher::Keyword(go_lower(payload)),
                FakeIpRuleKind::DomainWildcard => Matcher::Wildcard(go_lower(payload)),
                FakeIpRuleKind::DomainRegex => {
                    let index = regex_index;
                    regex_index += 1;
                    Matcher::Regex(index)
                }
                FakeIpRuleKind::GeoSite => {
                    let index =
                        if let Some(index) = selectors.iter().position(|seen| seen == payload) {
                            index
                        } else {
                            if selectors.len() == 64 {
                                return Err(invalid());
                            }
                            selectors.push(payload.to_owned());
                            selectors.len() - 1
                        };
                    Matcher::GeoSite(index)
                }
                FakeIpRuleKind::RuleSet => Matcher::RuleSet(
                    names
                        .iter()
                        .position(|name| name == payload)
                        .ok_or_else(invalid)?,
                ),
                FakeIpRuleKind::Match => Matcher::Match,
            };
            // The DNS host-only context has zero IP/ports and no resolution
            // helper. src/no-resolve therefore do not change its metadata.
            entries.push(Entry {
                matcher,
                action: rule.action,
            });
        }
        Ok(Self {
            entries: entries.into(),
            names,
            selectors: selectors.into(),
            regex,
        })
    }

    fn validate_rule_sets(&self, backend: Option<&dyn PolicyRuleSets>) -> io::Result<()> {
        if !self.names.is_empty() {
            backend
                .ok_or_else(invalid)
                .and_then(|backend| backend.validate(&self.names))
                .map_err(|error| {
                    diagnostics::error(
                        error.kind(),
                        "dns.fake-ip-filter",
                        CompileReason::InvalidRuleSetReference,
                    )
                })?;
        }
        Ok(())
    }

    fn bind(
        &self,
        catalog: Option<Arc<GeoSiteCatalog>>,
        backend: Option<Arc<dyn PolicyRuleSets>>,
    ) -> io::Result<RuleFilter> {
        self.validate_rule_sets(backend.as_deref())?;
        if !self.selectors.is_empty() {
            let catalog = catalog.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "DNS rule-mode GeoSite database is required",
                )
            })?;
            for selector in self.selectors.iter() {
                catalog.matches(selector, "").map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        "DNS rule-mode GeoSite selector is unavailable",
                    )
                })?;
            }
        }
        let regex = self
            .regex
            .bind()
            .map_err(|error| diagnostics::regex(error, io::ErrorKind::Other))?;
        Ok(RuleFilter {
            entries: self.entries.clone(),
            names: self.names.clone(),
            selectors: self.selectors.clone(),
            regex,
            catalog: (!self.selectors.is_empty()).then_some(catalog).flatten(),
            backend: (!self.names.is_empty()).then_some(backend).flatten(),
        })
    }
}

impl FakeIpFilter {
    pub(super) fn should_fake_query(&self, name: &Name, legacy_key: &str) -> io::Result<bool> {
        match self {
            Self::List(filter) => filter.should_fake(legacy_key),
            Self::Rules(filter) => {
                filter.should_fake(&mihomo_transport::dns_exchange::dns_matcher_domain(name)?)
            }
        }
    }

    #[cfg(test)]
    pub(super) fn should_fake(&self, key: &str) -> io::Result<bool> {
        match self {
            Self::List(filter) => filter.should_fake(key),
            Self::Rules(filter) => filter.should_fake(key),
        }
    }
}

impl RuleFilter {
    fn should_fake(&self, key: &str) -> io::Result<bool> {
        if key.len() > 1024 || !key.is_ascii() || key.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS rule-mode presentation key",
            ));
        }
        let mut budget = QueryBudget::default();
        let mut pinned: Option<Box<dyn PinnedPolicyRuleSets>> = None;
        // Membership is stable within one immutable catalog/pin. Memoize only
        // this query's at most 64 distinct references, so repeated ordered
        // clauses cannot repeatedly scan an external resource. Nothing is
        // retained across answers or provider publication.
        let mut geosite_matches = [None; 64];
        let mut provider_matches = [None; 64];
        for entry in self.entries.iter() {
            budget.spend(key.len() + 1).map_err(|_| match_limit())?;
            let matched = match &entry.matcher {
                Matcher::Domain(expected) => {
                    budget.spend(expected.len()).map_err(|_| match_limit())?;
                    key == expected
                }
                Matcher::Suffix(suffix) => {
                    budget.spend(suffix.len()).map_err(|_| match_limit())?;
                    key == suffix
                        || key
                            .strip_suffix(suffix.as_str())
                            .is_some_and(|prefix| prefix.ends_with('.'))
                }
                Matcher::Keyword(keyword) => {
                    budget.spend(keyword.len()).map_err(|_| match_limit())?;
                    key.contains(keyword.as_str())
                }
                Matcher::Wildcard(pattern) => {
                    wildcard(pattern.as_bytes(), key.as_bytes(), &mut budget)?
                }
                Matcher::Regex(index) => self
                    .regex
                    .is_match(*index, key, &mut budget)
                    .map_err(|_| match_limit())?,
                Matcher::GeoSite(index) => {
                    if let Some(matched) = geosite_matches[*index] {
                        matched
                    } else {
                        let matched = self
                            .catalog
                            .as_ref()
                            .ok_or_else(invalid)?
                            .matches(&self.selectors[*index], key)
                            .map_err(|error| {
                                io::Error::new(
                                    error.kind(),
                                    "DNS rule-mode GeoSite matching failed",
                                )
                            })?;
                        geosite_matches[*index] = Some(matched);
                        matched
                    }
                }
                Matcher::RuleSet(index) => {
                    if pinned.is_none() {
                        pinned = Some(
                            self.backend
                                .as_ref()
                                .ok_or_else(invalid)?
                                .pin_rule_filter(key)
                                .map_err(|error| {
                                    io::Error::new(
                                        error.kind(),
                                        "DNS rule-mode providers are unavailable",
                                    )
                                })?,
                        );
                    }
                    if let Some(matched) = provider_matches[*index] {
                        matched
                    } else {
                        let matched = pinned
                            .as_ref()
                            .expect("rule-mode catalog was pinned above")
                            .matches(std::slice::from_ref(&self.names[*index]));
                        provider_matches[*index] = Some(matched);
                        matched
                    }
                }
                Matcher::Match => true,
            };
            if matched {
                return Ok(entry.action == FakeIpRuleAction::FakeIp);
            }
        }
        Ok(true)
    }
}

fn wildcard(pattern: &[u8], input: &[u8], budget: &mut QueryBudget) -> io::Result<bool> {
    let (mut p, mut s) = (0, 0);
    let mut star = None;
    while s < input.len() {
        budget.spend(1).map_err(|_| match_limit())?;
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, s));
                p += 1;
            }
            Some(&expected) if expected == b'?' || expected == input[s] => {
                p += 1;
                s += 1;
            }
            _ => match star.as_mut() {
                Some((position, consumed)) => {
                    *consumed += 1;
                    s = *consumed;
                    p = *position + 1;
                }
                None => return Ok(false),
            },
        }
    }
    while pattern.get(p) == Some(&b'*') {
        budget.spend(1).map_err(|_| match_limit())?;
        p += 1;
    }
    Ok(p == pattern.len())
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid or unsupported DNS rule-mode filter",
    )
}
fn match_limit() -> io::Error {
    io::Error::other("DNS rule-mode matcher execution failed or exceeded its budget")
}
