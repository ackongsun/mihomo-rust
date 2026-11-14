use std::borrow::Cow;
use std::io;
use std::sync::Arc;

use mihomo_config::{
    fake_ip_geosite_payload, fake_ip_rule_set_names, fake_ip_rule_set_payload, DnsFallbackFilter,
};
use mihomo_geodata::geosite::{validate_selector, GeoSiteCatalog};

use crate::diagnostics::{self, CompileReason};
use crate::policy::PolicyRuleSets;

/// Compiled Clash DNS wildcard labels. A bare '*' matches one label; the '+.'
/// prefix includes the apex and any number of labels. No regex engine or
/// per-request pattern compilation is needed.
#[derive(Clone)]
pub(super) struct DomainFilter {
    patterns: Arc<[Pattern]>,
    whitelist: bool,
    geosite: Option<GeoSiteFilter>,
    rule_sets: Option<RuleSetFilter>,
}
#[derive(Clone)]
struct GeoSiteFilter {
    selectors: Arc<[String]>,
    catalog: Arc<GeoSiteCatalog>,
}
#[derive(Clone)]
struct RuleSetFilter {
    names: Arc<[String]>,
    backend: Arc<dyn PolicyRuleSets>,
}
struct Pattern {
    suffix: String,
    minimum_bytes: usize,
    apex: bool,
    recursive: bool,
}
impl DomainFilter {
    /// Go's fallback trie accepts a wider grammar than the fake-IP entrance.
    pub(super) fn new_fallback(patterns: &[String]) -> io::Result<Self> {
        DnsFallbackFilter {
            geoip: false,
            geoip_code: String::new(),
            domain: patterns.to_vec(),
            ..DnsFallbackFilter::default()
        }
        .validate()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS fallback domain filter",
            )
        })?;
        let patterns: Vec<_> = patterns
            .iter()
            .map(|raw| {
                let (text, apex, recursive) = pattern_parts(raw);
                let suffix = go_lower(text);
                Pattern {
                    minimum_bytes: minimum_pattern_bytes(&suffix),
                    suffix,
                    apex,
                    recursive,
                }
            })
            .collect();
        Ok(Self {
            patterns: patterns.into(),
            whitelist: false,
            geosite: None,
            rule_sets: None,
        })
    }

    /// Match an already rendered Go DNS presentation key. The transport has
    /// escaped labels and removed trailing dots; do not parse escapes or IDNA.
    pub(super) fn matches(&self, name: &str) -> bool {
        let normalized = if name.is_ascii() {
            Cow::Borrowed(name)
        } else {
            Cow::Owned(go_lower(name))
        };
        self.matches_name(&normalized, true)
    }

    #[cfg(test)]
    pub(super) fn new(patterns: &[String], whitelist: bool) -> io::Result<Self> {
        Self::new_with_geosite(patterns, whitelist, None)
    }

    /// Validate inactive metadata without binding or opening a GeoSite catalog.
    pub(super) fn validate_fake(patterns: &[String]) -> io::Result<()> {
        if patterns.len() > 1024 {
            return Err(invalid_fake());
        }
        for raw in patterns {
            if raw.is_empty()
                || raw.len() > 253
                || raw.trim() != raw
                || raw.chars().any(char::is_control)
            {
                return Err(invalid_fake());
            }
            if let Some(payload) = fake_ip_rule_set_payload(raw) {
                if payload.split(',').any(str::is_empty) {
                    return Err(invalid_fake());
                }
            } else if let Some(payload) = fake_ip_geosite_payload(raw) {
                for selector in payload.split(',') {
                    validate_selector(selector).map_err(|_| invalid_fake())?;
                }
            } else {
                let (text, _, _) = pattern_parts(raw);
                if text.is_empty()
                    || !text.is_ascii()
                    || text.split('.').any(|label| {
                        label.is_empty()
                            || label.len() > 63
                            || (label != "*"
                                && !label
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
                    })
                {
                    return Err(invalid_fake());
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn new_with_geosite(
        source: &[String],
        whitelist: bool,
        catalog: Option<Arc<GeoSiteCatalog>>,
    ) -> io::Result<Self> {
        Self::new_with_resources(source, whitelist, catalog, None)
    }

    #[cfg(test)]
    pub(super) fn new_with_resources(
        source: &[String],
        whitelist: bool,
        catalog: Option<Arc<GeoSiteCatalog>>,
        backend: Option<Arc<dyn PolicyRuleSets>>,
    ) -> io::Result<Self> {
        FakeFilterPlan::compile(source, whitelist)?.bind(catalog, backend)
    }
    /// True means this name receives a synthetic address.
    pub(super) fn should_fake(&self, name: &str) -> io::Result<bool> {
        let name = name.strip_suffix('.').unwrap_or(name);
        let mut matched = self.matches_name(name, false)
            || self.geosite.as_ref().is_some_and(|filter| {
                filter.selectors.iter().any(|selector| {
                    filter
                        .catalog
                        .matches(selector, name)
                        .expect("DNS fake-IP GeoSite selector was validated at construction")
                })
            });
        if let Some(filter) = self.rule_sets.as_ref().filter(|_| !matched) {
            // All referenced sets see one serving catalog. Release its
            // read pin here, before real DNS or Fake-IP allocation starts.
            let pinned = filter.backend.pin(name, false)?;
            matched = pinned.matches(&filter.names);
        }
        Ok(matched == self.whitelist)
    }

    fn matches_name(&self, name: &str, go_domain_set: bool) -> bool {
        if name.is_empty() {
            return false;
        }
        self.patterns.iter().any(|pattern| {
            // Internal Go DomainSet wildcards can consume an empty segment.
            // All literal bytes are still required, so oversized patterns can
            // be rejected without scanning their label contents per query.
            if name.len() < pattern.minimum_bytes {
                return false;
            }
            let mut labels = name.rsplit('.');
            let matched = pattern.suffix.rsplit('.').all(|expected| {
                labels.next().is_some_and(|label| {
                    if expected == "*" {
                        !label.is_empty() || go_domain_set && labels.clone().next().is_some()
                    } else {
                        label.eq_ignore_ascii_case(expected)
                    }
                })
            });
            matched
                && (if pattern.recursive {
                    if go_domain_set {
                        match labels.next() {
                            None => pattern.apex,
                            Some(prefix) => !prefix.is_empty() || labels.next().is_some(),
                        }
                    } else {
                        pattern.apex || labels.next().is_some()
                    }
                } else {
                    labels.next().is_none()
                })
        })
    }
}

/// Pure, bounded Fake-IP syntax. Binding never reparses source text and
/// shares only immutable patterns, selectors and provider names.
pub(super) struct FakeFilterPlan {
    patterns: Arc<[Pattern]>,
    whitelist: bool,
    selectors: Arc<[String]>,
    names: Arc<[String]>,
}

impl FakeFilterPlan {
    pub(super) fn compile(source: &[String], whitelist: bool) -> io::Result<Self> {
        DomainFilter::validate_fake(source)?;
        let names = fake_ip_rule_set_names(source).map_err(|_| invalid_fake())?;
        let mut patterns = Vec::new();
        let mut selectors = Vec::<String>::new();
        for raw in source {
            if fake_ip_rule_set_payload(raw).is_some() {
                continue;
            }
            if let Some(payload) = fake_ip_geosite_payload(raw) {
                for selector in payload.split(',') {
                    if !selectors.iter().any(|value| value == selector) {
                        if selectors.len() == 64 {
                            return Err(invalid_fake());
                        }
                        selectors.push(selector.to_owned());
                    }
                }
            } else {
                let (text, apex, recursive) = pattern_parts(raw);
                patterns.push(Pattern {
                    suffix: text.to_ascii_lowercase(),
                    minimum_bytes: minimum_pattern_bytes(text),
                    apex,
                    recursive,
                });
            }
        }
        Ok(Self {
            patterns: patterns.into(),
            whitelist,
            selectors: selectors.into(),
            names: names.into(),
        })
    }

    pub(super) fn validate_rule_sets(
        &self,
        backend: Option<&dyn PolicyRuleSets>,
    ) -> io::Result<()> {
        if !self.names.is_empty() {
            backend
                .ok_or_else(invalid_fake)
                .and_then(|backend| backend.validate(&self.names))
                .map_err(|error| {
                    diagnostics::context(
                        error,
                        "dns.fake-ip-filter",
                        CompileReason::InvalidRuleSetReference,
                    )
                })?;
        }
        Ok(())
    }

    pub(super) fn bind(
        &self,
        catalog: Option<Arc<GeoSiteCatalog>>,
        backend: Option<Arc<dyn PolicyRuleSets>>,
    ) -> io::Result<DomainFilter> {
        self.validate_rule_sets(backend.as_deref())?;
        let rule_sets = if self.names.is_empty() {
            None
        } else {
            Some(RuleSetFilter {
                names: self.names.clone(),
                backend: backend.ok_or_else(invalid_fake)?,
            })
        };
        let geosite = if self.selectors.is_empty() {
            None
        } else {
            let catalog = catalog.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "DNS fake-IP GeoSite database is required",
                )
            })?;
            for selector in self.selectors.iter() {
                catalog.matches(selector, "")?;
            }
            Some(GeoSiteFilter {
                selectors: self.selectors.clone(),
                catalog,
            })
        };
        Ok(DomainFilter {
            patterns: self.patterns.clone(),
            whitelist: self.whitelist,
            geosite,
            rule_sets,
        })
    }
}

fn invalid_fake() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS fake-IP filter")
}

fn minimum_pattern_bytes(suffix: &str) -> usize {
    suffix.bytes().filter(|byte| *byte != b'*').count()
}

fn pattern_parts(raw: &str) -> (&str, bool, bool) {
    if let Some(text) = raw.strip_prefix("+.") {
        (text, true, true)
    } else if let Some(text) = raw.strip_prefix('.') {
        (text, false, true)
    } else {
        (raw, true, false)
    }
}

/// Go strings.ToLower maps one rune at a time, without Rust str's contextual
/// final sigma or the full lowercase expansion of U+0130.
pub(super) fn go_lower(value: &str) -> String {
    value
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use mihomo_geodata::geosite::GeoSiteCatalog;

    #[test]
    fn fake_filter_plan_is_unbound_and_can_bind_distinct_catalogs() {
        let plan = FakeFilterPlan::compile(&["geosite:full".into()], false).unwrap();
        assert!(plan.bind(None, None).is_err());
        let first = catalog(&["full"]);
        let second = catalog(&["full"]);
        let first_filter = plan.bind(Some(first.clone()), None).unwrap();
        let second_filter = plan.bind(Some(second.clone()), None).unwrap();
        assert!(Arc::ptr_eq(
            &first_filter.geosite.as_ref().unwrap().catalog,
            &first
        ));
        assert!(Arc::ptr_eq(
            &second_filter.geosite.as_ref().unwrap().catalog,
            &second
        ));
        assert!(Arc::ptr_eq(&first_filter.patterns, &second_filter.patterns));
        assert!(plan.bind(None, None).is_err());
    }

    #[test]
    fn fake_filter_plan_owns_its_syntax_and_compiles_active_bounds() {
        let mut source = vec!["+.real.test".into()];
        let plan = FakeFilterPlan::compile(&source, false).unwrap();
        source[0] = "+.other.test".into();
        let filter = plan.bind(None, None).unwrap();
        assert!(!filter.should_fake("a.real.test").unwrap());
        assert!(filter.should_fake("a.other.test").unwrap());
        let many = (0..65)
            .map(|i| format!("geosite:category{i}"))
            .collect::<Vec<_>>();
        DomainFilter::validate_fake(&many).unwrap();
        assert!(FakeFilterPlan::compile(&many, false).is_err());
    }

    fn field(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![tag];
        let mut length = value.len();
        while length >= 128 {
            bytes.push((length as u8 & 127) | 128);
            length >>= 7;
        }
        bytes.push(length as u8);
        bytes.extend(value);
        bytes
    }

    fn domain(kind: u8, host: &str, attributes: &[(&str, u8, u8)]) -> Vec<u8> {
        let mut bytes = vec![8, kind];
        bytes.extend(field(18, host.as_bytes()));
        for (key, tag, value) in attributes {
            let mut attribute = field(10, key.as_bytes());
            attribute.extend([*tag, *value]);
            bytes.extend(field(26, &attribute));
        }
        bytes
    }

    fn catalog(selectors: &[&str]) -> Arc<GeoSiteCatalog> {
        let mut bytes = Vec::new();
        for (category, domains) in [
            ("FULL", vec![domain(3, "full.test", &[])]),
            ("DOMAIN", vec![domain(2, "suffix.test", &[])]),
            ("PLAIN", vec![domain(0, "Needle", &[])]),
            ("REGEX", vec![domain(1, r"^re[0-9]+\.test$", &[])]),
            (
                "ATTR",
                vec![
                    domain(3, "both.test", &[("flag", 16, 0), ("zero", 24, 0)]),
                    domain(3, "flag.test", &[("flag", 16, 1)]),
                    domain(3, "zero.test", &[("zero", 24, 7)]),
                    domain(3, "none.test", &[]),
                    domain(3, "bang.test", &[("!flag", 16, 0)]),
                ],
            ),
            ("EMPTY", vec![]),
            ("OTHER", vec![domain(3, "other.test", &[])]),
        ] {
            let mut site = field(10, category.as_bytes());
            for record in domains {
                site.extend(field(18, &record));
            }
            bytes.extend(field(10, &site));
        }
        let selectors = selectors
            .iter()
            .map(|selector| (*selector).into())
            .collect::<Vec<_>>();
        Arc::new(GeoSiteCatalog::from_bytes(&bytes, &selectors).unwrap())
    }

    fn assert_fake_selection(patterns: &[&str], selectors: &[&str], cases: &[(&str, bool)]) {
        let patterns = patterns
            .iter()
            .map(|pattern| (*pattern).into())
            .collect::<Vec<_>>();
        let geosite = catalog(selectors);
        for whitelist in [false, true] {
            let filter =
                DomainFilter::new_with_geosite(&patterns, whitelist, Some(Arc::clone(&geosite)))
                    .unwrap();
            for (name, matched) in cases {
                assert_eq!(
                    filter.should_fake(name).unwrap(),
                    *matched == whitelist,
                    "{patterns:?}/{name}/{whitelist}"
                );
            }
        }
    }

    #[test]
    fn filters_distinguish_exact_single_label_and_recursive_apex() {
        for (pattern, yes, no) in [
            (
                "exact.test",
                vec!["EXACT.test."],
                vec!["a.exact.test", "notexact.test"],
            ),
            (
                "*.one.test",
                vec!["a.one.test"],
                vec!["one.test", "a.b.one.test"],
            ),
            (
                ".sub.test",
                vec!["a.sub.test", "a.b.sub.test"],
                vec!["sub.test", "notsub.test"],
            ),
            (
                "+.all.test",
                vec!["all.test", "a.all.test", "a.b.all.test"],
                vec!["notall.test"],
            ),
            (
                "*.*.two.test",
                vec!["a.b.two.test"],
                vec!["a.two.test", "a.b.c.two.test"],
            ),
        ] {
            for whitelist in [false, true] {
                let filter = DomainFilter::new(&[pattern.into()], whitelist).unwrap();
                for name in &yes {
                    assert_eq!(
                        filter.should_fake(name).unwrap(),
                        whitelist,
                        "{pattern}/{name}"
                    );
                }
                for name in &no {
                    assert_eq!(
                        filter.should_fake(name).unwrap(),
                        !whitelist,
                        "{pattern}/{name}"
                    );
                }
            }
        }
    }
    #[test]
    fn unsupported_and_malformed_filters_fail_with_fixed_text() {
        for pattern in [
            "rule-set:",
            "a*.test",
            "",
            "+.",
            "a..test",
            "http://x.test",
            "a\nb.test",
        ] {
            assert_eq!(
                DomainFilter::new(&[pattern.into()], false)
                    .err()
                    .unwrap()
                    .to_string(),
                "invalid DNS fake-IP filter"
            );
        }
    }

    #[test]
    fn rule_set_syntax_validation_is_resource_free_but_construction_requires_backend() {
        for pattern in ["rule-set:provider", "RuLe-SeT:Case,!name@tag,分类:ignored"] {
            let patterns = [pattern.into()];
            DomainFilter::validate_fake(&patterns).unwrap();
            let error = DomainFilter::new(&patterns, false).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                crate::compile_diagnostic(&error).unwrap().reason(),
                CompileReason::InvalidRuleSetReference
            );
        }
    }

    #[test]
    fn geosite_syntax_validation_is_resource_free_but_construction_requires_catalog() {
        for pattern in [
            "geosite:full",
            "GEOSITE:fUlL",
            "geosite:full,other",
            "geosite:!ATTR@flag@zero",
            "geosite:ATTR@@flag@",
            "geosite:full:ignored-by-go",
        ] {
            let patterns = [pattern.into()];
            DomainFilter::validate_fake(&patterns).unwrap();
            for error in [
                DomainFilter::new(&patterns, false).err().unwrap(),
                DomainFilter::new_with_geosite(&patterns, true, None)
                    .err()
                    .unwrap(),
            ] {
                assert_eq!(error.kind(), io::ErrorKind::NotFound);
                assert_eq!(
                    error.to_string(),
                    "DNS fake-IP GeoSite database is required"
                );
            }
        }
    }

    #[test]
    fn fake_geosite_and_ordinary_wildcards_are_or_before_mode_inversion() {
        assert_fake_selection(
            &["*.ordinary.test", "geosite:full", "+.recursive.test"],
            &["full"],
            &[
                ("one.ordinary.test", true),
                ("FULL.TEST.", true),
                ("recursive.test", true),
                ("a.b.recursive.test", true),
                ("ordinary.test", false),
                ("a.b.ordinary.test", false),
                ("child.full.test", false),
                ("absent.test", false),
                ("", false),
            ],
        );
    }

    #[test]
    fn fake_geosite_prefix_case_comma_or_and_first_colon_payload_follow_go() {
        assert_fake_selection(
            &["GeOsItE:fUlL,oThEr:uncompiled-ignored-suffix"],
            &["fUlL", "oThEr"],
            &[
                ("full.test", true),
                ("other.test", true),
                ("absent.test", false),
            ],
        );
    }

    #[test]
    fn fake_geosite_four_types_preserve_raw_plain_and_regex_query_case() {
        assert_fake_selection(
            &["geosite:FULL,DOMAIN,PLAIN,REGEX"],
            &["FULL", "DOMAIN", "PLAIN", "REGEX"],
            &[
                ("FULL.TEST.", true),
                ("a.SUFFIX.test", true),
                ("aNeedleb.test", true),
                ("re17.test.", true),
                ("aneedleb.test", false),
                ("RE17.test", false),
                ("child.full.test", false),
                ("notsuffix.test", false),
                ("xre17.test", false),
            ],
        );
    }

    #[test]
    fn fake_geosite_attributes_match_key_presence_including_false_and_zero() {
        assert_fake_selection(
            &["geosite:ATTR@fLaG@ZERO"],
            &["ATTR@fLaG@ZERO"],
            &[
                ("both.test", true),
                ("flag.test", false),
                ("zero.test", false),
                ("none.test", false),
                ("bang.test", false),
            ],
        );
        assert_fake_selection(
            &["geosite:ATTR@flag"],
            &["ATTR@flag"],
            &[
                ("both.test", true),
                ("flag.test", true),
                ("none.test", false),
            ],
        );
    }

    #[test]
    fn fake_geosite_selector_negation_and_literal_bang_attribute_remain_distinct() {
        assert_fake_selection(
            &["geosite:!ATTR@flag"],
            &["!ATTR@flag"],
            &[
                ("both.test", false),
                ("flag.test", false),
                ("zero.test", true),
                ("none.test", true),
                ("bang.test", true),
                ("unlisted.test", true),
                ("", false),
            ],
        );
        assert_fake_selection(
            &["geosite:ATTR@!flag"],
            &["ATTR@!flag"],
            &[
                ("bang.test", true),
                ("both.test", false),
                ("none.test", false),
            ],
        );
        assert_fake_selection(
            &["geosite:!FULL"],
            &["!FULL"],
            &[("full.test", false), ("other.test", true), ("", false)],
        );
    }

    #[test]
    fn fake_geosite_empty_category_and_empty_attribute_result_are_valid() {
        for selector in ["EMPTY", "ATTR@absent"] {
            assert_fake_selection(
                &[&format!("geosite:{selector}")],
                &[selector],
                &[("both.test", false), ("unlisted.test", false), ("", false)],
            );
        }
        assert_fake_selection(
            &["geosite:!EMPTY"],
            &["!EMPTY"],
            &[("unlisted.test", true), ("", false)],
        );
    }

    #[test]
    fn fake_geosite_prevalidates_every_selector_even_after_an_ordinary_hit() {
        for patterns in [
            vec!["+.test".into(), "geosite:FULL,OTHER".into()],
            vec!["geosite:FULL".into(), "geosite:OTHER".into()],
            vec!["geosite:fUlL".into()],
        ] {
            let error = DomainFilter::new_with_geosite(&patterns, false, Some(catalog(&["FULL"])))
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "GeoSite selector was not compiled");
        }
    }

    #[test]
    fn fake_geosite_retains_one_immutable_shared_catalog_for_queries() {
        let geosite = catalog(&["FULL"]);
        let patterns = ["geosite:FULL".into()];
        let first =
            DomainFilter::new_with_geosite(&patterns, false, Some(Arc::clone(&geosite))).unwrap();
        let second =
            DomainFilter::new_with_geosite(&patterns, true, Some(Arc::clone(&geosite))).unwrap();
        assert_eq!(Arc::strong_count(&geosite), 3);
        drop(geosite);
        for _ in 0..3 {
            assert!(!first.should_fake("full.test").unwrap());
            assert!(first.should_fake("absent.test").unwrap());
            assert!(second.should_fake("full.test").unwrap());
            assert!(!second.should_fake("absent.test").unwrap());
        }
    }

    #[test]
    fn fake_filter_syntax_rejects_malformed_selectors_and_invalid_ordinary_patterns() {
        for pattern in [
            "geosite:",
            "GEOSITE:!",
            "geosite:full,",
            "geosite:,full",
            "geosite:full,,other",
            "geosite::ignored",
            "rule-set:",
            "a*.test",
            "a..test",
            "trailing.test.",
            " leading.test",
            "trailing.test ",
            "http://private-secret.test",
            "a\nb.test",
            "geosite:full\nsecret",
            "",
            "+.",
        ] {
            let patterns = [pattern.into()];
            let error = DomainFilter::validate_fake(&patterns).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{pattern:?}");
            assert_eq!(error.to_string(), "invalid DNS fake-IP filter");
            assert!(
                DomainFilter::new_with_geosite(&patterns, false, Some(catalog(&["FULL"]))).is_err()
            );
        }
    }

    #[test]
    fn fake_filter_entry_and_count_bounds_include_classifier_and_wildcard_prefixes() {
        let exact = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(exact.len(), 253);
        DomainFilter::validate_fake(std::slice::from_ref(&exact)).unwrap();
        DomainFilter::new(std::slice::from_ref(&exact), false).unwrap();
        let selector = format!("geosite:{}", "a".repeat(245));
        assert_eq!(selector.len(), 253);
        DomainFilter::validate_fake(std::slice::from_ref(&selector)).unwrap();
        for oversized in [
            format!("{exact}a"),
            format!("+.{exact}"),
            format!("{selector}a"),
        ] {
            assert!(DomainFilter::validate_fake(std::slice::from_ref(&oversized)).is_err());
            assert!(DomainFilter::new(std::slice::from_ref(&oversized), false).is_err());
        }
        let ordinary = vec!["one.test".into(); 1024];
        DomainFilter::validate_fake(&ordinary).unwrap();
        DomainFilter::new(&ordinary, false).unwrap();
        let selectors = vec!["geosite:FULL".into(); 1024];
        DomainFilter::validate_fake(&selectors).unwrap();
        DomainFilter::new_with_geosite(&selectors, true, Some(catalog(&["FULL"]))).unwrap();
        for oversized in [
            vec!["one.test".into(); 1025],
            vec!["geosite:FULL".into(); 1025],
        ] {
            let error = DomainFilter::validate_fake(&oversized).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), "invalid DNS fake-IP filter");
        }
    }

    #[test]
    fn fake_geosite_distinct_selector_budget_is_enforced_only_during_binding() {
        let selectors = (0..64)
            .map(|index| format!("FULL@missing{index}"))
            .collect::<Vec<_>>();
        let requested = selectors.iter().map(String::as_str).collect::<Vec<_>>();
        let geosite = catalog(&requested);
        let mut patterns = selectors
            .iter()
            .map(|selector| format!("geosite:{selector}"))
            .collect::<Vec<_>>();
        DomainFilter::new_with_geosite(&patterns, false, Some(Arc::clone(&geosite))).unwrap();
        patterns.push("geosite:FULL@over-budget".into());
        DomainFilter::validate_fake(&patterns).unwrap();
        let error = DomainFilter::new_with_geosite(&patterns, false, Some(geosite))
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "invalid DNS fake-IP filter");
    }

    #[test]
    fn empty_fake_filters_and_fallback_literal_classifier_keep_existing_semantics() {
        for whitelist in [false, true] {
            let filter = DomainFilter::new_with_geosite(&[], whitelist, None).unwrap();
            assert_eq!(filter.should_fake("any.test").unwrap(), !whitelist);
        }
        let fallback = DomainFilter::new_fallback(&["GEOSITE:full".into()]).unwrap();
        assert!(fallback.matches("geosite:full"));
        assert!(!fallback.matches("full.test"));
    }
}
