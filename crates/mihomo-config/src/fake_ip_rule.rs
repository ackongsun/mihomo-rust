use std::borrow::Cow;

use mihomo_geodata::geosite::validate_selector;

use crate::ConfigError;

const MAX_RULES: usize = 1024;
const MAX_RULE_BYTES: usize = 4096;
const MAX_SOURCE_BYTES: usize = 1024 * 1024;
const MAX_PROVIDERS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpRuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    DomainWildcard,
    GeoSite,
    RuleSet,
    Match,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpRuleAction {
    FakeIp,
    RealIp,
}

/// One ordered Fake-IP filter rule. Regex syntax and resource availability
/// belong to complete runtime compilation, rather than this pure parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeIpRule<'a> {
    pub kind: FakeIpRuleKind,
    pub payload: Cow<'a, str>,
    pub action: FakeIpRuleAction,
    pub src: bool,
    pub no_resolve: bool,
}

fn invalid() -> ConfigError {
    ConfigError::validation(
        "dns.fake-ip-filter",
        "invalid Fake-IP filter rule or rule resource bounds exceeded",
    )
}

fn upper_eq(value: &str, expected: &str) -> bool {
    value
        .chars()
        .map(|character| {
            let mut mapped = character.to_uppercase();
            let first = mapped.next().unwrap_or(character);
            // Go uses a one-rune mapping. Rust's multi-character uppercase
            // expansions (such as ligatures) must not become rule keywords.
            if mapped.next().is_none() {
                first
            } else {
                character
            }
        })
        .eq(expected.chars())
}

fn lower_eq(value: &str, expected: &str) -> bool {
    // Go's simple lowercase has no expansion; notably U+0130 maps to i.
    value
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .eq(expected.chars())
}

/// Parse Go's ordered domain-rule filter grammar without loading resources.
/// Fields trim only U+0020. MATCH ignores extra fields; DOMAIN-REGEX rejoins
/// every field between the type and its final action with literal commas.
pub fn parse_fake_ip_rule(raw: &str) -> Result<FakeIpRule<'_>, ConfigError> {
    if raw.len() > MAX_RULE_BYTES {
        return Err(invalid());
    }
    let mut fields = raw.split(',').map(|field| field.trim_matches(' '));
    let type_field = fields.next().unwrap_or_default();
    let kind = [
        ("DOMAIN", FakeIpRuleKind::Domain),
        ("DOMAIN-SUFFIX", FakeIpRuleKind::DomainSuffix),
        ("DOMAIN-KEYWORD", FakeIpRuleKind::DomainKeyword),
        ("DOMAIN-REGEX", FakeIpRuleKind::DomainRegex),
        ("DOMAIN-WILDCARD", FakeIpRuleKind::DomainWildcard),
        ("GEOSITE", FakeIpRuleKind::GeoSite),
        ("RULE-SET", FakeIpRuleKind::RuleSet),
        ("MATCH", FakeIpRuleKind::Match),
    ]
    .into_iter()
    .find(|(name, _)| upper_eq(type_field, name))
    .map(|(_, kind)| kind)
    .ok_or_else(invalid)?;
    let (payload, action) = match kind {
        FakeIpRuleKind::Match => (Cow::Borrowed(""), fields.next().unwrap_or_default()),
        FakeIpRuleKind::DomainRegex => {
            let action = fields.next_back().unwrap_or_default();
            let first = fields.next().unwrap_or_default();
            let payload = if fields.clone().next().is_none() {
                Cow::Borrowed(first)
            } else {
                let mut payload = first.to_owned();
                for field in fields.by_ref() {
                    payload.push(',');
                    payload.push_str(field);
                }
                Cow::Owned(payload)
            };
            (payload, action)
        }
        _ => (
            Cow::Borrowed(fields.next().unwrap_or_default()),
            fields.next().unwrap_or_default(),
        ),
    };
    let action = if lower_eq(action, "fake-ip") {
        FakeIpRuleAction::FakeIp
    } else if lower_eq(action, "real-ip") {
        FakeIpRuleAction::RealIp
    } else {
        return Err(invalid());
    };
    if kind != FakeIpRuleKind::Match && payload.is_empty() {
        return Err(invalid());
    }
    match kind {
        FakeIpRuleKind::GeoSite => validate_selector(&payload).map_err(|_| invalid())?,
        FakeIpRuleKind::RuleSet if payload.len() > 256 || payload.chars().any(char::is_control) => {
            return Err(invalid());
        }
        _ => {}
    }
    let mut src = false;
    let mut no_resolve = false;
    if kind == FakeIpRuleKind::RuleSet {
        for parameter in fields {
            src |= parameter == "src";
            no_resolve |= parameter == "no-resolve";
        }
    }
    Ok(FakeIpRule {
        kind,
        payload,
        action,
        src,
        no_resolve: no_resolve || src,
    })
}

/// Check the entire source budget before parsing any rule or retaining names.
/// Every rule is checked even when an earlier MATCH would decide all queries.
pub fn validate_fake_ip_rules(source: &[String]) -> Result<(), ConfigError> {
    if source.len() > MAX_RULES {
        return Err(invalid());
    }
    let mut bytes = 0usize;
    for raw in source {
        if raw.len() > MAX_RULE_BYTES {
            return Err(invalid());
        }
        bytes = bytes.checked_add(raw.len()).ok_or_else(invalid)?;
        if bytes > MAX_SOURCE_BYTES {
            return Err(invalid());
        }
    }
    for raw in source {
        parse_fake_ip_rule(raw)?;
    }
    Ok(())
}

/// Collect case-sensitive, single provider names for active rule filters.
/// Inactive filters use syntax validation without this distinct-name limit.
pub fn fake_ip_rule_provider_names(source: &[String]) -> Result<Vec<String>, ConfigError> {
    validate_fake_ip_rules(source)?;
    let mut names = Vec::new();
    for raw in source {
        let rule = parse_fake_ip_rule(raw)?;
        if rule.kind == FakeIpRuleKind::RuleSet
            && !names.iter().any(|name| name == rule.payload.as_ref())
        {
            if names.len() == MAX_PROVIDERS {
                return Err(invalid());
            }
            names.push(rule.payload.into_owned());
        }
    }
    Ok(names)
}
