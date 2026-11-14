//! Host-only DNS policy bindings. Registry ownership does not retain the core.
use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::{RuleProviderBehavior, RuleProviderConfig};
use mihomo_dns::policy::{PinnedPolicyRuleSets, PolicyRuleSets};
use mihomo_rule_provider::{Catalog, RegistryReader};
use mihomo_rules::Rule;

type Names = BTreeMap<String, (usize, RuleProviderBehavior)>;

pub(super) struct DnsRuleSetBackend {
    names: Arc<Names>,
    reader: RegistryReader,
}
impl DnsRuleSetBackend {
    pub(super) fn new(plans: &[(String, RuleProviderConfig)], reader: RegistryReader) -> Self {
        Self {
            names: Arc::new(
                plans
                    .iter()
                    .enumerate()
                    .map(|(index, (name, plan))| (name.clone(), (index, plan.behavior)))
                    .collect(),
            ),
            reader,
        }
    }

    fn pin_context(
        &self,
        domain: &str,
        initial: bool,
        rule_filter: bool,
    ) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        let catalog = if initial {
            self.reader.pin()
        } else {
            self.reader
                .pin_serving()
                .map_err(|_| super::providers::not_ready())?
        };
        let mut flow = FlowMetadata::new(Network::Tcp, Destination::Domain(domain.to_owned()), 0);
        // Metadata{Host: domain}: TCP, zero ports, no client/process/IP lookup.
        flow.source_port = Some(0);
        Ok(Box::new(Pinned {
            names: self.names.clone(),
            catalog,
            flow,
            rule_filter,
        }))
    }
}
impl PolicyRuleSets for DnsRuleSetBackend {
    fn generation(&self) -> u64 {
        self.reader.generation()
    }
    fn validate(&self, names: &[String]) -> io::Result<()> {
        for name in names {
            match self.names.get(name) {
                Some((_, RuleProviderBehavior::Domain | RuleProviderBehavior::Classical)) => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "DNS policy requires an existing domain or classical rule provider",
                    ))
                }
            }
        }
        Ok(())
    }
    fn pin(&self, domain: &str, initial: bool) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        self.pin_context(domain, initial, false)
    }
    fn pin_rule_filter(&self, domain: &str) -> io::Result<Box<dyn PinnedPolicyRuleSets>> {
        self.pin_context(domain, false, true)
    }
}
struct Pinned {
    names: Arc<Names>,
    catalog: Arc<Catalog>,
    flow: FlowMetadata,
    rule_filter: bool,
}
impl PinnedPolicyRuleSets for Pinned {
    fn generation(&self) -> u64 {
        self.catalog.generation()
    }
    fn matches(&self, names: &[String]) -> bool {
        names.iter().any(|name| {
            self.names.get(name).is_some_and(|(index, _)| {
                self.catalog.version(*index).is_some_and(|version| {
                    let data = version.data();
                    if self.rule_filter {
                        if let Some(rules) = data.classical_rules() {
                            return rules
                                .iter()
                                .any(|rule| classical_filter_match(rule, &self.flow));
                        }
                    }
                    data.matches(&self.flow, None)
                })
            })
        })
    }
}

// General routing retains its existing case-insensitive domain matching.
// Go's Fake-IP skipper passes the wire key unchanged to classical rules. Keep that narrow
// context here without changing the general rule engine or legacy DNS policy.
fn classical_filter_match(rule: &Rule, flow: &FlowMetadata) -> bool {
    let host = flow.routing_host().unwrap_or_default();
    let lower = |character: char| character.to_lowercase().next().unwrap_or(character);
    match rule {
        Rule::Domain { host: expected, .. } => host.chars().eq(expected.chars().map(lower)),
        Rule::DomainSuffix { suffix, .. } => {
            let mut input = host.chars().rev();
            suffix
                .chars()
                .rev()
                .map(lower)
                .all(|expected| input.next() == Some(expected))
                && matches!(input.next(), None | Some('.'))
        }
        Rule::DomainKeyword { keyword, .. } if !keyword.is_empty() => {
            host.char_indices().any(|(index, _)| {
                let mut input = host[index..].chars();
                keyword
                    .chars()
                    .map(lower)
                    .all(|expected| input.next() == Some(expected))
            })
        }
        _ => rule.matches(flow, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classical_filter_case_matches_fixed_go_without_changing_routing() {
        for (source, lower, upper, prefix) in [
            ("DOMAIN,word.test,DIRECT", "word.test", "WORD.test", None),
            (
                "DOMAIN-SUFFIX,word.test,DIRECT",
                "a.word.test",
                "a.WORD.test",
                Some("A.word.test"),
            ),
            (
                "DOMAIN-KEYWORD,word,DIRECT",
                "a-word.test",
                "a-WORD.test",
                None,
            ),
        ] {
            let rule = mihomo_rules::parse_rule(source).unwrap();
            let flow =
                |host: &str| FlowMetadata::new(Network::Tcp, Destination::Domain(host.into()), 0);
            assert!(classical_filter_match(&rule, &flow(lower)));
            assert!(!classical_filter_match(&rule, &flow(upper)));
            assert!(
                rule.matches(&flow(upper), None),
                "existing routing behavior remains intact"
            );
            if let Some(prefix) = prefix {
                assert!(classical_filter_match(&rule, &flow(prefix)));
            }
        }
    }

    #[test]
    fn classical_filter_simple_unicode_payload_lowering_and_zero_metadata_are_pure() {
        for (source, host) in [
            ("DOMAIN,K.test,DIRECT", "k.test"),
            ("DOMAIN-KEYWORD,İ,DIRECT", "i.test"),
            ("DOMAIN-SUFFIX,K.test,DIRECT", "x.k.test"),
        ] {
            let rule = mihomo_rules::parse_rule(source).unwrap();
            let flow = FlowMetadata::new(Network::Tcp, Destination::Domain(host.into()), 0);
            assert!(classical_filter_match(&rule, &flow));
        }
        let flow = FlowMetadata::new(Network::Tcp, Destination::Domain("metadata.test".into()), 0);
        for source in [
            "NETWORK,TCP,DIRECT",
            "DST-PORT,0,DIRECT",
            "SRC-PORT,0,DIRECT",
            "IN-PORT,0,DIRECT",
        ] {
            assert!(classical_filter_match(
                &mihomo_rules::parse_rule(source).unwrap(),
                &flow
            ));
        }
        for source in ["NETWORK,UDP,DIRECT", "IP-CIDR,0.0.0.0/0,DIRECT"] {
            assert!(!classical_filter_match(
                &mihomo_rules::parse_rule(source).unwrap(),
                &flow
            ));
        }
    }
}
