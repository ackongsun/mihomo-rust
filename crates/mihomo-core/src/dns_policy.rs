//! Host-only DNS policy bindings. Registry ownership does not retain the core.
use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::{RuleProviderBehavior, RuleProviderConfig};
use mihomo_dns::policy::{PinnedPolicyRuleSets, PolicyRuleSets};
use mihomo_rule_provider::{Catalog, RegistryReader};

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
        let catalog = if initial {
            self.reader.pin()
        } else {
            self.reader
                .pin_serving()
                .map_err(|_| super::providers::not_ready())?
        };
        let mut flow = FlowMetadata::new(Network::Tcp, Destination::Domain(domain.to_owned()), 0);
        // Go supplies Metadata{Host: domain}; TCP and ports zero are its zero
        // values, rather than the DNS request's transport or client identity.
        flow.source_port = Some(0);
        Ok(Box::new(Pinned {
            names: self.names.clone(),
            catalog,
            flow,
        }))
    }
}
struct Pinned {
    names: Arc<Names>,
    catalog: Arc<Catalog>,
    flow: FlowMetadata,
}
impl PinnedPolicyRuleSets for Pinned {
    fn generation(&self) -> u64 {
        self.catalog.generation()
    }
    fn matches(&self, names: &[String]) -> bool {
        names.iter().any(|name| {
            self.names.get(name).is_some_and(|(index, _)| {
                self.catalog
                    .version(*index)
                    .is_some_and(|version| version.data().matches(&self.flow, None))
            })
        })
    }
}
