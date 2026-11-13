//! Decide sniff eligibility after local DNS identity restoration, without IO.
use mihomo_common::{FlowMetadata, Network};
use mihomo_config::{SniffPlan, Sniffer};

use crate::RuntimeSnapshot;

impl RuntimeSnapshot {
    pub fn sniffer(&self) -> &Sniffer {
        &self.sniffer
    }

    pub fn sniff_plan(&self, flow: &FlowMetadata) -> Option<SniffPlan> {
        if !self.sniffer.enable || flow.network != Network::Tcp || flow.sniff_host.is_some() {
            return None;
        }
        match self.restore_fake_destination(flow) {
            Ok(restored) => self.sniffer.plan(
                restored
                    .destination
                    .as_domain()
                    .or(restored.dns_host.as_deref()),
                restored.dns_host.is_some(),
                restored.source_ip,
                flow.destination.as_ip(),
                restored.destination_port,
            ),
            // An unallocated Fake-IP cannot be dialed. Only sniffers that
            // replace it with a validated host can rescue this input; the
            // collector still validates the recovered host before applying it.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut plan = self.sniffer.plan(
                    None,
                    false,
                    flow.source_ip,
                    flow.destination.as_ip(),
                    flow.destination_port,
                )?;
                plan.http = plan
                    .http
                    .filter(|override_destination| *override_destination);
                plan.tls = plan
                    .tls
                    .filter(|override_destination| *override_destination);
                (plan.http.is_some() || plan.tls.is_some()).then_some(plan)
            }
            Err(_) => None,
        }
    }
}
