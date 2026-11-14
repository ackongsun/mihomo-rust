use std::borrow::Cow;
use std::io;
use std::net::IpAddr;

use mihomo_common::{Destination, FlowMetadata};
use mihomo_config::HostMatch;

use crate::RuntimeSnapshot;

impl RuntimeSnapshot {
    /// Go replaces the first alias before matching rules, while retaining a
    /// domain alongside the final IP hint. Never mutate the caller's metadata.
    pub(super) fn hosts_flow<'a>(&self, flow: &'a FlowMetadata) -> Cow<'a, FlowMetadata> {
        let mut mapped = Cow::Borrowed(flow);
        if let Some(alias) = flow
            .routing_host()
            .and_then(|host| self.hosts.first_alias(host))
        {
            let target = mapped.to_mut();
            if target.sniff_host.is_some() {
                target.sniff_host = Some(alias.to_owned());
            } else if target.destination.as_domain().is_some() {
                target.destination = Destination::Domain(alias.to_owned());
            } else {
                target.dns_host = Some(alias.to_owned());
            }
        }
        // Redir-host already carries a real IP. Hosts overrides must replace
        // it before IP rules, which deliberately prefer a literal destination.
        if mapped.destination.as_ip().is_some() && mapped.dns_host.is_some() {
            if let Some(ip) = self.host_ip(mapped.as_ref()) {
                mapped.to_mut().destination = Destination::Ip(ip);
            }
        }
        mapped
    }

    pub(super) fn host_ip(&self, flow: &FlowMetadata) -> Option<IpAddr> {
        // A sniff-only identity may affect rules without permission to change
        // the dial target. Only the actual or DNS-restored host can supply IPs.
        match self
            .hosts
            .lookup(flow.destination.as_domain().or(flow.dns_host.as_deref())?)?
        {
            HostMatch::Addresses(addresses) => self.usable_host_ip(addresses),
            HostMatch::Alias(_) => None,
        }
    }

    fn usable_host_ip(&self, addresses: &[IpAddr]) -> Option<IpAddr> {
        let forbidden = self
            .dns_plan
            .as_ref()
            .and_then(|(plan, _)| plan.fake_ip_range());
        addresses.iter().copied().find(|ip| !matches!((ip.to_canonical(),forbidden), (IpAddr::V4(ip),Some(range)) if range.contains(&ip)))
    }

    /// All TCP codecs consume the same mapped target, including remote DNS
    /// proxies. A recovered redir-host identity must not undo this mapping.
    pub(super) fn hosts_target<'a>(
        &self,
        flow: &'a FlowMetadata,
    ) -> io::Result<Cow<'a, FlowMetadata>> {
        let Some(found) = flow
            .destination
            .as_domain()
            .or(flow.dns_host.as_deref())
            .and_then(|host| self.hosts.lookup(host))
        else {
            return Ok(Cow::Borrowed(flow));
        };
        let destination = match found {
            HostMatch::Addresses(addresses) => {
                let ip = self.usable_host_ip(addresses).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "hosts target is inside the Fake-IP range",
                    )
                })?;
                Destination::Ip(ip)
            }
            HostMatch::Alias(alias) => Destination::Domain(alias.to_owned()),
        };
        let mut mapped = flow.clone();
        mapped.destination = destination;
        mapped.dns_host = None;
        Ok(Cow::Owned(mapped))
    }
}
