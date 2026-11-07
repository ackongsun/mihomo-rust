use std::io;
use std::net::{IpAddr, SocketAddr};

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_outbound::{DIRECT_ROUTE, FIRST_ADAPTER_ROUTE, REJECT_DROP_ROUTE, REJECT_ROUTE};

use crate::{builtin_host_ip, RuntimeSnapshot, TcpAdapter};

impl RuntimeSnapshot {
    /// Resolve one UDP datagram through the current rules and select groups.
    /// `Some` permits DIRECT delivery; `None` silently discards REJECT and
    /// REJECT-DROP. Unsupported proxy targets return an error and never fall
    /// through to DIRECT. The caller owns sockets, payloads and cancellation.
    ///
    /// Destination-IP rules resolve only when reached. Their first result or
    /// failure is retained for this datagram, including final DIRECT delivery;
    /// the next datagram may try DNS again. An earlier DNS failure does not
    /// prevent a later domain/source/MATCH rule from rejecting the datagram.
    pub async fn udp_destination(&self, flow: &FlowMetadata) -> io::Result<Option<SocketAddr>> {
        if flow.network != Network::Udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP routing cannot handle TCP",
            ));
        }
        if flow.destination_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination port is zero",
            ));
        }

        let mut resolution = flow
            .destination
            .as_ip()
            .or_else(|| builtin_host_ip(&flow.destination))
            .map(Ok);
        let mut route = DIRECT_ROUTE;
        if !self.direct_mode {
            for (rule, target) in self.rules.rules().iter().zip(&self.rule_routes) {
                if rule.needs_resolution() && resolution.is_none() {
                    if let Destination::Domain(host) = &flow.destination {
                        // Resolver initialization failures are startup/resource
                        // failures, not a negative DNS answer to memoize.
                        resolution = Some(lookup_first(self.resolver()?, host).await);
                    }
                }
                let resolved_ip = resolution
                    .as_ref()
                    .and_then(|result| result.as_ref().ok())
                    .copied();
                if rule.matches(flow, resolved_ip) {
                    route = self.available_route(*target, Network::Udp).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::Unsupported, "UDP route is unavailable")
                    })?;
                    break;
                }
            }
        }

        match route {
            REJECT_ROUTE | REJECT_DROP_ROUTE => return Ok(None),
            DIRECT_ROUTE => {}
            _ => {
                let adapter = self.adapters.get(usize::from(route - FIRST_ADAPTER_ROUTE));
                match adapter {
                    Some(TcpAdapter::Direct) => {}
                    Some(TcpAdapter::Reject) => return Ok(None),
                    Some(TcpAdapter::Unsupported(reason)) => {
                        return Err(io::Error::new(io::ErrorKind::Unsupported, *reason));
                    }
                    Some(TcpAdapter::Socks5(_) | TcpAdapter::Http(_)) | None => {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "proxy UDP transport is not yet supported",
                        ));
                    }
                }
            }
        }

        let ip = match resolution {
            Some(result) => result?,
            None => match &flow.destination {
                Destination::Domain(host) => lookup_first(self.resolver()?, host).await?,
                Destination::Ip(ip) => *ip,
            },
        };
        Ok(Some(SocketAddr::new(ip, flow.destination_port)))
    }
}

async fn lookup_first(
    resolver: &mihomo_transport::AddressResolver,
    host: &str,
) -> io::Result<IpAddr> {
    resolver
        .lookup_ip(host)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "DNS lookup returned no addresses"))
}
