use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Transport facet of a flow. The routing layer filters candidates by this
/// without branching on concrete proxy protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Destination host of a flow: either a domain name to be resolved by the
/// routing/DNS layer, or an already-resolved IP literal.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Destination {
    Domain(String),
    Ip(IpAddr),
}

impl Destination {
    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Destination::Domain(domain) => Some(domain.as_str()),
            Destination::Ip(_) => None,
        }
    }

    pub fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Destination::Ip(ip) => Some(*ip),
            Destination::Domain(_) => None,
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Destination::Domain(domain) => f.write_str(domain),
            Destination::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Normalized flow description shared by TCP, UDP, TUN and redir/TPROXY inbounds.
/// Constructed before routing so downstream layers consume a single decision
/// instead of interpreting the listener-specific wire format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowMetadata {
    pub network: Network,
    pub destination: Destination,
    pub destination_port: u16,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    /// Logical listener port supplied by the inbound owner. TUN and internal
    /// operations have no proxy listener and leave this absent (rule value 0).
    pub inbound_port: Option<u16>,
    /// Executable basename supplied by a trusted local process lookup.
    pub process_name: Option<String>,
    /// Host recovered from the local redir-host DNS mapping. The destination
    /// retains the original real IP for IP rules, DIRECT and UDP delivery.
    pub dns_host: Option<String>,
    /// Host observed from application bytes. Routing may use it without changing
    /// the original IP or DNS mapping used for dialing.
    pub sniff_host: Option<String>,
}

impl FlowMetadata {
    pub fn new(network: Network, destination: Destination, destination_port: u16) -> Self {
        Self {
            network,
            destination,
            destination_port,
            source_ip: None,
            source_port: None,
            inbound_port: None,
            process_name: None,
            dns_host: None,
            sniff_host: None,
        }
    }

    pub fn with_source_ip(mut self, source_ip: IpAddr) -> Self {
        self.source_ip = Some(source_ip);
        self
    }

    pub fn routing_host(&self) -> Option<&str> {
        self.sniff_host
            .as_deref()
            .or(self.destination.as_domain())
            .or(self.dns_host.as_deref())
    }

    pub fn with_source_addr(mut self, source: SocketAddr) -> Self {
        self.source_ip = Some(source.ip().to_canonical());
        self.source_port = Some(source.port());
        self
    }

    pub fn with_inbound_port(mut self, inbound_port: u16) -> Self {
        self.inbound_port = Some(inbound_port);
        self
    }

    /// Supply an executable basename from a trusted local owner. Inbound
    /// protocol fields must never be used as process identity.
    pub fn with_process_name(mut self, process_name: impl Into<String>) -> Self {
        self.process_name = Some(process_name.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn network_display_matches_wire_string() {
        assert_eq!(Network::Tcp.as_str(), "tcp");
        assert_eq!(Network::Udp.to_string(), "udp");
    }

    #[test]
    fn destination_accessors_are_mutually_exclusive() {
        let domain = Destination::Domain("example.com".into());
        assert_eq!(domain.as_domain(), Some("example.com"));
        assert_eq!(domain.as_ip(), None);
        assert_eq!(domain.to_string(), "example.com");

        let ip = Ipv4Addr::new(198, 18, 0, 2).into();
        let ip_dest = Destination::Ip(ip);
        assert_eq!(ip_dest.as_ip(), Some(ip));
        assert_eq!(ip_dest.as_domain(), None);
        assert_eq!(ip_dest.to_string(), "198.18.0.2");
    }

    #[test]
    fn flow_metadata_defaults_and_builder() {
        let flow = FlowMetadata::new(Network::Tcp, Destination::Domain("a.test".into()), 443);
        assert_eq!(flow.source_ip, None);
        assert_eq!(flow.source_port, None);
        assert_eq!(flow.process_name, None);

        let src = Ipv4Addr::new(10, 0, 0, 5).into();
        let with_src = flow.clone().with_source_ip(src);
        assert_eq!(with_src.source_ip, Some(src));
        // Original is unchanged.
        assert_eq!(flow.source_ip, None);
        assert_eq!(
            flow.with_process_name("curl").process_name.as_deref(),
            Some("curl")
        );
    }

    #[test]
    fn complete_source_address_preserves_port_and_canonicalizes_mapped_ipv4() {
        let flow = FlowMetadata::new(Network::Udp, Destination::Domain("target.test".into()), 53)
            .with_source_addr("[::ffff:192.0.2.7]:54321".parse().unwrap());
        assert_eq!(flow.source_ip, Some("192.0.2.7".parse().unwrap()));
        assert_eq!(flow.source_port, Some(54321));
    }
}

#[cfg(test)]
mod inbound_port_tests {
    use super::*;

    #[test]
    fn listener_identity_is_separate_from_source_and_destination_ports() {
        let flow = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("example.test".into()),
            443,
        )
        .with_source_addr("127.0.0.1:54321".parse().unwrap());
        assert_eq!(flow.inbound_port, None);
        let flow = flow.with_inbound_port(7890);
        assert_eq!(flow.inbound_port, Some(7890));
        assert_eq!(flow.source_port, Some(54321));
        assert_eq!(flow.destination_port, 443);
        assert_eq!(flow.clone(), flow);
    }
}

#[cfg(test)]
mod sniff_tests {
    use super::*;
    #[test]
    fn sniff_routing_identity_does_not_change_dial_identity_or_dns_mapping() {
        let ip = "192.0.2.7".parse().unwrap();
        let mut flow = FlowMetadata::new(Network::Tcp, Destination::Ip(ip), 443);
        assert!(flow.sniff_host.is_none());
        flow.dns_host = Some("mapped.test".into());
        flow.sniff_host = Some("sniffed.test".into());
        assert_eq!(flow.routing_host(), Some("sniffed.test"));
        assert_eq!(flow.destination.as_ip(), Some(ip));
        assert_eq!(flow.dns_host.as_deref(), Some("mapped.test"));
        flow.destination = Destination::Domain("dial.test".into());
        assert_eq!(flow.routing_host(), Some("sniffed.test"));
        assert_eq!(flow.destination.as_domain(), Some("dial.test"));
    }
}
