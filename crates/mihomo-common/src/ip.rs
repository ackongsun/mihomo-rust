use std::net::{IpAddr, Ipv4Addr};

/// Go's LAN predicate on the supplied address. Callers whose reference path
/// unmaps IPv4-mapped addresses first must pass `address.to_canonical()`.
pub fn is_lan_ip(address: IpAddr) -> bool {
    fn ipv4_lan(ip: Ipv4Addr) -> bool {
        ip.is_private() || ip.is_loopback() || ip.is_multicast() || ip.is_link_local()
    }
    match address {
        IpAddr::V4(ip) => ip.is_unspecified() || ipv4_lan(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            // Go netip unmaps these four predicates, but IsUnspecified does not
            // classify an unnormalized ::ffff:0.0.0.0 as unspecified.
            Some(ip) => ipv4_lan(ip),
            None => {
                ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_unique_local()
                    || ip.is_unicast_link_local()
            }
        },
    }
}
