//! Outbound name space, route decisions, and proxy dial handshakes for
//! mihomo-rust.
//!
//! Freezes the outbound name space into [`RouteId`] order — the three built-ins
//! (`DIRECT`/`REJECT`/`REJECT-DROP` at ids 0/1/2) followed by configured
//! adapters — and answers route decisions without touching the hot path,
//! mirroring mihomo-cpp `//src/outbound/outbound_registry`. The proxy dial
//! handshakes ([`socks5_connect`] and [`http_connect`]) turn a freshly
//! connected TCP stream into an established [`TunnelStream`], mirroring the
//! opening phases of cpp's `socks5_outbound`/`http_outbound` channels with
//! sequential async I/O instead of a pump state machine.
//! [`socks5_udp_associate`] shares this negotiation and returns the owned TCP
//! control socket with its advertised UDP relay for the caller to connect.

mod http_connect_dial;
mod socks5_dial;
mod tunnel_stream;

#[cfg(test)]
mod tls_tests;

pub use http_connect_dial::http_connect;
pub use socks5_dial::{socks5_connect, socks5_udp_associate, Socks5UdpHandshake};
pub use tunnel_stream::TunnelStream;

use mihomo_common::Network;

/// Compact outbound index shared by the routing and data planes.
///
/// Ids 0/1/2 are the built-ins; configured adapters occupy ids from
/// [`FIRST_ADAPTER_ROUTE`] in their frozen configuration order.
pub type RouteId = u16;

/// Route id of the built-in `DIRECT` adapter.
pub const DIRECT_ROUTE: RouteId = 0;
/// Route id of the built-in `REJECT` adapter.
pub const REJECT_ROUTE: RouteId = 1;
/// Route id of the built-in `REJECT-DROP` adapter.
pub const REJECT_DROP_ROUTE: RouteId = 2;
/// First route id owned by a configured adapter.
pub const FIRST_ADAPTER_ROUTE: RouteId = REJECT_DROP_ROUTE + 1;

/// Maximum number of configured adapter entries, matching cpp.
pub const MAXIMUM_ENTRIES: usize = 1024;
/// Maximum adapter name length in bytes, matching cpp.
pub const MAXIMUM_NAME_BYTES: usize = 512;

/// The built-in names in frozen [`RouteId`] order.
pub const BUILTIN_NAMES: [&str; 3] = ["DIRECT", "REJECT", "REJECT-DROP"];

/// Selected outbound kind for a resolved route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The built-in `DIRECT` adapter.
    Direct,
    /// The built-in `REJECT` adapter.
    Reject,
    /// The built-in `REJECT-DROP` adapter.
    RejectDrop,
    /// A configured adapter that supports the requested network.
    Adapter,
    /// A configured adapter exists but lacks the requested network.
    Unsupported,
}

/// Control-plane protocol tag of a configured adapter, matching cpp's
/// `AdapterType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterType {
    Unknown,
    Http,
    Socks5,
    Shadowsocks,
    Trojan,
    Vless,
    Vmess,
}

/// One configured outbound adapter. Factories arrive with the transport batch;
/// for now an entry describes its protocol and network capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub adapter_type: AdapterType,
    /// Whether the adapter offers a TCP stream facet.
    pub tcp: bool,
    /// Whether the adapter offers a UDP packet facet.
    pub udp: bool,
}

/// A [`OutboundRegistry::decide`] result. [`Kind::Adapter`] decisions carry
/// the index into [`OutboundRegistry::entries`]; all other kinds fail closed
/// with `index == None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub kind: Kind,
    pub index: Option<usize>,
}

/// A [`OutboundRegistry::describe`] result for control-plane views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Descriptor {
    pub kind: Kind,
    pub adapter_type: AdapterType,
    pub tcp: bool,
    pub udp: bool,
}

const UNKNOWN_DESCRIPTOR: Descriptor = Descriptor {
    kind: Kind::Unsupported,
    adapter_type: AdapterType::Unknown,
    tcp: false,
    udp: false,
};

/// Errors produced while freezing an [`OutboundRegistry`], matching cpp's
/// constructor throws.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("at most {MAXIMUM_ENTRIES} outbound adapters are allowed")]
    TooManyEntries,
    #[error("invalid outbound adapter name '{0}'")]
    InvalidName(String),
    #[error("outbound adapter '{0}' has no supported network")]
    NoSupportedNetwork(String),
    #[error("duplicate or reserved outbound adapter name '{0}'")]
    DuplicateName(String),
}

/// Immutable outbound name space and route decisions.
///
/// Built once from configured entries during configuration load and then
/// shared read-only between listeners. Unknown or out-of-range route ids fail
/// closed as [`Kind::Reject`], matching cpp's `Decide`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundRegistry {
    entries: Vec<Entry>,
    /// Frozen names: the three built-ins followed by entry names in order.
    names: Vec<String>,
}

impl OutboundRegistry {
    /// Freeze `entries` into a registry, validating names like cpp's
    /// constructor: non-empty, at most [`MAXIMUM_NAME_BYTES`] bytes, no NUL,
    /// no duplicate or reserved (built-in) name, at least one supported
    /// network, and at most [`MAXIMUM_ENTRIES`] entries.
    pub fn from_entries(entries: Vec<Entry>) -> Result<Self, RegistryError> {
        if entries.len() > MAXIMUM_ENTRIES {
            return Err(RegistryError::TooManyEntries);
        }
        let mut unique =
            std::collections::HashSet::with_capacity(BUILTIN_NAMES.len() + entries.len());
        for builtin in BUILTIN_NAMES {
            unique.insert(builtin.to_string());
        }
        for entry in &entries {
            if entry.name.is_empty()
                || entry.name.len() > MAXIMUM_NAME_BYTES
                || entry.name.contains('\0')
            {
                return Err(RegistryError::InvalidName(entry.name.clone()));
            }
            if !entry.tcp && !entry.udp {
                return Err(RegistryError::NoSupportedNetwork(entry.name.clone()));
            }
            if !unique.insert(entry.name.clone()) {
                return Err(RegistryError::DuplicateName(entry.name.clone()));
            }
        }
        let mut names: Vec<String> = BUILTIN_NAMES
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        names.extend(entries.iter().map(|entry| entry.name.clone()));
        Ok(Self { entries, names })
    }

    /// The configured adapter entries in frozen [`RouteId`] order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The frozen name space: built-ins followed by adapter names.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Resolve a name to its [`RouteId`], or `None` when unknown. Comparison
    /// is case-sensitive, matching the frozen name space.
    pub fn resolve_name(&self, name: &str) -> Option<RouteId> {
        self.names
            .iter()
            .position(|candidate| candidate == name)
            .map(|index| index as RouteId)
    }

    /// Decide the outbound kind for a resolved route and network.
    ///
    /// Built-ins answer directly; unknown ids below [`FIRST_ADAPTER_ROUTE`]
    /// and out-of-range ids fail closed as [`Kind::Reject`]; an adapter
    /// lacking the requested network answers [`Kind::Unsupported`].
    pub fn decide(&self, route: RouteId, network: Network) -> Decision {
        match route {
            DIRECT_ROUTE => {
                return Decision {
                    kind: Kind::Direct,
                    index: None,
                }
            }
            REJECT_ROUTE => {
                return Decision {
                    kind: Kind::Reject,
                    index: None,
                }
            }
            REJECT_DROP_ROUTE => {
                return Decision {
                    kind: Kind::RejectDrop,
                    index: None,
                }
            }
            _ => {}
        }
        if route < FIRST_ADAPTER_ROUTE {
            return Decision {
                kind: Kind::Reject,
                index: None,
            };
        }
        let index = usize::from(route - FIRST_ADAPTER_ROUTE);
        if index >= self.entries.len() {
            return Decision {
                kind: Kind::Reject,
                index: None,
            };
        }
        let entry = &self.entries[index];
        let supported = match network {
            Network::Tcp => entry.tcp,
            Network::Udp => entry.udp,
        };
        if supported {
            Decision {
                kind: Kind::Adapter,
                index: Some(index),
            }
        } else {
            Decision {
                kind: Kind::Unsupported,
                index: None,
            }
        }
    }

    /// Describe a route for control-plane views, matching cpp's `Describe`:
    /// built-ins advertise both networks; unknown or out-of-range ids yield
    /// an unsupported unknown-type descriptor.
    pub fn describe(&self, route: RouteId) -> Descriptor {
        match route {
            DIRECT_ROUTE => {
                return Descriptor {
                    kind: Kind::Direct,
                    adapter_type: AdapterType::Unknown,
                    tcp: true,
                    udp: true,
                };
            }
            REJECT_ROUTE => {
                return Descriptor {
                    kind: Kind::Reject,
                    adapter_type: AdapterType::Unknown,
                    tcp: true,
                    udp: true,
                };
            }
            REJECT_DROP_ROUTE => {
                return Descriptor {
                    kind: Kind::RejectDrop,
                    adapter_type: AdapterType::Unknown,
                    tcp: true,
                    udp: true,
                };
            }
            _ => {}
        }
        if route < FIRST_ADAPTER_ROUTE {
            return UNKNOWN_DESCRIPTOR;
        }
        let index = usize::from(route - FIRST_ADAPTER_ROUTE);
        let Some(entry) = self.entries.get(index) else {
            return UNKNOWN_DESCRIPTOR;
        };
        Descriptor {
            kind: Kind::Adapter,
            adapter_type: entry.adapter_type,
            tcp: entry.tcp,
            udp: entry.udp,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, adapter_type: AdapterType, tcp: bool, udp: bool) -> Entry {
        Entry {
            name: name.to_string(),
            adapter_type,
            tcp,
            udp,
        }
    }

    fn socks(name: &str) -> Entry {
        entry(name, AdapterType::Socks5, true, true)
    }

    #[test]
    fn builtin_routes_are_decided_without_entries() {
        let registry = OutboundRegistry::from_entries(vec![]).unwrap();
        assert_eq!(
            registry.decide(DIRECT_ROUTE, Network::Tcp),
            Decision {
                kind: Kind::Direct,
                index: None
            }
        );
        assert_eq!(
            registry.decide(REJECT_ROUTE, Network::Udp),
            Decision {
                kind: Kind::Reject,
                index: None
            }
        );
        assert_eq!(
            registry.decide(REJECT_DROP_ROUTE, Network::Tcp),
            Decision {
                kind: Kind::RejectDrop,
                index: None
            }
        );
    }

    #[test]
    fn unknown_and_out_of_range_routes_fail_closed() {
        let registry = OutboundRegistry::from_entries(vec![socks("p1")]).unwrap();
        // Ids 3.. are adapters; 0xFFFF is far out of range, and any id below
        // FIRST_ADAPTER_ROUTE that is not a built-in (impossible by
        // construction) rejects.
        assert_eq!(registry.decide(0xFFFF, Network::Tcp).kind, Kind::Reject);
        assert_eq!(registry.decide(3, Network::Tcp).kind, Kind::Adapter);
        // One past the last adapter still fails closed.
        assert_eq!(registry.decide(4, Network::Tcp).kind, Kind::Reject);
    }

    #[test]
    fn decide_filters_by_network_capability() {
        let registry = OutboundRegistry::from_entries(vec![
            entry("tcp-only", AdapterType::Http, true, false),
            entry("udp-only", AdapterType::Socks5, false, true),
        ])
        .unwrap();
        assert_eq!(
            registry.decide(3, Network::Tcp),
            Decision {
                kind: Kind::Adapter,
                index: Some(0)
            }
        );
        assert_eq!(registry.decide(3, Network::Udp).kind, Kind::Unsupported);
        assert_eq!(registry.decide(4, Network::Udp).kind, Kind::Adapter);
        assert_eq!(registry.decide(4, Network::Tcp).kind, Kind::Unsupported);
    }

    #[test]
    fn names_freeze_builtins_then_entries_in_order() {
        let registry = OutboundRegistry::from_entries(vec![socks("p2"), socks("p1")]).unwrap();
        assert_eq!(
            registry.names(),
            ["DIRECT", "REJECT", "REJECT-DROP", "p2", "p1"]
        );
    }

    #[test]
    fn resolve_name_is_case_sensitive_and_order_matching() {
        let registry = OutboundRegistry::from_entries(vec![socks("p1"), socks("p2")]).unwrap();
        assert_eq!(registry.resolve_name("DIRECT"), Some(DIRECT_ROUTE));
        assert_eq!(
            registry.resolve_name("REJECT-DROP"),
            Some(REJECT_DROP_ROUTE)
        );
        assert_eq!(registry.resolve_name("p1"), Some(3));
        assert_eq!(registry.resolve_name("p2"), Some(4));
        assert_eq!(registry.resolve_name("P1"), None);
        assert_eq!(registry.resolve_name("missing"), None);
    }

    #[test]
    fn describe_reports_builtin_capabilities() {
        let registry = OutboundRegistry::from_entries(vec![]).unwrap();
        assert_eq!(
            registry.describe(DIRECT_ROUTE),
            Descriptor {
                kind: Kind::Direct,
                adapter_type: AdapterType::Unknown,
                tcp: true,
                udp: true
            }
        );
        assert_eq!(
            registry.describe(REJECT_DROP_ROUTE),
            Descriptor {
                kind: Kind::RejectDrop,
                adapter_type: AdapterType::Unknown,
                tcp: true,
                udp: true,
            }
        );
        assert_eq!(registry.describe(3), UNKNOWN_DESCRIPTOR);
        assert_eq!(registry.describe(0xFFFF), UNKNOWN_DESCRIPTOR);
    }

    #[test]
    fn describe_reports_adapter_metadata() {
        let registry = OutboundRegistry::from_entries(vec![entry(
            "vmess-node",
            AdapterType::Vmess,
            true,
            false,
        )])
        .unwrap();
        assert_eq!(
            registry.describe(3),
            Descriptor {
                kind: Kind::Adapter,
                adapter_type: AdapterType::Vmess,
                tcp: true,
                udp: false,
            }
        );
    }

    #[test]
    fn duplicate_names_are_rejected() {
        let error = OutboundRegistry::from_entries(vec![socks("p1"), socks("p1")])
            .expect_err("duplicate adapter names must fail");
        assert!(matches!(error, RegistryError::DuplicateName(name) if name == "p1"));
    }

    #[test]
    fn names_reserved_by_builtins_are_rejected() {
        for reserved in BUILTIN_NAMES {
            let error = OutboundRegistry::from_entries(vec![socks(reserved)])
                .expect_err("reserved names must fail");
            assert!(
                matches!(error, RegistryError::DuplicateName(name) if name == reserved),
                "reserved name {reserved}"
            );
        }
    }

    #[test]
    fn invalid_names_are_rejected() {
        let error =
            OutboundRegistry::from_entries(vec![socks("")]).expect_err("empty names must fail");
        assert!(matches!(error, RegistryError::InvalidName(_)));

        let long_name = "x".repeat(MAXIMUM_NAME_BYTES + 1);
        let error = OutboundRegistry::from_entries(vec![socks(&long_name)])
            .expect_err("oversized names must fail");
        assert!(matches!(error, RegistryError::InvalidName(_)));

        let error = OutboundRegistry::from_entries(vec![socks("bad\0name")])
            .expect_err("NUL names must fail");
        assert!(matches!(error, RegistryError::InvalidName(_)));

        // Exactly at the cap is accepted.
        let at_cap = "x".repeat(MAXIMUM_NAME_BYTES);
        assert!(OutboundRegistry::from_entries(vec![socks(&at_cap)]).is_ok());
    }

    #[test]
    fn entries_without_any_network_are_rejected() {
        let error = OutboundRegistry::from_entries(vec![entry(
            "nothing",
            AdapterType::Unknown,
            false,
            false,
        )])
        .expect_err("networkless adapters must fail");
        assert!(matches!(error, RegistryError::NoSupportedNetwork(name) if name == "nothing"));
    }

    #[test]
    fn at_most_1024_entries() {
        let many: Vec<Entry> = (0..MAXIMUM_ENTRIES)
            .map(|index| socks(&format!("p{index}")))
            .collect();
        assert!(OutboundRegistry::from_entries(many).is_ok());

        let too_many: Vec<Entry> = (0..=MAXIMUM_ENTRIES)
            .map(|index| socks(&format!("p{index}")))
            .collect();
        assert!(matches!(
            OutboundRegistry::from_entries(too_many),
            Err(RegistryError::TooManyEntries)
        ));
    }
}
