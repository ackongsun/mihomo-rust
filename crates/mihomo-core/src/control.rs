//! Credential-free control views and explicit route operations. HTTP schemas,
//! request budgets and health-probe lifetimes belong to the controller.
use std::io;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mihomo_common::{FlowMetadata, Network};
use mihomo_config::LogLevel;
use mihomo_outbound::{
    AdapterType, RouteId, TunnelStream, DIRECT_ROUTE, FIRST_ADAPTER_ROUTE, REJECT_DROP_ROUTE,
    REJECT_ROUTE,
};
use mihomo_routing::GroupKind;

use crate::{RuntimeSnapshot, TcpAdapter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RoutingMode {
    Rule,
    Direct,
    Global,
}

impl RoutingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Direct => "direct",
            Self::Global => "global",
        }
    }
}

const MODE_MASK: u8 = 0b11;
const LEVEL_SHIFT: u32 = 2;

/// Mode and log level are published and observed as one control update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlState {
    pub mode: RoutingMode,
    pub log_level: LogLevel,
}

impl ControlState {
    pub(super) fn packed(self) -> u8 {
        self.mode as u8 | ((self.log_level as u8) << LEVEL_SHIFT)
    }

    fn unpacked(value: u8) -> Self {
        let mode = match value & MODE_MASK {
            1 => RoutingMode::Direct,
            2 => RoutingMode::Global,
            _ => RoutingMode::Rule,
        };
        let log_level = match value >> LEVEL_SHIFT {
            0 => LogLevel::Debug,
            2 => LogLevel::Warning,
            3 => LogLevel::Error,
            4 => LogLevel::Silent,
            _ => LogLevel::Info,
        };
        Self { mode, log_level }
    }
}

/// No node addresses, identity material, headers or credentials are exposed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyInfo<'a> {
    pub name: &'a str,
    pub kind: &'static str,
    pub udp: bool,
    pub all: Vec<&'a str>,
    pub now: Option<&'a str>,
    pub fixed: Option<&'a str>,
    pub unsupported_reason: Option<&'static str>,
    pub last_probe_age: Option<Duration>,
    pub health_stale: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SelectionError {
    #[error("proxy group does not exist")]
    UnknownGroup,
    #[error("proxy does not support this selection operation")]
    NotSelector,
    #[error("proxy is not a direct member of this selector")]
    UnknownMember,
    #[error("runtime selection is temporarily unavailable")]
    Unavailable,
}

impl RuntimeSnapshot {
    /// Read both mutable control fields from one atomic load.
    pub fn control_state(&self) -> ControlState {
        ControlState::unpacked(self.control.load(Ordering::Relaxed))
    }

    /// Update only specified fields without overwriting concurrent changes.
    /// Typed inputs make publication infallible; true means this call changed state.
    pub fn patch_control(&self, mode: Option<RoutingMode>, log_level: Option<LogLevel>) -> bool {
        let mut value = self.control.load(Ordering::Relaxed);
        loop {
            let updated = mode.map_or(value & MODE_MASK, |mode| mode as u8)
                | log_level.map_or(value & !MODE_MASK, |level| (level as u8) << LEVEL_SHIFT);
            if updated == value {
                return false;
            }
            match self.control.compare_exchange_weak(
                value,
                updated,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => value = current,
            }
        }
    }

    pub fn mode(&self) -> RoutingMode {
        self.control_state().mode
    }

    /// Affects subsequent decisions only. Existing tunnels retain their owner.
    pub fn set_mode(&self, mode: RoutingMode) {
        self.patch_control(Some(mode), None);
    }

    /// Atomically update the mode and report whether this operation changed it.
    pub fn set_mode_if_changed(&self, mode: RoutingMode) -> bool {
        self.patch_control(Some(mode), None)
    }

    pub fn proxy_names(&self) -> &[String] {
        self.routes.names()
    }

    pub fn proxy_info(&self, name: &str) -> Option<ProxyInfo<'_>> {
        let route = self.routes.lookup(name)?;
        let (selected, leaf) = if self
            .routes
            .group_kind(route)
            .is_some_and(|kind| kind != GroupKind::Select)
        {
            let path = self.routes.peek_data_path(
                route,
                Some(&|leaf| {
                    self.registry.decide(leaf, Network::Tcp).kind
                        != mihomo_outbound::Kind::Unsupported
                }),
            );
            (
                path.and_then(|(_, member)| member),
                path.map(|(leaf, _)| leaf),
            )
        } else {
            let selected = self.routes.selected_member(route);
            (
                selected,
                self.routes
                    .resolve_data_path(selected.unwrap_or(route), None),
            )
        };
        let unsupported_reason = leaf.and_then(|leaf| self.unsupported_reason(leaf));
        let udp = leaf.is_some_and(|leaf| {
            self.registry.describe(leaf).udp && self.unsupported_reason(leaf).is_none()
        });
        let kind = match self.routes.group_kind(route) {
            Some(GroupKind::Select) => "Selector",
            Some(GroupKind::UrlTest) => "URLTest",
            Some(GroupKind::Fallback) => "Fallback",
            Some(GroupKind::LoadBalance) => "LoadBalance",
            None => match route {
                DIRECT_ROUTE => "Direct",
                REJECT_ROUTE => "Reject",
                REJECT_DROP_ROUTE => "RejectDrop",
                _ => match self.adapters.get(usize::from(route - FIRST_ADAPTER_ROUTE)) {
                    Some(TcpAdapter::Direct) => "Direct",
                    Some(TcpAdapter::Reject) => "Reject",
                    _ => match self.registry.describe(route).adapter_type {
                        AdapterType::Http => "Http",
                        AdapterType::Socks5 => "Socks5",
                        AdapterType::Shadowsocks => "Shadowsocks",
                        AdapterType::Trojan => "Trojan",
                        AdapterType::Vless => "Vless",
                        AdapterType::Vmess => "Vmess",
                        AdapterType::Unknown => "Unknown",
                    },
                },
            },
        };
        let all = (0..self.routes.group_member_count(route).unwrap_or(0))
            .filter_map(|index| self.routes.group_member_at(route, index))
            .map(|member| self.routes.names()[member as usize].as_str())
            .collect();
        Some(ProxyInfo {
            name: &self.routes.names()[route as usize],
            kind,
            udp,
            all,
            now: selected.map(|member| self.routes.names()[member as usize].as_str()),
            fixed: self.routes.fixed(name),
            unsupported_reason,
            last_probe_age: self.routes.group_last_probe_age(name),
            health_stale: self
                .routes
                .group_kind(route)
                .filter(|kind| *kind != GroupKind::Select)
                .map(|_| self.routes.group_probe_stale(name)),
        })
    }

    fn unsupported_reason(&self, route: RouteId) -> Option<&'static str> {
        match route
            .checked_sub(FIRST_ADAPTER_ROUTE)
            .and_then(|index| self.adapters.get(index as usize))
        {
            Some(TcpAdapter::Unsupported(reason)) => Some(*reason),
            _ => None,
        }
    }

    pub fn rules(&self) -> &[mihomo_rules::Rule] {
        self.rules.rules()
    }

    /// Publish a live selection without disk IO. Failed persistence cannot
    /// roll back an accepted change; the owner's periodic writer retains dirty.
    pub fn try_select_group(&self, group: &str, member: &str) -> Result<(), SelectionError> {
        let mut state = self
            .selected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.quiescing
            || (!self.resource_epoch().is_unpublished()
                && !self.resource_epoch().is_current().unwrap_or(false))
        {
            return Err(SelectionError::Unavailable);
        }
        let route = self
            .routes
            .lookup(group)
            .ok_or(SelectionError::UnknownGroup)?;
        if !matches!(
            self.routes.group_kind(route),
            Some(GroupKind::Select | GroupKind::UrlTest | GroupKind::Fallback)
        ) {
            return Err(SelectionError::NotSelector);
        }
        if !(0..self.routes.group_member_count(route).unwrap_or(0)).any(|index| {
            self.routes
                .group_member_at(route, index)
                .is_some_and(|id| self.routes.names()[id as usize] == member)
        }) {
            return Err(SelectionError::UnknownMember);
        }
        let changed = self.routes.fixed(group).map_or_else(
            || self.routes.selected(group) != Some(member),
            |fixed| fixed != member,
        );
        // Even a PUT matching the current automatic `now` establishes a pin.
        self.routes.select(group, member);
        if self.routes.group_kind(route) == Some(GroupKind::Fallback) {
            // A known-dead selection requests the existing bounded scheduler;
            // controller requests never start an independent probe worker.
            self.group_probe_notify.notify_one();
        }
        // Explicit PUT also replaces a retained stale member when the chosen
        // live fallback is unchanged. Unrelated groups keep their cached names.
        let cache_changed = state.record_choice(group, member);
        if changed || cache_changed {
            state.generation = state.generation.wrapping_add(1);
            state.dirty = true;
        }
        Ok(())
    }

    /// Release an automatic group's pin without changing its policy type.
    /// Cache an explicit empty choice so reload cannot resurrect a stale pin.
    pub fn try_unfix_group(&self, group: &str) -> Result<(), SelectionError> {
        let mut state = self
            .selected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.quiescing
            || (!self.resource_epoch().is_unpublished()
                && !self.resource_epoch().is_current().unwrap_or(false))
        {
            return Err(SelectionError::Unavailable);
        }
        let route = self
            .routes
            .lookup(group)
            .ok_or(SelectionError::UnknownGroup)?;
        if !matches!(
            self.routes.group_kind(route),
            Some(GroupKind::UrlTest | GroupKind::Fallback)
        ) {
            return Err(SelectionError::NotSelector);
        }
        let changed = self.routes.fixed(group) != Some("");
        self.routes.select(group, "");
        let cache_changed = state.record_choice(group, "");
        if changed || cache_changed {
            state.generation = state.generation.wrapping_add(1);
            state.dirty = true;
        }
        Ok(())
    }

    pub(super) fn global_route(&self, flow: &FlowMetadata) -> io::Result<RouteId> {
        self.routes
            .lookup("GLOBAL")
            .and_then(|route| self.available_route(route, flow))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "GLOBAL route is unavailable")
            })
    }

    /// Dial the named node or the group's selected leaf once. This explicit
    /// probe path bypasses mode/rules, never changes a selector and retains the
    /// same Fake-IP guard and transport failures as ordinary data-plane IO.
    pub async fn connect_tcp_via(
        &self,
        name: &str,
        flow: &FlowMetadata,
    ) -> io::Result<TunnelStream> {
        if flow.network != Network::Tcp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TCP connector cannot handle UDP",
            ));
        }
        if flow.destination_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination port is zero",
            ));
        }
        let restored = self.restore_probe_destination(flow)?;
        let route = self
            .routes
            .lookup(name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "proxy does not exist"))?;
        let leaf = self
            .routes
            .resolve_data_path_with_key(route, None, crate::automatic_groups::flow_key(flow))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "proxy route is unavailable")
            })?;
        self.connect_tcp_leaf(restored.as_ref(), leaf, None).await
    }
}

#[cfg(test)]
mod tests {
    include!("control_tests.rs");
}

#[cfg(test)]
#[path = "control_patch_tests.rs"]
mod patch_tests;
