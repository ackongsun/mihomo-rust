//! Route table and data-path resolution for mihomo-rust.
//!
//! Mirrors mihomo-cpp `//src/routing/route_table.{h,cc}` and the
//! `ResolveDataPath` walk of `//src/routing/routing_state.cc`: an immutable,
//! bounded name space of built-ins (`DIRECT`/`REJECT`/`REJECT-DROP`), outbound
//! adapters, and proxy groups, where each group carries ordered member edges
//! and an atomic per-group selection. Construction validates every name and
//! edge (including currently unselected alternatives) and rejects cycles with
//! an iterative walk, so resolution never recurses on user-controlled nesting.
//!
//! [`RouteTable::resolve_data_path`] walks a route through selected members to
//! a leaf, applying the caller's `accept` predicate to the leaf so rule-mode
//! matching can fall back to later rules. Load-balance groups are not
//! implemented yet: like cpp's load-balance group without a network facet they
//! resolve to `None` and let rule mode continue.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};

use mihomo_outbound::{RouteId, BUILTIN_NAMES, MAXIMUM_ENTRIES, MAXIMUM_NAME_BYTES, REJECT_ROUTE};

/// Maximum number of proxy groups, matching cpp's route table capacity.
pub const MAXIMUM_GROUPS: usize = 256;
/// Maximum number of group member edges across all groups, matching cpp.
pub const MAXIMUM_EDGES: usize = 16384;
/// Maximum depth of a [`RouteTable::resolve_data_path`] walk: 256 user groups,
/// one implicit GLOBAL and the leaf check.
pub const MAXIMUM_TRAVERSAL_DEPTH: usize = MAXIMUM_GROUPS + 2;

/// Group policy tag, matching cpp's `ProxyGroupKind`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GroupKind {
    /// Manual selection; the selected member is chosen by control plane.
    #[default]
    Select,
    /// Automatic health-based selection (url-test).
    UrlTest,
    /// Automatic health-based selection with fallback semantics.
    Fallback,
    /// Automatic load-balancing over healthy members (unsupported this batch).
    LoadBalance,
}

/// Immutable proxy-group plan consumed by [`RouteTable::new`], matching cpp's
/// `ProxyGroupSpec` fields that affect the route graph. Health probe options
/// (url, intervals, providers) belong to the future health-check batch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupSpec {
    pub name: String,
    pub kind: GroupKind,
    /// Controller-facing member names; used as edges when `route_members`
    /// is empty, matching cpp.
    pub members: Vec<String>,
    /// Explicit route member identities; when non-empty these form the edges
    /// instead of `members`, matching cpp's provider-loaded groups.
    pub route_members: Vec<String>,
}

/// Whether the outbound name vector is just adapter names (built-ins are
/// prepended) or the complete registry namespace, matching cpp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteNameLayout {
    AdapterNames,
    CompleteNamespace,
}

/// Errors produced while building a [`RouteTable`], matching cpp's constructor
/// throws.
#[derive(Debug, thiserror::Error)]
pub enum RouteTableError {
    #[error("at most {MAXIMUM_GROUPS} proxy groups are allowed")]
    TooManyGroups,
    #[error("at most {MAXIMUM_ENTRIES} outbound adapters are allowed")]
    TooManyAdapters,
    #[error("invalid route name '{0}'")]
    InvalidName(String),
    #[error("duplicate route name '{0}'")]
    DuplicateName(String),
    #[error("route group '{0}' requires at least one member")]
    GroupWithoutMembers(String),
    #[error("unknown route member '{0}'")]
    UnknownMember(String),
    #[error("at most {MAXIMUM_EDGES} group member edges are allowed")]
    TooManyEdges,
    #[error("cyclic route group '{0}'")]
    CyclicGroup(String),
    #[error("unknown route '{0}'")]
    UnknownRoute(String),
    #[error("complete route namespace lacks the built-in prefix")]
    MissingBuiltins,
}

/// Immutable, bounded route graph with atomic per-group selections.
///
/// Route ids follow the outbound registry layout: built-ins at 0/1/2, adapters
/// next, then groups. Every route id indexes a slot; only group slots carry
/// member edges.
#[derive(Debug)]
pub struct RouteTable {
    names: Vec<String>,
    /// Member edges per slot; empty for leaves.
    members: Vec<Vec<RouteId>>,
    /// Selected member index per slot; only meaningful for groups.
    selected: Vec<AtomicU16>,
    /// Group kind per slot; `None` for leaves.
    kinds: Vec<Option<GroupKind>>,
}

impl RouteTable {
    /// Freeze `groups` over the outbound name space.
    ///
    /// [`RouteNameLayout::AdapterNames`] prepends the three built-ins to
    /// `outbounds`; [`RouteNameLayout::CompleteNamespace`] consumes the full
    /// registry namespace, which must start with the built-in prefix. All
    /// names must be non-empty, at most [`MAXIMUM_NAME_BYTES`] bytes, and free
    /// of NUL bytes; names are unique across the whole space. Group edges are
    /// validated against the name space and cycles are rejected.
    pub fn new(
        groups: Vec<GroupSpec>,
        outbounds: Vec<String>,
        layout: RouteNameLayout,
    ) -> Result<Self, RouteTableError> {
        Self::build(groups, outbounds, layout, false)
    }

    /// Add the Go-compatible implicit GLOBAL selector unless a configured
    /// group already owns that name. Its ordered edges have their own bounded
    /// allowance, preserving all 256 user groups and 16384 configured edges.
    pub fn new_with_global(
        mut groups: Vec<GroupSpec>,
        outbounds: Vec<String>,
        layout: RouteNameLayout,
    ) -> Result<Self, RouteTableError> {
        if groups.len() > MAXIMUM_GROUPS {
            return Err(RouteTableError::TooManyGroups);
        }
        let prefix = if layout == RouteNameLayout::CompleteNamespace {
            BUILTIN_NAMES.len()
        } else {
            0
        };
        if outbounds.len().saturating_sub(prefix) > MAXIMUM_ENTRIES {
            return Err(RouteTableError::TooManyAdapters);
        }
        if groups.iter().any(|group| group.name == "GLOBAL") {
            return Self::new(groups, outbounds, layout);
        }
        let members = ["DIRECT".to_string(), "REJECT".to_string()]
            .into_iter()
            .chain(outbounds.iter().skip(prefix).cloned())
            .chain(groups.iter().map(|group| group.name.clone()))
            .collect();
        groups.push(GroupSpec {
            name: "GLOBAL".into(),
            kind: GroupKind::Select,
            members,
            route_members: Vec::new(),
        });
        Self::build(groups, outbounds, layout, true)
    }

    fn build(
        groups: Vec<GroupSpec>,
        outbounds: Vec<String>,
        layout: RouteNameLayout,
        implicit_global: bool,
    ) -> Result<Self, RouteTableError> {
        let complete = layout == RouteNameLayout::CompleteNamespace;
        if complete
            && (outbounds.len() < BUILTIN_NAMES.len()
                || !outbounds[..BUILTIN_NAMES.len()]
                    .iter()
                    .eq(BUILTIN_NAMES.iter()))
        {
            return Err(RouteTableError::MissingBuiltins);
        }
        let adapter_count = if complete {
            outbounds.len() - BUILTIN_NAMES.len()
        } else {
            outbounds.len()
        };
        if groups.len() > MAXIMUM_GROUPS + usize::from(implicit_global) {
            return Err(RouteTableError::TooManyGroups);
        }
        if adapter_count > MAXIMUM_ENTRIES {
            return Err(RouteTableError::TooManyAdapters);
        }

        let mut names: Vec<String> = if complete {
            outbounds
        } else {
            BUILTIN_NAMES
                .iter()
                .map(|name| (*name).to_string())
                .chain(outbounds)
                .collect()
        };
        let first_group = names.len();
        names.extend(groups.iter().map(|group| group.name.clone()));

        let mut ids: HashMap<String, RouteId> = HashMap::with_capacity(names.len());
        for (index, name) in names.iter().enumerate() {
            if name.is_empty() || name.len() > MAXIMUM_NAME_BYTES || name.contains('\0') {
                return Err(RouteTableError::InvalidName(name.clone()));
            }
            if ids.insert(name.clone(), index as RouteId).is_some() {
                return Err(RouteTableError::DuplicateName(name.clone()));
            }
        }

        let mut members = vec![Vec::new(); names.len()];
        let mut kinds = vec![None; names.len()];
        let mut edge_count = 0usize;
        for (offset, group) in groups.iter().enumerate() {
            let route = first_group + offset;
            let group_members = if group.route_members.is_empty() {
                &group.members
            } else {
                &group.route_members
            };
            if group_members.is_empty() {
                return Err(RouteTableError::GroupWithoutMembers(group.name.clone()));
            }
            if implicit_global && offset + 1 == groups.len() {
                if group_members.len() > 2 + MAXIMUM_ENTRIES + MAXIMUM_GROUPS {
                    return Err(RouteTableError::TooManyEdges);
                }
            } else {
                if group_members.len() > MAXIMUM_EDGES - edge_count {
                    return Err(RouteTableError::TooManyEdges);
                }
                edge_count += group_members.len();
            }
            kinds[route] = Some(group.kind);
            let edges = &mut members[route];
            edges.reserve(group_members.len());
            for name in group_members {
                let Some(&id) = ids.get(name) else {
                    return Err(RouteTableError::UnknownMember(name.clone()));
                };
                edges.push(id);
            }
        }

        // Iterative DFS with explicit stack: deep user-controlled nesting
        // never consumes a large call stack.
        let mut colors = vec![0u8; names.len()];
        let mut cursors = vec![0usize; names.len()];
        for root in first_group..names.len() {
            if colors[root] != 0 {
                continue;
            }
            let mut stack = vec![root as RouteId];
            colors[root] = 1;
            while let Some(&id) = stack.last() {
                if cursors[id as usize] == members[id as usize].len() {
                    colors[id as usize] = 2;
                    stack.pop();
                    continue;
                }
                let next = members[id as usize][cursors[id as usize]];
                cursors[id as usize] += 1;
                if colors[next as usize] == 1 {
                    return Err(RouteTableError::CyclicGroup(names[next as usize].clone()));
                }
                if colors[next as usize] == 0 {
                    colors[next as usize] = 1;
                    stack.push(next);
                }
            }
        }

        let selected = (0..names.len()).map(|_| AtomicU16::new(0)).collect();
        Ok(Self {
            names,
            members,
            selected,
            kinds,
        })
    }

    /// The frozen name space: built-ins, adapters, then groups.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Look up a route id by name; unknown names return `None` and never mean
    /// DIRECT, matching cpp.
    pub fn lookup(&self, name: &str) -> Option<RouteId> {
        self.names
            .iter()
            .position(|candidate| candidate == name)
            .map(|index| index as RouteId)
    }

    /// Look up a route id by name, erroring on unknown names (cpp's `Find`).
    pub fn find(&self, name: &str) -> Result<RouteId, RouteTableError> {
        self.lookup(name)
            .ok_or_else(|| RouteTableError::UnknownRoute(name.to_string()))
    }

    /// Follow the selected member of each group to a leaf. Out-of-range ids
    /// and walks exceeding the name-space bound fail closed as
    /// [`REJECT_ROUTE`], matching cpp.
    pub fn resolve(&self, mut route: RouteId) -> RouteId {
        for _ in 0..self.names.len() {
            let index = route as usize;
            if index >= self.members.len() {
                return REJECT_ROUTE;
            }
            let choices = &self.members[index];
            if choices.is_empty() {
                return route;
            }
            route = choices[self.selected[index].load(Ordering::Relaxed) as usize];
        }
        REJECT_ROUTE
    }

    /// Policy of a group, or `None` for a leaf/out-of-range identity.
    pub fn group_kind(&self, group: RouteId) -> Option<GroupKind> {
        self.kinds.get(group as usize).copied().flatten()
    }

    /// Number of direct member edges of a group, `None` for leaves.
    pub fn group_member_count(&self, group: RouteId) -> Option<usize> {
        let choices = self.members.get(group as usize)?;
        (!choices.is_empty()).then_some(choices.len())
    }

    /// The direct member edge at `index` of a group, `None` when out of range
    /// or the route is not a group.
    pub fn group_member_at(&self, group: RouteId, index: usize) -> Option<RouteId> {
        let choices = self.members.get(group as usize)?;
        choices.get(index).copied()
    }

    /// The currently selected direct member of a group, `None` for leaves.
    pub fn selected_member(&self, group: RouteId) -> Option<RouteId> {
        let choices = self.members.get(group as usize)?;
        if choices.is_empty() {
            return None;
        }
        let index = self.selected[group as usize].load(Ordering::Relaxed) as usize;
        choices.get(index).copied()
    }

    /// Switch the selection of a group to a named member; returns `false` for
    /// unknown groups or members that are not direct edges.
    pub fn select(&self, group: &str, member: &str) -> bool {
        let Some(id) = self.lookup(group) else {
            return false;
        };
        let choices = &self.members[id as usize];
        let Some(index) = choices
            .iter()
            .position(|&choice| self.names[choice as usize] == member)
        else {
            return false;
        };
        self.selected[id as usize].store(index as u16, Ordering::Relaxed);
        true
    }

    /// Name of the currently selected direct member, not the resolved leaf;
    /// `None` for unknown names and non-groups, matching cpp.
    pub fn selected(&self, group: &str) -> Option<&str> {
        let id = self.lookup(group)?;
        let choices = &self.members[id as usize];
        if choices.is_empty() {
            return None;
        }
        let index = self.selected[id as usize].load(Ordering::Relaxed) as usize;
        let choice = choices.get(index)?;
        Some(self.names[*choice as usize].as_str())
    }

    /// Walk `route` through selected members to a leaf, returning the leaf
    /// only when `accept` admits it (or unconditionally when `accept` is
    /// `None`), matching cpp's `ResolveDataPath` for rule-mode fallback:
    /// a rejected leaf or an unsupported load-balance group yields `None` so
    /// the caller can continue evaluating later rules. Out-of-range ids yield
    /// `None`.
    pub fn resolve_data_path(
        &self,
        route: RouteId,
        accept: Option<&dyn Fn(RouteId) -> bool>,
    ) -> Option<RouteId> {
        let mut route = route;
        for _ in 0..MAXIMUM_TRAVERSAL_DEPTH {
            let index = route as usize;
            if index >= self.members.len() {
                return None;
            }
            if self.members[index].is_empty() {
                return accept
                    .is_none_or(|admitted| admitted(route))
                    .then_some(route);
            }
            if self.kinds[index] == Some(GroupKind::LoadBalance) {
                // Unsupported this batch: like cpp's load-balance group
                // without a network facet, rule mode falls back.
                return None;
            }
            let next = self.selected_member(route)?;
            route = next;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn select(name: &str, members: &[&str]) -> GroupSpec {
        GroupSpec {
            name: name.to_string(),
            kind: GroupKind::Select,
            members: members.iter().map(|member| (*member).to_string()).collect(),
            route_members: Vec::new(),
        }
    }

    fn table(groups: Vec<GroupSpec>, adapters: &[&str]) -> RouteTable {
        RouteTable::new(
            groups,
            adapters.iter().map(|name| (*name).to_string()).collect(),
            RouteNameLayout::AdapterNames,
        )
        .unwrap()
    }

    #[test]
    fn builtins_and_adapters_resolve_to_themselves() {
        let routes = table(vec![], &["p1", "p2"]);
        for name in ["DIRECT", "REJECT", "REJECT-DROP", "p1", "p2"] {
            let id = routes.lookup(name).unwrap();
            assert_eq!(routes.resolve(id), id, "{name}");
        }
    }

    #[test]
    fn select_group_follows_the_selected_member() {
        let routes = table(vec![select("g", &["p1", "p2"])], &["p1", "p2"]);
        let group = routes.lookup("g").unwrap();
        assert_eq!(routes.resolve(group), routes.lookup("p1").unwrap());
        assert!(routes.select("g", "p2"));
        assert_eq!(routes.resolve(group), routes.lookup("p2").unwrap());
    }

    #[test]
    fn nested_groups_resolve_to_the_leaf() {
        let routes = table(vec![select("g2", &["g1"]), select("g1", &["p1"])], &["p1"]);
        let leaf = routes.lookup("p1").unwrap();
        assert_eq!(routes.resolve(routes.lookup("g2").unwrap()), leaf);
        assert_eq!(routes.resolve(routes.lookup("g1").unwrap()), leaf);
    }

    #[test]
    fn out_of_range_routes_resolve_to_reject() {
        let routes = table(vec![], &["p1"]);
        assert_eq!(routes.resolve(9999), REJECT_ROUTE);
        assert_eq!(routes.resolve(u16::MAX), REJECT_ROUTE);
    }

    #[test]
    fn cycles_are_rejected() {
        let error = RouteTable::new(
            vec![select("g1", &["g2"]), select("g2", &["g1"])],
            vec![],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("a two-group cycle must fail");
        assert!(
            matches!(error, RouteTableError::CyclicGroup(name) if name == "g1" || name == "g2")
        );

        let error = RouteTable::new(
            vec![select("self", &["self"])],
            vec![],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("a self cycle must fail");
        assert!(matches!(error, RouteTableError::CyclicGroup(name) if name == "self"));
    }

    #[test]
    fn unknown_members_are_rejected() {
        let error = RouteTable::new(
            vec![select("g", &["missing"])],
            vec![],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("unknown members must fail");
        assert!(matches!(error, RouteTableError::UnknownMember(name) if name == "missing"));
    }

    #[test]
    fn group_without_members_is_rejected() {
        let error = RouteTable::new(
            vec![select("g", &[])],
            vec![],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("empty groups must fail");
        assert!(matches!(error, RouteTableError::GroupWithoutMembers(name) if name == "g"));
    }

    #[test]
    fn route_members_override_members() {
        let group = GroupSpec {
            name: "g".to_string(),
            kind: GroupKind::Select,
            members: vec!["missing".to_string()],
            route_members: vec!["p1".to_string()],
        };
        let routes = RouteTable::new(
            vec![group],
            vec!["p1".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .expect("route_members must satisfy the edges");
        let leaf = routes.lookup("p1").unwrap();
        assert_eq!(routes.resolve(routes.lookup("g").unwrap()), leaf);
    }

    #[test]
    fn duplicate_names_are_rejected_across_the_namespace() {
        let error = RouteTable::new(
            vec![select("p1", &["p2"])],
            vec!["p1".to_string(), "p2".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("a group may not shadow an adapter");
        assert!(matches!(error, RouteTableError::DuplicateName(name) if name == "p1"));

        let error = RouteTable::new(
            vec![select("DIRECT", &["p1"])],
            vec!["p1".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("a group may not shadow a built-in");
        assert!(matches!(error, RouteTableError::DuplicateName(name) if name == "DIRECT"));

        let error = RouteTable::new(
            vec![select("g", &["p1"]), select("g", &["p1"])],
            vec!["p1".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("duplicate group names must fail");
        assert!(matches!(error, RouteTableError::DuplicateName(name) if name == "g"));
    }

    #[test]
    fn invalid_names_are_rejected() {
        for name in ["", "bad\0name"] {
            let error = RouteTable::new(
                vec![select(name, &["p1"])],
                vec!["p1".to_string()],
                RouteNameLayout::AdapterNames,
            )
            .expect_err("invalid group names must fail");
            assert!(matches!(error, RouteTableError::InvalidName(_)));
        }
        let long_name = "x".repeat(MAXIMUM_NAME_BYTES + 1);
        let error = RouteTable::new(
            vec![select(&long_name, &["p1"])],
            vec!["p1".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("oversized group names must fail");
        assert!(matches!(error, RouteTableError::InvalidName(_)));

        let error = RouteTable::new(
            vec![],
            vec!["bad\0adapter".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("invalid adapter names must fail");
        assert!(matches!(error, RouteTableError::InvalidName(_)));
    }

    #[test]
    fn implicit_global_preserves_full_user_capacity_and_go_member_order() {
        let groups: Vec<_> = (0..MAXIMUM_GROUPS)
            .map(|index| select(&format!("g{index}"), &["p1"]))
            .collect();
        let routes =
            RouteTable::new_with_global(groups, vec!["p1".into()], RouteNameLayout::AdapterNames)
                .unwrap();
        let global = routes.lookup("GLOBAL").unwrap();
        assert_eq!(routes.group_kind(global), Some(GroupKind::Select));
        assert_eq!(
            routes.group_member_count(global),
            Some(2 + 1 + MAXIMUM_GROUPS)
        );
        assert_eq!(routes.group_member_at(global, 0), routes.lookup("DIRECT"));
        assert_eq!(routes.group_member_at(global, 1), routes.lookup("REJECT"));
        assert_eq!(routes.group_member_at(global, 2), routes.lookup("p1"));
        assert_eq!(routes.group_member_at(global, 3), routes.lookup("g0"));
        let full = select("full", &vec!["p1"; MAXIMUM_EDGES]);
        assert!(RouteTable::new_with_global(
            vec![full],
            vec!["p1".into()],
            RouteNameLayout::AdapterNames
        )
        .is_ok());
    }

    #[test]
    fn custom_global_is_preserved_and_implicit_global_does_not_truncate_deep_chains() {
        let custom = RouteTable::new_with_global(
            vec![select("GLOBAL", &["REJECT-DROP"])],
            vec![],
            RouteNameLayout::AdapterNames,
        )
        .unwrap();
        assert_eq!(custom.selected("GLOBAL"), Some("REJECT-DROP"));
        let mut groups = Vec::new();
        for index in 0..MAXIMUM_GROUPS {
            groups.push(select(
                &format!("g{index}"),
                &[if index + 1 == MAXIMUM_GROUPS {
                    "p1".into()
                } else {
                    format!("g{}", index + 1)
                }]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ));
        }
        let routes =
            RouteTable::new_with_global(groups, vec!["p1".into()], RouteNameLayout::AdapterNames)
                .unwrap();
        assert!(routes.select("GLOBAL", "g0"));
        assert_eq!(
            routes.resolve_data_path(routes.lookup("GLOBAL").unwrap(), None),
            routes.lookup("p1")
        );
        assert_eq!(routes.group_kind(routes.lookup("p1").unwrap()), None);
        assert_eq!(routes.group_kind(u16::MAX), None);
    }

    #[test]
    fn capacity_limits_are_enforced() {
        let too_many_groups: Vec<GroupSpec> = (0..=MAXIMUM_GROUPS)
            .map(|index| select(&format!("g{index}"), &["p1"]))
            .collect();
        let error = RouteTable::new(
            too_many_groups,
            vec!["p1".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("group cap must fail");
        assert!(matches!(error, RouteTableError::TooManyGroups));

        let too_many_adapters: Vec<String> = (0..=MAXIMUM_ENTRIES)
            .map(|index| format!("p{index}"))
            .collect();
        let error = RouteTable::new(vec![], too_many_adapters, RouteNameLayout::AdapterNames)
            .expect_err("adapter cap must fail");
        assert!(matches!(error, RouteTableError::TooManyAdapters));
    }

    #[test]
    fn edge_cap_accepts_the_exact_maximum() {
        // One edge over the cap fails; exactly the cap succeeds. Duplicate
        // members are legal, matching cpp.
        let over: Vec<&str> = vec!["p1"; MAXIMUM_EDGES + 1];
        let error = RouteTable::new(
            vec![select("g", &over)],
            vec!["p1".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .expect_err("one edge over the cap must fail");
        assert!(matches!(error, RouteTableError::TooManyEdges));

        let exact: Vec<&str> = vec!["p1"; MAXIMUM_EDGES];
        let routes = RouteTable::new(
            vec![select("g", &exact)],
            vec!["p1".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .expect("exactly the cap must succeed");
        assert_eq!(
            routes.group_member_count(routes.lookup("g").unwrap()),
            Some(MAXIMUM_EDGES)
        );
    }

    #[test]
    fn select_requires_a_direct_member() {
        let routes = table(vec![select("g", &["p1"])], &["p1"]);
        assert!(routes.select("g", "p1"));
        assert!(!routes.select("g", "missing"));
        assert!(!routes.select("g", "p2"));
        assert!(!routes.select("missing", "p1"));
        // Selecting a built-in adapter name that is not a member fails too.
        assert!(!routes.select("g", "DIRECT"));
    }

    #[test]
    fn selected_reports_the_direct_member_not_the_leaf() {
        let routes = table(vec![select("g2", &["g1"]), select("g1", &["p1"])], &["p1"]);
        assert_eq!(routes.selected("g2"), Some("g1"));
        assert_eq!(routes.selected("g1"), Some("p1"));
        assert_eq!(routes.selected("p1"), None);
        assert_eq!(routes.selected("missing"), None);
    }

    #[test]
    fn group_member_count_and_at() {
        let routes = table(vec![select("g", &["p1", "p2"])], &["p1", "p2"]);
        let group = routes.lookup("g").unwrap();
        assert_eq!(routes.group_member_count(group), Some(2));
        assert_eq!(routes.group_member_at(group, 0), routes.lookup("p1"));
        assert_eq!(routes.group_member_at(group, 1), routes.lookup("p2"));
        assert_eq!(routes.group_member_at(group, 2), None);
        assert_eq!(
            routes.group_member_count(routes.lookup("p1").unwrap()),
            None
        );
        assert_eq!(routes.group_member_at(9999, 0), None);
    }

    #[test]
    fn complete_namespace_consumes_the_registry_prefix() {
        let routes = RouteTable::new(
            vec![select("g", &["DIRECT", "p1"])],
            vec![
                "DIRECT".to_string(),
                "REJECT".to_string(),
                "REJECT-DROP".to_string(),
                "p1".to_string(),
            ],
            RouteNameLayout::CompleteNamespace,
        )
        .unwrap();
        assert_eq!(routes.lookup("DIRECT"), Some(0));
        assert_eq!(routes.lookup("REJECT"), Some(1));
        assert_eq!(routes.lookup("REJECT-DROP"), Some(2));
        assert_eq!(routes.lookup("p1"), Some(3));
        assert_eq!(routes.lookup("g"), Some(4));
        assert_eq!(
            routes.resolve(routes.lookup("g").unwrap()),
            routes.lookup("DIRECT").unwrap()
        );
    }

    #[test]
    fn complete_namespace_requires_the_builtin_prefix() {
        let error = RouteTable::new(
            vec![],
            vec!["p1".to_string()],
            RouteNameLayout::CompleteNamespace,
        )
        .expect_err("complete layout without built-ins must fail");
        assert!(matches!(error, RouteTableError::MissingBuiltins));

        assert!(
            RouteTable::new(
                vec![],
                vec![
                    "DIRECT".to_string(),
                    "REJECT".to_string(),
                    "REJECT-DROP".to_string(),
                ],
                RouteNameLayout::CompleteNamespace,
            )
            .is_ok(),
            "the exact built-in prefix must succeed"
        );
    }

    #[test]
    fn lookup_and_find_agree() {
        let routes = table(vec![], &["p1"]);
        assert_eq!(routes.lookup("p1"), Some(3));
        assert_eq!(routes.lookup("missing"), None);
        assert_eq!(routes.find("p1").unwrap(), 3);
        assert!(matches!(
            routes.find("missing"),
            Err(RouteTableError::UnknownRoute(name)) if name == "missing"
        ));
    }

    #[test]
    fn resolve_data_path_applies_accept_to_leaves() {
        let routes = table(vec![], &["p1", "p2"]);
        let p1 = routes.lookup("p1").unwrap();
        assert_eq!(routes.resolve_data_path(p1, None), Some(p1));
        assert_eq!(routes.resolve_data_path(p1, Some(&|_| true)), Some(p1));
        assert_eq!(routes.resolve_data_path(p1, Some(&|_| false)), None);
    }

    #[test]
    fn resolve_data_path_descends_select_groups() {
        let routes = table(vec![select("g", &["p1", "p2"])], &["p1", "p2"]);
        let group = routes.lookup("g").unwrap();
        let p1 = routes.lookup("p1").unwrap();
        let p2 = routes.lookup("p2").unwrap();
        assert_eq!(routes.resolve_data_path(group, None), Some(p1));
        assert!(routes.select("g", "p2"));
        assert_eq!(routes.resolve_data_path(group, None), Some(p2));
        // The accept predicate filters the leaf, not the group.
        assert_eq!(
            routes.resolve_data_path(group, Some(&|route| route == p1)),
            None
        );
        assert_eq!(
            routes.resolve_data_path(group, Some(&|route| route == p2)),
            Some(p2)
        );
    }

    #[test]
    fn resolve_data_path_treats_load_balance_groups_as_unavailable() {
        let group = GroupSpec {
            name: "lb".to_string(),
            kind: GroupKind::LoadBalance,
            members: vec!["p1".to_string()],
            route_members: Vec::new(),
        };
        let routes = RouteTable::new(
            vec![group],
            vec!["p1".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .unwrap();
        assert_eq!(
            routes.resolve_data_path(routes.lookup("lb").unwrap(), None),
            None
        );
    }

    #[test]
    fn resolve_data_path_rejects_out_of_range_routes() {
        let routes = table(vec![], &["p1"]);
        assert_eq!(routes.resolve_data_path(9999, None), None);
    }

    #[test]
    fn resolve_data_path_walks_the_deepest_legal_chain() {
        // A full configured group chain plus its leaf fits the bounded walk;
        // the extra slot also permits an implicit GLOBAL before that chain.
        let mut groups: Vec<GroupSpec> = Vec::new();
        for index in 0..MAXIMUM_GROUPS {
            let member = if index + 1 == MAXIMUM_GROUPS {
                "p1".to_string()
            } else {
                format!("g{}", index + 1)
            };
            groups.push(GroupSpec {
                name: format!("g{index}"),
                kind: GroupKind::Select,
                members: vec![member],
                route_members: Vec::new(),
            });
        }
        let routes = RouteTable::new(
            groups,
            vec!["p1".to_string()],
            RouteNameLayout::AdapterNames,
        )
        .unwrap();
        let leaf = routes.lookup("p1").unwrap();
        assert_eq!(
            routes.resolve_data_path(routes.lookup("g0").unwrap(), None),
            Some(leaf)
        );
        assert_eq!(routes.resolve(routes.lookup("g0").unwrap()), leaf);
    }
}
