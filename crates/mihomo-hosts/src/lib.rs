//! Bounded immutable hosts patterns and prevalidated alias resolution.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

const MAX_ENTRIES: usize = 1024;
const MAX_ENTRY_IPS: usize = 64;
const MAX_TOTAL_IPS: usize = 4096;
const MAX_TRIE_NODES: usize = 16384;
const MAX_NAME_BYTES: usize = 253;
const MAX_ALIAS_HOPS: usize = 32;
const INVALID: &str = "invalid hosts configuration";

/// Cheap clones share a complete validated table, without runtime mutation.
#[derive(Clone, PartialEq, Eq)]
pub struct Hosts(Arc<Table>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HostMatch<'a> {
    Addresses(&'a [IpAddr]),
    Alias(&'a str),
}

impl fmt::Debug for HostMatch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Addresses(addresses) => {
                f.debug_tuple("Addresses").field(&addresses.len()).finish()
            }
            Self::Alias(_) => f.write_str("Alias"),
        }
    }
}

#[derive(PartialEq, Eq)]
struct Table {
    entries: Vec<Entry>,
    nodes: Vec<Node>,
}

#[derive(PartialEq, Eq)]
struct Entry {
    pattern: String,
    value: Value,
    terminal: Terminal,
}

#[derive(PartialEq, Eq)]
enum Value {
    Addresses(Vec<IpAddr>),
    Alias(String),
}

#[derive(PartialEq, Eq)]
enum Terminal {
    Addresses(usize),
    Alias(String),
}

#[derive(Default, PartialEq, Eq)]
struct Node {
    children: BTreeMap<String, usize>,
    exact: Option<usize>,
    suffix: Option<usize>,
}

impl fmt::Debug for Hosts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let addresses: usize = self
            .0
            .entries
            .iter()
            .map(|entry| match &entry.value {
                Value::Addresses(ips) => ips.len(),
                Value::Alias(_) => 0,
            })
            .sum();
        f.debug_struct("Hosts")
            .field("entries", &self.0.entries.len())
            .field("addresses", &addresses)
            .finish()
    }
}

impl Default for Hosts {
    fn default() -> Self {
        Self::compile(BTreeMap::new()).expect("valid built-in hosts")
    }
}

impl Hosts {
    /// Resolve the matched entry through its complete prevalidated alias chain.
    /// An unknown initial host has no match; a dangling alias returns its final
    /// name so callers can explicitly resolve it without losing alias semantics.
    pub fn lookup(&self, host: &str) -> Option<HostMatch<'_>> {
        let entry = &self.0.entries[self.0.find(host)?];
        match &entry.terminal {
            Terminal::Addresses(index) => match &self.0.entries[*index].value {
                Value::Addresses(ips) => Some(HostMatch::Addresses(ips)),
                Value::Alias(_) => unreachable!("validated hosts terminal"),
            },
            Terminal::Alias(name) => Some(HostMatch::Alias(name)),
        }
    }

    /// The first hop is useful for the route-visible domain rewrite.
    pub fn first_alias(&self, host: &str) -> Option<&str> {
        match &self.0.entries[self.0.find(host)?].value {
            Value::Alias(name) => Some(name),
            Value::Addresses(_) => None,
        }
    }

    fn compile(mut values: BTreeMap<String, Value>) -> Result<Self, ()> {
        let explicit: BTreeSet<_> = values.keys().cloned().collect();
        values
            .entry("localhost".into())
            .or_insert_with(|| Value::Addresses(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
        let mut table = Table {
            entries: values
                .into_iter()
                .map(|(pattern, value)| Entry {
                    pattern,
                    value,
                    terminal: Terminal::Addresses(0),
                })
                .collect(),
            nodes: vec![Node::default()],
        };
        // Explicit patterns win over the implicit apex/suffix introduced by
        // +. patterns. This avoids Go map-iteration-dependent overwrites.
        for index in 0..table.entries.len() {
            let pattern = table.entries[index].pattern.clone();
            if pattern.starts_with("+.") {
                continue;
            }
            if let Some(base) = pattern.strip_prefix('.') {
                table.insert(base, index, true)?;
            } else {
                table.insert(&pattern, index, false)?;
            }
        }
        for index in 0..table.entries.len() {
            let pattern = table.entries[index].pattern.clone();
            if let Some(base) = pattern.strip_prefix("+.") {
                if !explicit.contains(base) {
                    table.insert(base, index, false)?;
                }
                if !explicit.contains(&format!(".{base}")) {
                    table.insert(base, index, true)?;
                }
            }
        }
        let next: Vec<_> = table
            .entries
            .iter()
            .map(|entry| match &entry.value {
                Value::Addresses(_) => None,
                Value::Alias(target) => table.find(target),
            })
            .collect();
        for index in 0..table.entries.len() {
            table.entries[index].terminal = table.resolve(index, &next)?;
        }
        Ok(Self(Arc::new(table)))
    }
}

impl Table {
    fn insert(&mut self, pattern: &str, entry: usize, suffix: bool) -> Result<(), ()> {
        let mut node = 0;
        for label in pattern.rsplit('.') {
            node = if let Some(child) = self.nodes[node].children.get(label) {
                *child
            } else {
                if self.nodes.len() == MAX_TRIE_NODES {
                    return Err(());
                }
                let child = self.nodes.len();
                self.nodes.push(Node::default());
                self.nodes[node].children.insert(label.to_owned(), child);
                child
            };
        }
        if suffix {
            self.nodes[node].suffix = Some(entry);
        } else {
            self.nodes[node].exact = Some(entry);
        }
        Ok(())
    }

    fn find(&self, host: &str) -> Option<usize> {
        if !valid_labels(host, false) {
            return None;
        }
        let normalized = lowercase(host);
        self.search(0, normalized.rsplit('.'))
    }

    fn search(&self, node: usize, mut labels: std::str::RSplit<'_, char>) -> Option<usize> {
        let Some(label) = labels.next() else {
            return self.nodes[node].exact;
        };
        for candidate in [label, "*"] {
            if let Some(child) = self.nodes[node].children.get(candidate) {
                if let Some(entry) = self.search(*child, labels.clone()) {
                    return Some(entry);
                }
            }
        }
        self.nodes[node].suffix
    }

    fn resolve(&self, start: usize, next: &[Option<usize>]) -> Result<Terminal, ()> {
        let mut current = start;
        let mut visited = [usize::MAX; MAX_ALIAS_HOPS];
        let mut hops = 0;
        loop {
            match &self.entries[current].value {
                Value::Addresses(_) => return Ok(Terminal::Addresses(current)),
                Value::Alias(target) => {
                    if hops == MAX_ALIAS_HOPS || visited[..hops].contains(&current) {
                        return Err(());
                    }
                    visited[hops] = current;
                    hops += 1;
                    match next[current] {
                        Some(next) => current = next,
                        None => return Ok(Terminal::Alias(target.clone())),
                    }
                }
            }
        }
    }
}

// Go strings.ToLower applies Unicode's simple, one-codepoint lowercase map.
fn lowercase(name: &str) -> String {
    name.chars()
        .map(|ch| ch.to_lowercase().next().unwrap_or(ch))
        .collect()
}

fn valid_labels(name: &str, wildcard: bool) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.split('.').all(|label| {
            (wildcard && label == "*")
                || (!label.is_empty()
                    && label
                        .chars()
                        .all(|ch| ch.is_alphanumeric() || ch == '-' || ch == '_'))
        })
}

fn pattern(name: &str) -> Result<String, ()> {
    if name.len() > MAX_NAME_BYTES {
        return Err(());
    }
    let labels = name
        .strip_prefix("+.")
        .or_else(|| name.strip_prefix('.'))
        .unwrap_or(name);
    if !valid_labels(labels, true) {
        return Err(());
    }
    let normalized = lowercase(name);
    if normalized.len() > MAX_NAME_BYTES {
        return Err(());
    }
    Ok(normalized)
}

fn value(text: &str) -> Result<Value, ()> {
    if text.is_empty() || text.len() > MAX_NAME_BYTES {
        return Err(());
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(Value::Addresses(vec![ip.to_canonical()]));
    }
    let domain = text.trim_matches('.');
    if !domain.contains('.') || !valid_labels(domain, false) {
        return Err(());
    }
    let domain = lowercase(domain);
    if domain.len() > MAX_NAME_BYTES {
        return Err(());
    }
    Ok(Value::Alias(domain))
}

struct Text(String);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;
        impl Visitor<'_> for TextVisitor {
            type Value = Text;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(INVALID)
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Text, E> {
                if value.is_empty() || value.len() > MAX_NAME_BYTES {
                    return Err(E::custom(INVALID));
                }
                Ok(Text(value.to_owned()))
            }
        }
        deserializer.deserialize_any(TextVisitor)
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;
        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = Value;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(INVALID)
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Value, E> {
                value(text).map_err(|_| E::custom(INVALID))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(Text(text)) = seq.next_element::<Text>()? {
                    if items.len() == MAX_ENTRY_IPS {
                        return Err(de::Error::custom(INVALID));
                    }
                    items.push(text);
                }
                if items.len() == 1 {
                    return value(&items[0]).map_err(|_| de::Error::custom(INVALID));
                }
                if items.is_empty() {
                    return Err(de::Error::custom(INVALID));
                }
                let ips = items
                    .iter()
                    .map(|item| item.parse::<IpAddr>().map(|ip| ip.to_canonical()))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| de::Error::custom(INVALID))?;
                Ok(Value::Addresses(ips))
            }
        }
        deserializer.deserialize_any(ValueVisitor)
    }
}

impl<'de> Deserialize<'de> for Hosts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HostsVisitor;
        impl<'de> Visitor<'de> for HostsVisitor {
            type Value = Hosts;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(INVALID)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Hosts, A::Error> {
                let mut values = BTreeMap::new();
                let mut ips = 0;
                while let Some(Text(key)) = map.next_key::<Text>()? {
                    if values.len() == MAX_ENTRIES {
                        return Err(de::Error::custom(INVALID));
                    }
                    let key = pattern(&key).map_err(|_| de::Error::custom(INVALID))?;
                    if values.contains_key(&key) {
                        return Err(de::Error::custom(INVALID));
                    }
                    let value = map.next_value::<Value>()?;
                    if let Value::Addresses(addresses) = &value {
                        ips += addresses.len();
                    }
                    if ips > MAX_TOTAL_IPS {
                        return Err(de::Error::custom(INVALID));
                    }
                    values.insert(key, value);
                }
                Hosts::compile(values).map_err(|_| de::Error::custom(INVALID))
            }
        }
        deserializer
            .deserialize_map(HostsVisitor)
            .map_err(|_| de::Error::custom(INVALID))
    }
}

#[cfg(test)]
mod tests;
