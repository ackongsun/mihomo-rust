//! Bounded rule-provider content decoding and immutable matching data.
//!
//! This crate performs no filesystem or network I/O. Its classical rules retain
//! their order so the resource-owning runtime can preserve lazy DNS evaluation.
use std::io::{self, Read};
use std::mem::size_of;

use mihomo_common::{FlowMetadata, Network};
use mihomo_rules::Rule;

mod domain;
mod ip;
mod registry;
mod text;

pub use registry::{
    Catalog, PreparedUpdate, RegistryLimits, RegistryReader, RegistryWriter, Version,
};

#[cfg(test)]
mod content_tests;
#[cfg(test)]
mod domain_tests;
#[cfg(test)]
mod mrs_tests;
#[cfg(test)]
mod registry_tests;

pub type Result<T> = std::result::Result<T, Error>;

const MAX_ENTRY_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Behavior {
    Domain,
    IpCidr,
    Classical,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Format {
    Yaml,
    Text,
    Mrs,
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Error {
    #[error("invalid rule-provider content: {0}")]
    Invalid(&'static str),
    #[error("unsupported rule-provider content: {0}")]
    Unsupported(&'static str),
    #[error("rule-provider budget exceeded: {0}")]
    Limit(&'static str),
    #[error("invalid rule-provider compressed stream")]
    Decode,
}

/// Independent input, decompression, compiled-storage and entry budgets.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub source_bytes: usize,
    pub decoded_bytes: usize,
    pub compiled_bytes: usize,
    pub rules: usize,
    pub window_log: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            source_bytes: 4 * 1024 * 1024,
            decoded_bytes: 16 * 1024 * 1024,
            compiled_bytes: 16 * 1024 * 1024,
            rules: 262_144,
            window_log: 23,
        }
    }
}

impl Limits {
    pub fn validate(&self) -> Result<()> {
        let ceiling = Self::default();
        if self.source_bytes == 0
            || self.source_bytes > ceiling.source_bytes
            || self.decoded_bytes == 0
            || self.decoded_bytes > ceiling.decoded_bytes
            || self.compiled_bytes == 0
            || self.compiled_bytes > ceiling.compiled_bytes
            || self.rules == 0
            || self.rules > ceiling.rules
            || !(10..=ceiling.window_log).contains(&self.window_log)
        {
            return Err(Error::Limit("invalid decoder limits"));
        }
        Ok(())
    }
}

enum Content {
    Domain(domain::DomainSet),
    IpCidr(ip::IpSet),
    Classical(Vec<Rule>),
}

pub struct ProviderData {
    content: Content,
    count: usize,
    memory_bytes: usize,
}

impl std::fmt::Debug for ProviderData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderData")
            .field("behavior", &self.behavior())
            .field("rule_count", &self.count)
            .field("memory_bytes", &self.memory_bytes)
            .finish_non_exhaustive()
    }
}

impl ProviderData {
    pub fn behavior(&self) -> Behavior {
        match self.content {
            Content::Domain(_) => Behavior::Domain,
            Content::IpCidr(_) => Behavior::IpCidr,
            Content::Classical(_) => Behavior::Classical,
        }
    }

    /// Original input count, which can exceed deduplicated trie/range entries.
    pub fn rule_count(&self) -> usize {
        self.count
    }
    pub fn memory_bytes(&self) -> usize {
        self.memory_bytes
    }

    pub fn classical_rules(&self) -> Option<&[Rule]> {
        match &self.content {
            Content::Classical(rules) => Some(rules),
            _ => None,
        }
    }

    pub fn needs_resolution(&self) -> bool {
        match &self.content {
            Content::IpCidr(_) => true,
            Content::Classical(rules) => rules.iter().any(Rule::needs_resolution),
            Content::Domain(_) => false,
        }
    }

    pub fn needs_process(&self) -> bool {
        self.classical_rules().is_some_and(|rules| {
            rules
                .iter()
                .any(|rule| matches!(rule, Rule::ProcessName { .. }))
        })
    }

    pub fn needs_geoip(&self) -> bool {
        self.classical_rules()
            .is_some_and(|rules| rules.iter().any(Rule::needs_geoip))
    }

    /// Pure matching using only caller-owned metadata and an already resolved
    /// IP. As with RuleSet::resolve, this function does not request DNS. A runtime
    /// that performs lazy DNS must walk classical_rules() in their original order.
    pub fn matches_with_geoip(
        &self,
        flow: &FlowMetadata,
        resolved_ip: Option<std::net::IpAddr>,
        mut lookup: impl FnMut(std::net::IpAddr, &str) -> io::Result<bool>,
    ) -> io::Result<bool> {
        match &self.content {
            Content::Domain(set) => Ok(flow.routing_host().is_some_and(|host| set.contains(host))),
            Content::IpCidr(set) => Ok(flow
                .destination
                .as_ip()
                .or(resolved_ip)
                .is_some_and(|address| set.contains(address))),
            Content::Classical(rules) => {
                for rule in rules {
                    if rule.matches_with_geoip(flow, resolved_ip, &mut lookup)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }

    pub fn matches(&self, flow: &FlowMetadata, resolved_ip: Option<std::net::IpAddr>) -> bool {
        // A missing GeoIP owner must not synthesize database matches.
        self.matches_with_geoip(flow, resolved_ip, |_, _| Ok(false))
            .unwrap_or(false)
    }
}

pub fn compile(
    behavior: Behavior,
    format: Format,
    input: &[u8],
    limits: &Limits,
) -> Result<ProviderData> {
    limits.validate()?;
    if input.len() > limits.source_bytes {
        return Err(Error::Limit("source bytes"));
    }
    if format != Format::Mrs {
        let payload = text::parse_payload(format, input, limits)?;
        return compile_inline(behavior, &payload, limits);
    }
    if behavior == Behavior::Classical {
        return Err(Error::Unsupported("classical MRS"));
    }
    let decoded = decompress(input, limits)?;
    let mut reader = BinaryReader::new(&decoded);
    if reader.bytes(4)? != b"MRS\x01" {
        return Err(Error::Invalid("MRS magic/version"));
    }
    let expected = if behavior == Behavior::Domain { 0 } else { 1 };
    if reader.byte()? != expected {
        return Err(Error::Invalid("MRS behavior"));
    }
    let count = reader.len()?;
    if count > limits.rules {
        return Err(Error::Limit("rule count"));
    }
    let extra = reader.len()?;
    reader.bytes(extra)?;
    let (content, memory_bytes) = match behavior {
        Behavior::Domain => {
            let set = domain::DomainSet::from_mrs(&mut reader, limits)?;
            let bytes = set.memory_bytes();
            (Content::Domain(set), bytes)
        }
        Behavior::IpCidr => {
            let set = ip::IpSet::from_mrs(&mut reader, limits)?;
            let bytes = set.memory_bytes();
            (Content::IpCidr(set), bytes)
        }
        Behavior::Classical => unreachable!(),
    };
    if reader.remaining() != 0 {
        return Err(Error::Invalid("trailing MRS content"));
    }
    if memory_bytes > limits.compiled_bytes {
        return Err(Error::Limit("compiled bytes"));
    }
    Ok(ProviderData {
        content,
        count,
        memory_bytes,
    })
}

pub fn compile_inline(
    behavior: Behavior,
    payload: &[String],
    limits: &Limits,
) -> Result<ProviderData> {
    limits.validate()?;
    if payload.len() > limits.rules {
        return Err(Error::Limit("rule count"));
    }
    let bytes = payload.iter().try_fold(0_usize, |sum, line| {
        if line.len() > MAX_ENTRY_BYTES {
            return Err(Error::Limit("provider entry exceeds the byte limit"));
        }
        sum.checked_add(line.len())
            .ok_or(Error::Limit("source bytes"))
    })?;
    if bytes > limits.source_bytes {
        return Err(Error::Limit("source bytes"));
    }
    if bytes > limits.decoded_bytes {
        return Err(Error::Limit("decoded bytes"));
    }
    let (content, memory_bytes) = match behavior {
        Behavior::Domain => {
            let set = domain::DomainSet::from_patterns(payload, limits)?;
            let bytes = set.memory_bytes();
            (Content::Domain(set), bytes)
        }
        Behavior::IpCidr => {
            let set = ip::IpSet::from_patterns(payload, limits)?;
            let bytes = set.memory_bytes();
            (Content::IpCidr(set), bytes)
        }
        Behavior::Classical => {
            let rules = text::compile_classical(payload, limits)?;
            let spare = (rules.capacity() - rules.len())
                .checked_mul(size_of::<Rule>())
                .ok_or(Error::Limit("compiled bytes"))?;
            let bytes = classical_memory(&rules)?
                .checked_add(spare)
                .ok_or(Error::Limit("compiled bytes"))?;
            (Content::Classical(rules), bytes)
        }
    };
    if memory_bytes > limits.compiled_bytes {
        return Err(Error::Limit("compiled bytes"));
    }
    Ok(ProviderData {
        content,
        count: payload.len(),
        memory_bytes,
    })
}

pub(crate) fn classical_memory(rules: &[Rule]) -> Result<usize> {
    let base = rules
        .len()
        .checked_mul(size_of::<Rule>())
        .ok_or(Error::Limit("compiled bytes"))?;
    rules.iter().try_fold(base, |sum, rule| {
        let dynamic = match rule {
            Rule::RuleSet {
                provider, target, ..
            } => provider.capacity().checked_add(target.capacity()),
            Rule::Domain { host, target } => host.capacity().checked_add(target.capacity()),
            Rule::DomainSuffix { suffix, target } => {
                suffix.capacity().checked_add(target.capacity())
            }
            Rule::DomainKeyword { keyword, target } => {
                keyword.capacity().checked_add(target.capacity())
            }
            Rule::ProcessName { name, target } => name.capacity().checked_add(target.capacity()),
            Rule::Port {
                payload, target, ..
            } => payload
                .capacity()
                .checked_add(target.capacity())
                .and_then(|n| n.checked_add(28 * size_of::<(u16, u16)>())),
            Rule::IpSuffix {
                payload, target, ..
            } => payload.capacity().checked_add(target.capacity()),
            Rule::GeoIp {
                country, target, ..
            } => country.capacity().checked_add(target.capacity()),
            Rule::GeoSite { category, target } => {
                category.capacity().checked_add(target.capacity())
            }
            Rule::Network {
                target,
                network: Network::Tcp | Network::Udp,
            }
            | Rule::Match { target }
            | Rule::IpCidr { target, .. }
            | Rule::SrcIpCidr { target, .. } => Some(target.capacity()),
        }
        .ok_or(Error::Limit("compiled bytes"))?;
        sum.checked_add(dynamic)
            .ok_or(Error::Limit("compiled bytes"))
    })
}

fn decompress(input: &[u8], limits: &Limits) -> Result<Vec<u8>> {
    let mut decoder = zstd::stream::read::Decoder::with_buffer(input).map_err(|_| Error::Decode)?;
    decoder
        .window_log_max(limits.window_log)
        .map_err(|_| Error::Decode)?;
    let mut decoded = Vec::new();
    let mut block = [0; 8192];
    loop {
        let read = decoder.read(&mut block).map_err(|_| Error::Decode)?;
        if read == 0 {
            break;
        }
        let length = decoded
            .len()
            .checked_add(read)
            .ok_or(Error::Limit("decoded bytes"))?;
        if length > limits.decoded_bytes {
            return Err(Error::Limit("decoded bytes"));
        }
        if length > decoded.capacity() {
            let capacity = (decoded.capacity().saturating_mul(2))
                .max(8192)
                .max(length)
                .min(limits.decoded_bytes);
            decoded
                .try_reserve_exact(capacity - decoded.len())
                .map_err(|_| Error::Limit("decoded allocation"))?;
        }
        decoded.extend_from_slice(&block[..read]);
    }
    Ok(decoded)
}

pub(crate) struct BinaryReader<'a> {
    input: &'a [u8],
    offset: usize,
}
impl<'a> BinaryReader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }
    pub(crate) fn bytes(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(Error::Invalid("binary length"))?;
        let slice = self
            .input
            .get(self.offset..end)
            .ok_or(Error::Invalid("truncated binary content"))?;
        self.offset = end;
        Ok(slice)
    }
    pub(crate) fn byte(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    pub(crate) fn len(&mut self) -> Result<usize> {
        let value = i64::from_be_bytes(self.bytes(8)?.try_into().expect("eight-byte slice"));
        usize::try_from(value).map_err(|_| Error::Invalid("negative or overflowing binary length"))
    }
    pub(crate) fn remaining(&self) -> usize {
        self.input.len() - self.offset
    }
}
