use std::mem::size_of;
use std::net::{IpAddr, Ipv6Addr};

use ipnet::IpNet;

use crate::{BinaryReader, Error, Limits, Result};

#[derive(Debug)]
pub(crate) struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpSet {
    pub(crate) fn from_patterns(patterns: &[String], limits: &Limits) -> Result<Self> {
        if patterns.len() > limits.rules {
            return Err(Error::Limit("too many IP rules"));
        }
        let mut text_bytes = 0usize;
        let mut v4_count = 0usize;
        for pattern in patterns {
            text_bytes = text_bytes
                .checked_add(pattern.len())
                .ok_or(Error::Limit("IP payload is too large"))?;
            if text_bytes > limits.decoded_bytes {
                return Err(Error::Limit("IP payload is too large"));
            }
            if matches!(parse_prefix(pattern)?, IpNet::V4(_)) {
                v4_count += 1;
            }
        }
        let mut set = Self::allocate(v4_count, patterns.len() - v4_count, limits)?;
        for pattern in patterns {
            match parse_prefix(pattern)? {
                IpNet::V4(net) => {
                    let start = u32::from(net.network());
                    let tail = u32::MAX
                        .checked_shr(u32::from(net.prefix_len()))
                        .unwrap_or(0);
                    set.v4.push((start, start | tail));
                }
                IpNet::V6(net) => {
                    let start = u128::from(net.network());
                    let tail = u128::MAX
                        .checked_shr(u32::from(net.prefix_len()))
                        .unwrap_or(0);
                    set.v6.push((start, start | tail));
                }
            }
        }
        set.v4.sort_unstable();
        set.v6.sort_unstable();
        merge_v4(&mut set.v4);
        merge_v6(&mut set.v6);
        Ok(set)
    }

    pub(crate) fn from_mrs(reader: &mut BinaryReader<'_>, limits: &Limits) -> Result<Self> {
        if reader.byte()? != 1 {
            return Err(Error::Invalid("unsupported MRS IP body version"));
        }
        let count = reader.len()?;
        if count == 0 {
            return Err(Error::Invalid("empty MRS IP range table"));
        }
        if count > limits.rules {
            return Err(Error::Limit("too many MRS IP ranges"));
        }
        let bytes = count
            .checked_mul(32)
            .ok_or(Error::Limit("MRS IP table is too large"))?;
        if bytes > limits.decoded_bytes {
            return Err(Error::Limit("MRS IP table is too large"));
        }
        let bytes = reader.bytes(bytes)?;
        let mut previous = None;
        let mut v4_count = 0usize;
        for pair in bytes.as_chunks::<32>().0 {
            let start = mrs_address(&pair[..16]);
            let end = mrs_address(&pair[16..]);
            if start.is_ipv4() != end.is_ipv4() || start > end {
                return Err(Error::Invalid("invalid MRS IP range"));
            }
            if previous.is_some_and(|previous| previous >= start) {
                return Err(Error::Invalid("MRS IP ranges are not ordered and disjoint"));
            }
            previous = Some(end);
            v4_count += usize::from(start.is_ipv4());
        }
        let mut set = Self::allocate(v4_count, count - v4_count, limits)?;
        for pair in bytes.as_chunks::<32>().0 {
            match (mrs_address(&pair[..16]), mrs_address(&pair[16..])) {
                (IpAddr::V4(start), IpAddr::V4(end)) => set.v4.push((start.into(), end.into())),
                (IpAddr::V6(start), IpAddr::V6(end)) => set.v6.push((start.into(), end.into())),
                _ => unreachable!("address families were validated before allocation"),
            }
        }
        merge_v4(&mut set.v4);
        merge_v6(&mut set.v6);
        Ok(set)
    }

    fn allocate(v4_count: usize, v6_count: usize, limits: &Limits) -> Result<Self> {
        let bytes = v4_count
            .checked_mul(size_of::<(u32, u32)>())
            .and_then(|bytes| {
                v6_count
                    .checked_mul(size_of::<(u128, u128)>())
                    .and_then(|other| bytes.checked_add(other))
            })
            .and_then(|bytes| bytes.checked_add(size_of::<Self>()))
            .ok_or(Error::Limit("compiled IP table is too large"))?;
        if bytes > limits.compiled_bytes {
            return Err(Error::Limit("compiled IP table is too large"));
        }
        let mut set = Self {
            v4: Vec::new(),
            v6: Vec::new(),
        };
        set.v4
            .try_reserve_exact(v4_count)
            .map_err(|_| Error::Limit("cannot allocate IP table"))?;
        set.v6
            .try_reserve_exact(v6_count)
            .map_err(|_| Error::Limit("cannot allocate IP table"))?;
        Ok(set)
    }

    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(address) => {
                let address = u32::from(address);
                let index = self.v4.partition_point(|&(start, _)| start <= address);
                index > 0 && self.v4[index - 1].1 >= address
            }
            IpAddr::V6(address) => {
                let address = u128::from(address);
                let index = self.v6.partition_point(|&(start, _)| start <= address);
                index > 0 && self.v6[index - 1].1 >= address
            }
        }
    }

    pub(crate) fn memory_bytes(&self) -> usize {
        size_of::<Self>()
            + self.v4.capacity() * size_of::<(u32, u32)>()
            + self.v6.capacity() * size_of::<(u128, u128)>()
    }
}

fn parse_prefix(pattern: &str) -> Result<IpNet> {
    pattern
        .parse()
        .map_err(|_| Error::Invalid("invalid IP provider prefix"))
}

fn mrs_address(bytes: &[u8]) -> IpAddr {
    // Both callers provide exactly one validated 16-byte wire endpoint.
    Ipv6Addr::from(<[u8; 16]>::try_from(bytes).expect("fixed-size MRS endpoint")).to_canonical()
}

fn merge_v4(ranges: &mut Vec<(u32, u32)>) {
    let mut length = 0usize;
    for index in 0..ranges.len() {
        let (start, end) = ranges[index];
        if length > 0 && start <= ranges[length - 1].1.saturating_add(1) {
            ranges[length - 1].1 = ranges[length - 1].1.max(end);
        } else {
            ranges[length] = (start, end);
            length += 1;
        }
    }
    ranges.truncate(length);
}

fn merge_v6(ranges: &mut Vec<(u128, u128)>) {
    let mut length = 0usize;
    for index in 0..ranges.len() {
        let (start, end) = ranges[index];
        if length > 0 && start <= ranges[length - 1].1.saturating_add(1) {
            ranges[length - 1].1 = ranges[length - 1].1.max(end);
        } else {
            ranges[length] = (start, end);
            length += 1;
        }
    }
    ranges.truncate(length);
}
