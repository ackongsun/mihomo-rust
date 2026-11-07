//! Bounded, borrowed XUDP/Mux frame codecs shared by the VLESS command3 wire
//! format. These functions perform no DNS, socket IO, session dispatch or task
//! management. A caller must preserve session and source/target authorization.

use super::invalid_input;
use mihomo_common::Destination;
use mihomo_protocol::{valid_endpoint_host, Parse};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const MAX_HEADER: usize = 272;
pub const MAX_XUDP_FRAME: usize = 2 + MAX_HEADER + 2 + u16::MAX as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XudpStatus {
    New,
    Keep,
    End,
    KeepAlive,
}

impl XudpStatus {
    fn byte(self) -> u8 {
        match self {
            Self::New => 1,
            Self::Keep => 2,
            Self::End => 3,
            Self::KeepAlive => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XudpHost<'a> {
    Ip(IpAddr),
    Domain(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XudpTarget<'a> {
    pub host: XudpHost<'a>,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XudpFrame<'a> {
    pub session: u16,
    pub status: XudpStatus,
    pub error: bool,
    pub target: Option<XudpTarget<'a>>,
    pub global_id: Option<[u8; 8]>,
    /// None is a control-only frame; Some([]) is a legitimate empty datagram.
    /// Neither represents stream EOF, which the IO owner handles separately.
    pub payload: Option<&'a [u8]>,
}

pub struct XudpEncode<'a> {
    pub session: u16,
    pub status: XudpStatus,
    pub error: bool,
    pub target: Option<(&'a Destination, u16)>,
    pub global_id: Option<[u8; 8]>,
    pub payload: Option<&'a [u8]>,
}

/// Encode into caller-owned initialized storage without resizing or allocating.
/// Names remain names; resolving a destination is explicitly caller-owned.
pub fn encode_xudp(frame: &XudpEncode<'_>, output: &mut [u8]) -> io::Result<usize> {
    if frame.status == XudpStatus::New && frame.target.is_none() {
        return Err(invalid_input("XUDP new frame requires a target"));
    }
    if frame.global_id.is_some() && frame.status != XudpStatus::New {
        return Err(invalid_input("XUDP global ID is only valid on a new frame"));
    }
    if frame.target.is_some() && !matches!(frame.status, XudpStatus::New | XudpStatus::Keep) {
        return Err(invalid_input("XUDP control frame cannot carry a target"));
    }
    let address_length = match frame.target {
        None => 0,
        Some((_, 0)) => return Err(invalid_input("XUDP target port is zero")),
        Some((Destination::Ip(IpAddr::V4(_)), _)) => 7,
        Some((Destination::Ip(IpAddr::V6(_)), _)) => 19,
        Some((Destination::Domain(host), _)) => {
            if host.len() > 255 || !valid_endpoint_host(host) {
                return Err(invalid_input("XUDP target name is invalid"));
            }
            4 + host.len()
        }
    };
    let header_length =
        4 + if frame.target.is_some() {
            1 + address_length
        } else {
            0
        } + if frame.global_id.is_some() { 8 } else { 0 };
    let payload_length = frame.payload.map_or(0, <[u8]>::len);
    if payload_length > u16::MAX as usize {
        return Err(invalid_input("XUDP payload exceeds its wire limit"));
    }
    let total = 2
        + header_length
        + if frame.payload.is_some() {
            2 + payload_length
        } else {
            0
        };
    if total > output.len() {
        return Err(invalid_input("XUDP output buffer is too small"));
    }
    output[..2].copy_from_slice(&(header_length as u16).to_be_bytes());
    output[2..4].copy_from_slice(&frame.session.to_be_bytes());
    output[4] = frame.status.byte();
    output[5] = u8::from(frame.payload.is_some()) | (u8::from(frame.error) << 1);
    let mut offset = 6;
    if let Some((destination, port)) = frame.target {
        output[offset] = 2; // UDP
        offset += 1;
        output[offset..offset + 2].copy_from_slice(&port.to_be_bytes());
        offset += 2;
        match destination {
            Destination::Ip(IpAddr::V4(ip)) => {
                output[offset] = 1;
                output[offset + 1..offset + 5].copy_from_slice(&ip.octets());
                offset += 5;
            }
            Destination::Ip(IpAddr::V6(ip)) => {
                output[offset] = 3;
                output[offset + 1..offset + 17].copy_from_slice(&ip.octets());
                offset += 17;
            }
            Destination::Domain(host) => {
                output[offset..offset + 2].copy_from_slice(&[2, host.len() as u8]);
                output[offset + 2..offset + 2 + host.len()].copy_from_slice(host.as_bytes());
                offset += 2 + host.len();
            }
        }
    }
    if let Some(id) = frame.global_id {
        output[offset..offset + 8].copy_from_slice(&id);
        offset += 8;
    }
    if let Some(payload) = frame.payload {
        output[offset..offset + 2].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        offset += 2;
        output[offset..offset + payload.len()].copy_from_slice(payload);
    }
    Ok(total)
}

/// Parse one frame, leaving coalesced frames untouched. Declared lengths never
/// cause an allocation. Returned names and payload borrow only this input.
pub fn parse_xudp(bytes: &[u8]) -> Parse<(XudpFrame<'_>, usize)> {
    if bytes.len() < 2 {
        return Parse::NeedMore;
    }
    let header_length = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    if !(4..=MAX_HEADER).contains(&header_length) {
        return Parse::Error;
    }
    let offset = 2 + header_length;
    if bytes.len() < offset {
        return Parse::NeedMore;
    }
    let Ok(mut frame) = parse_header(&bytes[2..offset]) else {
        return Parse::Error;
    };
    if bytes[5] & 1 == 0 {
        return Parse::Ready((frame, offset));
    }
    if bytes.len() < offset + 2 {
        return Parse::NeedMore;
    }
    let length = usize::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]));
    let end = offset + 2 + length;
    if bytes.len() < end {
        return Parse::NeedMore;
    }
    frame.payload = Some(&bytes[offset + 2..end]);
    Parse::Ready((frame, end))
}

fn parse_header(header: &[u8]) -> Result<XudpFrame<'_>, ()> {
    let status = match header[2] {
        1 => XudpStatus::New,
        2 => XudpStatus::Keep,
        3 => XudpStatus::End,
        4 => XudpStatus::KeepAlive,
        _ => return Err(()),
    };
    if header[3] & !3 != 0 {
        return Err(());
    }
    let mut frame = XudpFrame {
        session: u16::from_be_bytes([header[0], header[1]]),
        status,
        error: header[3] & 2 != 0,
        target: None,
        global_id: None,
        payload: None,
    };
    if header.len() == 4 {
        return if status == XudpStatus::New {
            Err(())
        } else {
            Ok(frame)
        };
    }
    if !matches!(status, XudpStatus::New | XudpStatus::Keep) || header[4] != 2 {
        return Err(());
    }
    let (target, consumed) = parse_address(&header[5..])?;
    frame.target = Some(target);
    let remaining = &header[5 + consumed..];
    if !remaining.is_empty() {
        if status != XudpStatus::New || remaining.len() != 8 {
            return Err(());
        }
        let mut id = [0; 8];
        id.copy_from_slice(remaining);
        frame.global_id = Some(id);
    }
    Ok(frame)
}

fn parse_address(bytes: &[u8]) -> Result<(XudpTarget<'_>, usize), ()> {
    let port = u16::from_be_bytes([*bytes.first().ok_or(())?, *bytes.get(1).ok_or(())?]);
    if port == 0 {
        return Err(());
    }
    let (host, length) = match bytes.get(2) {
        Some(1) => {
            let ip: [u8; 4] = bytes.get(3..7).ok_or(())?.try_into().map_err(|_| ())?;
            (XudpHost::Ip(Ipv4Addr::from(ip).into()), 7)
        }
        Some(3) => {
            let ip: [u8; 16] = bytes.get(3..19).ok_or(())?.try_into().map_err(|_| ())?;
            (XudpHost::Ip(Ipv6Addr::from(ip).into()), 19)
        }
        Some(2) => {
            let length = usize::from(*bytes.get(3).ok_or(())?);
            let host = std::str::from_utf8(bytes.get(4..4 + length).ok_or(())?).map_err(|_| ())?;
            if !valid_endpoint_host(host) {
                return Err(());
            }
            (XudpHost::Domain(host), 4 + length)
        }
        _ => return Err(()),
    };
    Ok((XudpTarget { host, port }, length))
}
