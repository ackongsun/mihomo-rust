use std::net::IpAddr;

/// An IP address's low-bit suffix, retaining its address family and host bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpSuffix {
    address: IpAddr,
    bits: u8,
}

impl IpSuffix {
    /// Parse an address and suffix width with Go's strict prefix syntax.
    pub fn parse(payload: &str) -> Result<Self, &'static str> {
        const INVALID: &str = "expected an IP address and valid suffix width";
        let (address, bits) = payload.rsplit_once('/').ok_or(INVALID)?;
        if bits.is_empty()
            || bits.len() > 3
            || (bits.len() > 1 && bits.starts_with('0'))
            || !bits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(INVALID);
        }
        let address: IpAddr = address.parse().map_err(|_| INVALID)?;
        let bits: u8 = bits.parse().map_err(|_| INVALID)?;
        if bits > if address.is_ipv4() { 32 } else { 128 } {
            return Err(INVALID);
        }
        Ok(Self { address, bits })
    }

    /// Compare the final bits of same-family addresses without allocation or I/O.
    pub fn contains(&self, address: IpAddr) -> bool {
        // Equal low bits become zero in XOR. trailing_zeros handles both /0
        // and a full-width suffix without a width-sized shift or special mask.
        let equal_bits = match (self.address, address) {
            (IpAddr::V4(expected), IpAddr::V4(actual)) => {
                (u32::from(expected) ^ u32::from(actual)).trailing_zeros()
            }
            (IpAddr::V6(expected), IpAddr::V6(actual)) => {
                (u128::from(expected) ^ u128::from(actual)).trailing_zeros()
            }
            _ => return false,
        };
        equal_bits >= u32::from(self.bits)
    }
}
