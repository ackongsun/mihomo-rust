/// A compiled union of at most 28 inclusive port ranges. Ranges are never
/// expanded into individual ports, including the complete 0..=65535 space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRanges(Vec<(u16, u16)>);

impl PortRanges {
    pub(crate) fn parse(payload: &str) -> Result<Self, &'static str> {
        let payload = payload.trim();
        let count = payload.split('/').count();
        if payload.is_empty() || payload == "*" || count > 28 {
            return Err("expected 1..28 port values or ranges separated by /");
        }
        let mut ranges = Vec::with_capacity(count);
        for fragment in payload.split('/') {
            if fragment.is_empty() {
                continue;
            }
            let fragment = fragment.trim();
            // This follows Go's range helper: an interior whitespace fragment
            // is zero, while exactly empty fragments above are skipped.
            let (start, end) = if fragment.is_empty() {
                (0, 0)
            } else {
                let mut endpoints = fragment.split('-');
                let start = endpoint(endpoints.next().expect("split always yields one part"))?;
                let end = match endpoints.next() {
                    Some(end) => endpoint(end)?,
                    None => start,
                };
                if endpoints.next().is_some() {
                    return Err("expected a port or one inclusive port range");
                }
                (start.min(end), start.max(end))
            };
            ranges.push((start, end));
        }
        if ranges.is_empty() {
            return Err("expected at least one port value or range");
        }
        Ok(Self(ranges))
    }

    /// Check a normalized port without parsing, allocation or I/O.
    pub fn contains(&self, port: u16) -> bool {
        self.0
            .iter()
            .any(|&(start, end)| start <= port && port <= end)
    }
}

fn endpoint(value: &str) -> Result<u16, &'static str> {
    let value = value.trim_matches(['[', ']', ' ']);
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("expected decimal port values in 0..=65535");
    }
    // Go casts a parsed uint64 to uint16. Reject overflow instead of silently
    // routing a malformed port expression to an unrelated wrapped port.
    value
        .parse()
        .map_err(|_| "expected decimal port values in 0..=65535")
}

/// The trusted flow facet selected by a port rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    Source,
    Destination,
    Inbound,
}
