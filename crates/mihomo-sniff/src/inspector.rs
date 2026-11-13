use crate::{http::HttpInspector, tls::TlsInspector, Sniff};

/// Result of inspecting a bounded TCP prefix without consuming its wire bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Probe {
    Found(Sniff),
    /// At least one enabled protocol can still match additional bytes.
    NeedMore,
    /// Every enabled protocol rejected this prefix or its resource bound.
    Miss,
}

/// Incremental HTTP/1 and TLS ClientHello inspection, with no socket or timer.
///
/// Pass an unchanged, monotonically growing prefix of at most 64 KiB. Repeated
/// prefixes are allowed. The caller retains every byte for exact replay and
/// owns read deadlines/cancellation. Drop this inspector before routing/dialing
/// to release rustls's additional bounded handshake buffer.
pub struct Inspector {
    http: Option<HttpInspector>,
    tls: Option<TlsInspector>,
    seen: usize,
    terminal: Option<Probe>,
}

impl Inspector {
    pub fn new(http: bool, tls: bool) -> Self {
        Self {
            http: http.then(HttpInspector::new),
            tls: tls.then(TlsInspector::new),
            seen: 0,
            terminal: None,
        }
    }

    pub fn inspect(&mut self, prefix: &[u8]) -> Probe {
        if prefix.len() > 64 * 1024 || prefix.len() < self.seen {
            return self.finish(Probe::Miss);
        }
        self.seen = prefix.len();
        if let Some(result) = &self.terminal {
            return result.clone();
        }
        if let Some(tls) = &mut self.tls {
            match tls.inspect(prefix) {
                Probe::Found(sniff) => return self.finish(Probe::Found(sniff)),
                Probe::Miss => self.tls = None,
                Probe::NeedMore => {}
            }
        }
        if let Some(http) = &mut self.http {
            match http.inspect(prefix) {
                Probe::Found(sniff) => return self.finish(Probe::Found(sniff)),
                Probe::Miss => self.http = None,
                Probe::NeedMore => {}
            }
        }
        if (self.http.is_none() && self.tls.is_none()) || prefix.len() == 64 * 1024 {
            self.finish(Probe::Miss)
        } else {
            Probe::NeedMore
        }
    }

    fn finish(&mut self, result: Probe) -> Probe {
        self.http = None;
        self.tls = None;
        self.terminal = Some(result.clone());
        result
    }
}
