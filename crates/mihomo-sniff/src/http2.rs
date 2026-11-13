//! Read-only HTTP/2 framing and bounded, representation-at-a-time HPACK.
//! Wire bytes remain owned by the caller for unmodified replay.
use crate::{http::authority_host, Probe, Sniff, SniffProtocol};

const PREFACE_LEN: usize = 24;
const FRAME_HEADER: usize = 9;
const MAX_FRAME: usize = 16 * 1024;
const MAX_ENCODED_STRING: usize = 8192;
const MAX_DECODED_STRING: usize = 16 * 1024;
const MAX_DECODED_TOTAL: usize = 32 * 1024;
const MAX_FIELDS: usize = 64;
const TABLE_SIZE: usize = 4096;

pub(crate) struct Http2Inspector {
    offset: usize,
    first: bool,
    stream: Option<u32>,
    frame: Option<Frame>,
    hpack: Headers,
}

struct Frame {
    kind: u8,
    flags: u8,
    start: usize,
    end: usize,
    fed: usize,
}

impl Http2Inspector {
    pub(crate) fn new() -> Self {
        Self {
            offset: PREFACE_LEN,
            first: true,
            stream: None,
            frame: None,
            hpack: Headers::new(),
        }
    }

    pub(crate) fn inspect(&mut self, prefix: &[u8]) -> Probe {
        loop {
            if self.frame.is_none() {
                let Some(header) = prefix.get(self.offset..self.offset + FRAME_HEADER) else {
                    return Probe::NeedMore;
                };
                let length = (usize::from(header[0]) << 16)
                    | (usize::from(header[1]) << 8)
                    | usize::from(header[2]);
                let kind = header[3];
                let flags = header[4];
                let stream = u32::from_be_bytes(header[5..9].try_into().unwrap()) & 0x7fff_ffff;
                if length > MAX_FRAME
                    || (self.first && (kind != 4 || flags & 1 != 0))
                    || (kind == 4
                        && (stream != 0
                            || (flags & 1 != 0 && length != 0)
                            || (flags & 1 == 0 && length % 6 != 0)))
                    || self.stream.is_some_and(|id| kind != 9 || stream != id)
                    || (self.stream.is_none() && (kind == 9 || (kind == 1 && stream == 0)))
                {
                    return Probe::Miss;
                }
                self.first = false;
                if kind == 1 {
                    self.stream = Some(stream);
                }
                let start = self.offset + FRAME_HEADER;
                self.frame = Some(Frame {
                    kind,
                    flags,
                    start,
                    end: start + length,
                    fed: start,
                });
            }
            let frame = self.frame.as_mut().unwrap();
            if !matches!(frame.kind, 1 | 9) {
                if prefix.len() < frame.end {
                    return Probe::NeedMore;
                }
                self.offset = frame.end;
                self.frame = None;
                continue;
            }
            let mut start = frame.start;
            let mut end = frame.end;
            if frame.kind == 1 {
                if frame.flags & 8 != 0 {
                    if start == end {
                        return Probe::Miss;
                    }
                    let Some(&padding) = prefix.get(start) else {
                        return Probe::NeedMore;
                    };
                    if usize::from(padding) >= end - start {
                        return Probe::Miss;
                    }
                    start += 1;
                    end -= usize::from(padding);
                }
                if frame.flags & 0x20 != 0 {
                    if end - start < 5 {
                        return Probe::Miss;
                    }
                    start += 5;
                }
            }
            frame.fed = frame.fed.max(start);
            let available = prefix.len().min(end);
            if frame.fed < available {
                let result = self.hpack.feed(&prefix[frame.fed..available]);
                frame.fed = available;
                if result != Probe::NeedMore {
                    return result;
                }
            }
            // No hostname can arrive in the trailing padding, even if those
            // bytes have not arrived. END_HEADERS also terminates partial HPACK.
            if frame.flags & 4 != 0 && (start == end || available >= end) {
                return Probe::Miss;
            }
            if prefix.len() < frame.end {
                return Probe::NeedMore;
            }
            self.offset = frame.end;
            self.frame = None;
        }
    }
}

struct Headers {
    decoder: hpack::Decoder<'static>,
    pending: Vec<u8>,
    fields: usize,
    decoded: usize,
    // Last values in the currently available fragment, as in Go's decoder
    // callback. Never retain a large raw field or credentials.
    authority: Option<Option<String>>,
    host: Option<Option<String>>,
}

impl Headers {
    fn new() -> Self {
        Self {
            decoder: hpack::Decoder::new(),
            pending: Vec::new(),
            fields: 0,
            decoded: 0,
            authority: None,
            host: None,
        }
    }

    fn candidate(&self) -> Option<Probe> {
        self.authority.as_ref().or(self.host.as_ref()).map(|host| {
            host.as_ref().map_or(Probe::Miss, |host| {
                Probe::Found(Sniff {
                    protocol: SniffProtocol::Http,
                    host: host.clone(),
                })
            })
        })
    }

    fn feed(&mut self, input: &[u8]) -> Probe {
        // An incomplete representation is at most two 8192B strings plus
        // their small integer prefixes. Append actual bytes in bounded chunks,
        // never allocate according to an untrusted HPACK declaration.
        for chunk in input.chunks(MAX_ENCODED_STRING) {
            self.pending.extend_from_slice(chunk);
            let mut consumed = 0;
            loop {
                let end = match boundary(&self.pending[consumed..]) {
                    Boundary::More => break,
                    Boundary::Invalid => return self.candidate().unwrap_or(Probe::Miss),
                    Boundary::Resize(size, end) => {
                        if self.fields != 0 {
                            return self.candidate().unwrap_or(Probe::Miss);
                        }
                        // The old crate's wire-size-update path can panic on
                        // truncated input. Feed only a checked size to its setter.
                        self.decoder.set_max_table_size(size);
                        consumed += end;
                        continue;
                    }
                    Boundary::Field(end) => end,
                };
                if self.fields == MAX_FIELDS {
                    return self.candidate().unwrap_or(Probe::Miss);
                }
                self.fields += 1;
                let mut invalid = false;
                let mut emitted = false;
                let authority = &mut self.authority;
                let host = &mut self.host;
                let decoded = &mut self.decoded;
                let result = self.decoder.decode_with_cb(
                    &self.pending[consumed..consumed + end],
                    |name, value| {
                        emitted = true;
                        let added = name.len().saturating_add(value.len());
                        if name.len() > MAX_DECODED_STRING
                            || value.len() > MAX_DECODED_STRING
                            || added > MAX_DECODED_TOTAL.saturating_sub(*decoded)
                        {
                            invalid = true;
                            return;
                        }
                        *decoded += added;
                        let target = if name.as_ref() == b":authority" {
                            &mut *authority
                        } else if name.as_ref() == b"host" {
                            &mut *host
                        } else {
                            return;
                        };
                        *target = if value.is_empty() {
                            None
                        } else {
                            Some(
                                std::str::from_utf8(value.as_ref())
                                    .ok()
                                    .and_then(authority_host),
                            )
                        };
                    },
                );
                if invalid || result.is_err() || !emitted {
                    return self.candidate().unwrap_or(Probe::Miss);
                }
                consumed += end;
            }
            self.pending.drain(..consumed);
        }
        // Within one currently available frame fragment, authority takes
        // precedence over Host. Do not wait for a later read to improve Host.
        self.candidate().unwrap_or(Probe::NeedMore)
    }
}

enum Boundary {
    More,
    Invalid,
    Resize(usize, usize),
    Field(usize),
}

fn boundary(bytes: &[u8]) -> Boundary {
    let Some(&first) = bytes.first() else {
        return Boundary::More;
    };
    if first & 0x80 != 0 {
        return match integer(bytes, 7) {
            Ok((_, end)) => Boundary::Field(end),
            Err(more) => {
                if more {
                    Boundary::More
                } else {
                    Boundary::Invalid
                }
            }
        };
    }
    if first & 0xe0 == 0x20 {
        return match integer(bytes, 5) {
            Ok((size, end)) if size <= TABLE_SIZE => Boundary::Resize(size, end),
            Ok(_) | Err(false) => Boundary::Invalid,
            Err(true) => Boundary::More,
        };
    }
    let bits = if first & 0x40 != 0 { 6 } else { 4 };
    let result = (|| {
        let (name, mut end) = integer(bytes, bits)?;
        if name == 0 {
            end = string_end(bytes, end)?;
        }
        string_end(bytes, end)
    })();
    match result {
        Ok(end) => Boundary::Field(end),
        Err(true) => Boundary::More,
        Err(false) => Boundary::Invalid,
    }
}

// Err(true) needs more actual bytes; Err(false) is permanently invalid.
// Match the dependency's five-octet integer boundary before calling it.
fn integer(bytes: &[u8], bits: u8) -> Result<(usize, usize), bool> {
    let first = *bytes.first().ok_or(true)?;
    let mask = (1_usize << bits) - 1;
    let mut value = usize::from(first) & mask;
    if value < mask {
        return Ok((value, 1));
    }
    for index in 0..4 {
        let byte = *bytes.get(index + 1).ok_or(true)?;
        value += usize::from(byte & 127) << (index * 7);
        if byte & 128 == 0 {
            return Ok((value, index + 2));
        }
    }
    Err(false)
}

fn string_end(bytes: &[u8], offset: usize) -> Result<usize, bool> {
    let (length, prefix) = integer(bytes.get(offset..).ok_or(true)?, 7)?;
    if length > MAX_ENCODED_STRING {
        return Err(false);
    }
    let end = offset + prefix + length;
    if end > bytes.len() {
        Err(true)
    } else {
        Ok(end)
    }
}
