use crate::xudp::{
    encode_xudp, parse_xudp, XudpEncode, XudpHost, XudpStatus, MAX_HEADER, MAX_XUDP_FRAME,
};
use crate::{invalid_data, invalid_input, truncated};
use mihomo_common::Destination;
use mihomo_protocol::Parse;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const CONTROL_BUDGET: usize = 16;

/// One client-owned XUDP/Mux session (session ID zero), supporting multiple IP
/// destinations. DNS and peer authorization belong to the caller. There are
/// exactly two fixed-size heap buffers, no queues, tasks or per-packet storage.
///
/// Receive framing progress lives here, not in its future: cancelling recv in
/// select and calling it again cannot discard a partial header or payload.
pub struct VlessDatagram<S> {
    inner: S,
    read_buffer: Vec<u8>,
    read_have: usize,
    read_want: usize,
    write_buffer: Vec<u8>,
    write_length: usize,
    write_offset: usize,
    first_sent: bool,
    default_source: Option<SocketAddr>,
    eof: bool,
    failed: bool,
}

impl<S> fmt::Debug for VlessDatagram<S> {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.debug_struct("VlessDatagram").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessDatagram<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            read_buffer: vec![0; MAX_XUDP_FRAME],
            read_have: 0,
            read_want: 2,
            write_buffer: vec![0; MAX_XUDP_FRAME],
            write_length: 0,
            write_offset: 0,
            first_sent: false,
            default_source: None,
            eof: false,
            failed: false,
        }
    }

    /// Send to an already-resolved IP target. A cancelled send retains its
    /// owned pending frame; a later send finishes that frame before accepting
    /// another. Cancellation does not promise the old datagram was unsent.
    pub async fn send(&mut self, target: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if self.failed || self.eof {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XUDP session is closed",
            ));
        }
        if target.port() == 0 || payload.len() > u16::MAX as usize {
            return Err(invalid_input("XUDP target or payload is invalid"));
        }
        poll_fn(|cx| self.poll_flush_send(cx)).await?;
        let destination = Destination::Ip(target.ip());
        self.write_length = encode_xudp(
            &XudpEncode {
                session: 0,
                status: if self.first_sent {
                    XudpStatus::Keep
                } else {
                    XudpStatus::New
                },
                error: false,
                target: Some((&destination, target.port())),
                global_id: None,
                payload: Some(payload),
            },
            &mut self.write_buffer,
        )?;
        self.write_offset = 0;
        self.first_sent = true;
        self.default_source.get_or_insert(target);
        poll_fn(|cx| self.poll_flush_send(cx)).await
    }

    /// Receive one complete IP-source datagram. None is orderly EOF; a zero
    /// length inside Some is an empty UDP datagram. A short output returns
    /// InvalidInput and retains the complete frame for a larger retry buffer.
    pub async fn recv(&mut self, output: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        poll_fn(|cx| self.poll_recv(cx, output)).await
    }

    fn poll_flush_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed || self.eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XUDP session is closed",
            )));
        }
        if self.write_length == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.write_offset < self.write_length {
            match ready!(Pin::new(&mut self.inner)
                .poll_write(cx, &self.write_buffer[self.write_offset..self.write_length]))
            {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "XUDP frame could not be written",
                    )));
                }
                Ok(length) => self.write_offset += length,
                Err(error) => {
                    self.failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        if let Err(error) = ready!(Pin::new(&mut self.inner).poll_flush(cx)) {
            self.failed = true;
            return Poll::Ready(Err(error));
        }
        self.write_length = 0;
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut [u8],
    ) -> Poll<io::Result<Option<(usize, SocketAddr)>>> {
        let result = self.poll_recv_inner(cx, output);
        // A caller buffer sizing error is recoverable without losing a frame.
        if let Poll::Ready(Err(error)) = &result {
            if error.kind() != io::ErrorKind::InvalidInput {
                self.failed = true;
            }
        }
        result
    }

    fn poll_recv_inner(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut [u8],
    ) -> Poll<io::Result<Option<(usize, SocketAddr)>>> {
        if self.failed {
            return Poll::Ready(Err(invalid_data("XUDP session failed")));
        }
        if self.eof {
            return Poll::Ready(Ok(None));
        }
        for _ in 0..CONTROL_BUDGET {
            loop {
                while self.read_have < self.read_want {
                    let mut part =
                        ReadBuf::new(&mut self.read_buffer[self.read_have..self.read_want]);
                    if let Err(error) = ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part)) {
                        self.failed = true;
                        return Poll::Ready(Err(error));
                    }
                    let length = part.filled().len();
                    if length == 0 {
                        if self.read_have == 0 {
                            self.eof = true;
                            return Poll::Ready(Ok(None));
                        }
                        return Poll::Ready(Err(truncated("XUDP frame is truncated")));
                    }
                    self.read_have += length;
                }
                if self.read_have == 2 {
                    let length = usize::from(u16::from_be_bytes([
                        self.read_buffer[0],
                        self.read_buffer[1],
                    ]));
                    if !(4..=MAX_HEADER).contains(&length) {
                        return Poll::Ready(Err(invalid_data("XUDP header length is invalid")));
                    }
                    self.read_want = 2 + length;
                    continue;
                }
                match parse_xudp(&self.read_buffer[..self.read_have]) {
                    Parse::Error => {
                        return Poll::Ready(Err(invalid_data("XUDP header is invalid")));
                    }
                    Parse::NeedMore => {
                        let header_end = 2 + usize::from(u16::from_be_bytes([
                            self.read_buffer[0],
                            self.read_buffer[1],
                        ]));
                        self.read_want = if self.read_have < header_end + 2 {
                            header_end + 2
                        } else {
                            let payload = usize::from(u16::from_be_bytes([
                                self.read_buffer[header_end],
                                self.read_buffer[header_end + 1],
                            ]));
                            header_end + 2 + payload
                        };
                    }
                    Parse::Ready((frame, _)) => {
                        if frame.session != 0 || frame.status == XudpStatus::New {
                            return Poll::Ready(Err(invalid_data(
                                "XUDP response session is invalid",
                            )));
                        }
                        if frame.error {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "XUDP remote session failed",
                            )));
                        }
                        if frame.status == XudpStatus::End {
                            if frame.payload.is_some() {
                                return Poll::Ready(Err(invalid_data(
                                    "XUDP end frame contains data",
                                )));
                            }
                            self.eof = true;
                            return Poll::Ready(Ok(None));
                        }
                        if frame.status == XudpStatus::KeepAlive {
                            if frame.payload.is_some() {
                                return Poll::Ready(Err(invalid_data(
                                    "XUDP keepalive contains data",
                                )));
                            }
                        } else if let Some(payload) = frame.payload {
                            let source = match frame.target {
                                Some(target) => match target.host {
                                    XudpHost::Ip(ip) => SocketAddr::new(ip, target.port),
                                    XudpHost::Domain(_) => {
                                        return Poll::Ready(Err(invalid_data(
                                            "XUDP response source must be an IP",
                                        )));
                                    }
                                },
                                None => match self.default_source {
                                    Some(source) => source,
                                    None => {
                                        return Poll::Ready(Err(invalid_data(
                                            "XUDP response source is missing",
                                        )));
                                    }
                                },
                            };
                            if payload.len() > output.len() {
                                return Poll::Ready(Err(invalid_input(
                                    "XUDP receive buffer is too small",
                                )));
                            }
                            let length = payload.len();
                            output[..length].copy_from_slice(payload);
                            self.read_have = 0;
                            self.read_want = 2;
                            return Poll::Ready(Ok(Some((length, source))));
                        }
                        self.read_have = 0;
                        self.read_want = 2;
                        break;
                    }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[cfg(test)]
#[path = "datagram_tests.rs"]
mod tests;
