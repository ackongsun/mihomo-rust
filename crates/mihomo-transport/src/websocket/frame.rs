use super::invalid_data;
use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll, Wake, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tungstenite::protocol::frame::{
    coding::{CloseCode, Control, Data, OpCode},
    FrameHeader,
};

const WRITE_CHUNK: usize = 16384;
const HEADER: usize = 14;
const CONTROL_BUDGET: usize = 16;

#[derive(Default)]
pub(super) struct WriteWake(Mutex<(Option<Waker>, Option<Waker>)>);
impl WriteWake {
    pub(super) fn register(&self, reader: bool, waker: &Waker) {
        let mut pair = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let slot = if reader { &mut pair.0 } else { &mut pair.1 };
        if slot.as_ref().is_none_or(|old| !old.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }
    fn notify(&self) {
        let (reader, writer) = {
            let pair = self.0.lock().unwrap_or_else(|error| error.into_inner());
            (pair.0.clone(), pair.1.clone())
        };
        Self::notify_pair(reader, writer);
    }
    /// Release handshake waiters after publishing its terminal state. The IO
    /// may retain its aggregate waker after an upgrade, without retaining tasks.
    pub(super) fn finish(&self) {
        let (reader, writer) = {
            let mut pair = self.0.lock().unwrap_or_else(|error| error.into_inner());
            std::mem::take(&mut *pair)
        };
        Self::notify_pair(reader, writer);
    }
    fn notify_pair(reader: Option<Waker>, writer: Option<Waker>) {
        if let Some(reader) = &reader {
            reader.wake_by_ref();
        }
        if let Some(writer) = writer {
            if reader
                .as_ref()
                .is_none_or(|reader| !reader.will_wake(&writer))
            {
                writer.wake();
            }
        }
    }
}
impl Wake for WriteWake {
    fn wake(self: Arc<Self>) {
        self.notify();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.notify();
    }
}

#[derive(Default)]
struct Utf8 {
    pending: [u8; 4],
    length: usize,
}
impl Utf8 {
    fn check(&mut self, mut bytes: &[u8], end: bool) -> io::Result<()> {
        while self.length != 0 && !bytes.is_empty() {
            self.pending[self.length] = bytes[0];
            self.length += 1;
            bytes = &bytes[1..];
            match std::str::from_utf8(&self.pending[..self.length]) {
                Ok(_) => self.length = 0,
                Err(error) if error.error_len().is_none() && self.length < 4 => {}
                Err(_) => return Err(invalid_data("WebSocket text is not UTF-8")),
            }
        }
        if self.length == 0 {
            if let Err(error) = std::str::from_utf8(bytes) {
                if error.error_len().is_some() {
                    return Err(invalid_data("WebSocket text is not UTF-8"));
                }
                let tail = &bytes[error.valid_up_to()..];
                if tail.len() > 3 {
                    return Err(invalid_data("WebSocket text is not UTF-8"));
                }
                self.pending[..tail.len()].copy_from_slice(tail);
                self.length = tail.len();
            }
        }
        if end && self.length != 0 {
            return Err(invalid_data("WebSocket text ends inside UTF-8"));
        }
        Ok(())
    }
}

struct PendingControl {
    opcode: Control,
    payload: [u8; 125],
    length: usize,
}

pub(super) struct Framed<S> {
    inner: S,
    prefix: Vec<u8>,
    prefix_position: usize,
    header: [u8; HEADER],
    header_have: usize,
    header_need: usize,
    incoming: Option<FrameHeader>,
    remaining: u64,
    fragmented: Option<bool>,
    text: bool,
    utf8: Utf8,
    control: [u8; 125],
    control_have: usize,
    pending_control: Option<PendingControl>,
    write: Vec<u8>,
    write_length: usize,
    write_position: usize,
    close_sent: bool,
    peer_close: bool,
    eof: bool,
    shutdown_started: bool,
    shutdown_transport_started: bool,
    shutdown_done: bool,
    failed: bool,
    read_error: Option<io::ErrorKind>,
    write_wake: Arc<WriteWake>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Framed<S> {
    pub(super) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            prefix_position: 0,
            header: [0; HEADER],
            header_have: 0,
            header_need: 2,
            incoming: None,
            remaining: 0,
            fragmented: None,
            text: false,
            utf8: Utf8::default(),
            control: [0; 125],
            control_have: 0,
            pending_control: None,
            write: vec![0; WRITE_CHUNK + HEADER],
            write_length: 0,
            write_position: 0,
            close_sent: false,
            peer_close: false,
            eof: false,
            shutdown_started: false,
            shutdown_transport_started: false,
            shutdown_done: false,
            failed: false,
            read_error: None,
            write_wake: Arc::default(),
        }
    }

    fn poll_source(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_position < self.prefix.len() {
            let count = output
                .remaining()
                .min(self.prefix.len() - self.prefix_position);
            output.put_slice(&self.prefix[self.prefix_position..self.prefix_position + count]);
            self.prefix_position += count;
            Poll::Ready(Ok(()))
        } else {
            // TLS readers may themselves write protocol output. Preserve both
            // direction waiters even when such an internal write is Pending.
            let waker = self.io_waker(cx, true);
            Pin::new(&mut self.inner).poll_read(&mut Context::from_waker(&waker), output)
        }
    }

    fn io_waker(&self, cx: &Context<'_>, reader: bool) -> Waker {
        self.write_wake.register(reader, cx.waker());
        Waker::from(self.write_wake.clone())
    }

    fn record_io<T>(&mut self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(error)) = &result {
            self.failed = true;
            self.read_error = Some(error.kind());
        }
        result
    }

    fn poll_inner_flush(&mut self, cx: &mut Context<'_>, reader: bool) -> Poll<io::Result<()>> {
        let waker = self.io_waker(cx, reader);
        let result = Pin::new(&mut self.inner).poll_flush(&mut Context::from_waker(&waker));
        self.record_io(result)
    }

    fn poll_inner_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let waker = self.io_waker(cx, false);
        let result = Pin::new(&mut self.inner).poll_shutdown(&mut Context::from_waker(&waker));
        self.record_io(result)
    }

    fn queue(&mut self, opcode: OpCode, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0; 4];
        getrandom::fill(&mut mask)
            .map_err(|_| io::Error::other("WebSocket masking randomness is unavailable"))?;
        let header = FrameHeader {
            opcode,
            mask: Some(mask),
            ..FrameHeader::default()
        };
        let mut output = Cursor::new(&mut self.write[..HEADER]);
        header
            .format(payload.len() as u64, &mut output)
            .map_err(|_| invalid_data("WebSocket frame encoding failed"))?;
        let start = output.position() as usize;
        self.write[start..start + payload.len()].copy_from_slice(payload);
        for (index, byte) in self.write[start..start + payload.len()]
            .iter_mut()
            .enumerate()
        {
            *byte ^= mask[index % 4];
        }
        self.write_position = 0;
        self.write_length = start + payload.len();
        Ok(())
    }

    fn queue_control(&mut self, opcode: Control) {
        if self.shutdown_started || self.close_sent {
            return;
        }
        if self
            .pending_control
            .as_ref()
            .is_some_and(|pending| pending.opcode == Control::Close)
        {
            return;
        }
        let mut payload = [0; 125];
        payload[..self.control_have].copy_from_slice(&self.control[..self.control_have]);
        // RFC 6455 permits answering only the latest outstanding Ping. An
        // already-started outgoing frame is never overwritten or interleaved.
        self.pending_control = Some(PendingControl {
            opcode,
            payload,
            length: self.control_have,
        });
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>, reader: bool) -> Poll<io::Result<()>> {
        let result = self.poll_drain_inner(cx, reader);
        self.record_io(result)
    }

    fn poll_drain_inner(&mut self, cx: &mut Context<'_>, reader: bool) -> Poll<io::Result<()>> {
        let waker = self.io_waker(cx, reader);
        let mut context = Context::from_waker(&waker);
        loop {
            while self.write_position < self.write_length {
                let length = ready!(Pin::new(&mut self.inner).poll_write(
                    &mut context,
                    &self.write[self.write_position..self.write_length]
                ))?;
                if length == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.write_position += length;
            }
            self.write_position = 0;
            self.write_length = 0;
            let Some(control) = self.pending_control.take() else {
                return Poll::Ready(Ok(()));
            };
            self.queue(
                OpCode::Control(control.opcode),
                &control.payload[..control.length],
            )?;
            if control.opcode == Control::Close {
                self.close_sent = true;
            }
        }
    }

    fn poll_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            if self.header_have == self.header_need {
                if self.header_need == 2 {
                    self.header_need += match self.header[1] & 127 {
                        126 => 2,
                        127 => 8,
                        _ => 0,
                    };
                    if self.header[1] & 128 != 0 {
                        self.header_need += 4;
                    }
                }
                if self.header_have == self.header_need {
                    let mut cursor = Cursor::new(&self.header[..self.header_have]);
                    let (header, length) = FrameHeader::parse(&mut cursor)
                        .map_err(|_| invalid_data("WebSocket frame header is invalid"))?
                        .ok_or_else(|| invalid_data("WebSocket frame header is invalid"))?;
                    if header.rsv1
                        || header.rsv2
                        || header.rsv3
                        || header.mask.is_some()
                        || length > i64::MAX as u64
                        || (self.header[1] & 127 == 126 && length < 126)
                        || (self.header[1] & 127 == 127 && length < 65536)
                    {
                        return Poll::Ready(Err(invalid_data("WebSocket frame header is invalid")));
                    }
                    match header.opcode {
                        OpCode::Control(_) => {
                            if !header.is_final || length > 125 {
                                return Poll::Ready(Err(invalid_data(
                                    "WebSocket control frame is invalid",
                                )));
                            }
                        }
                        OpCode::Data(Data::Continue) => {
                            self.text = self.fragmented.ok_or_else(|| {
                                invalid_data("WebSocket continuation has no message")
                            })?;
                        }
                        OpCode::Data(opcode @ (Data::Text | Data::Binary)) => {
                            if self.fragmented.is_some() {
                                return Poll::Ready(Err(invalid_data(
                                    "WebSocket messages overlap",
                                )));
                            }
                            self.text = opcode == Data::Text;
                            self.utf8 = Utf8::default();
                            if !header.is_final {
                                self.fragmented = Some(self.text);
                            }
                        }
                        _ => return Poll::Ready(Err(invalid_data("WebSocket opcode is invalid"))),
                    }
                    self.incoming = Some(header);
                    self.remaining = length;
                    self.control_have = 0;
                    self.header_have = 0;
                    self.header_need = 2;
                    return Poll::Ready(Ok(true));
                }
            }
            let mut bytes = [0; HEADER];
            let needed = self.header_need - self.header_have;
            let mut part = ReadBuf::new(&mut bytes[..needed]);
            ready!(self.poll_source(cx, &mut part))?;
            let length = part.filled().len();
            if length == 0 {
                if self.header_have != 0 || self.fragmented.is_some() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "WebSocket frame is truncated",
                    )));
                }
                self.eof = true;
                return Poll::Ready(Ok(false));
            }
            self.header[self.header_have..self.header_have + length].copy_from_slice(part.filled());
            self.header_have += length;
        }
    }

    fn complete_frame(&mut self) -> io::Result<()> {
        let header = self.incoming.take().expect("WebSocket active frame");
        match header.opcode {
            OpCode::Data(_) => {
                if self.text {
                    self.utf8.check(&[], header.is_final)?;
                }
                if header.is_final {
                    self.fragmented = None;
                }
            }
            OpCode::Control(Control::Ping) => self.queue_control(Control::Pong),
            OpCode::Control(Control::Pong) => {}
            OpCode::Control(Control::Close) => {
                if self.control_have == 1 {
                    return Err(invalid_data("WebSocket close payload is invalid"));
                }
                if self.control_have >= 2 {
                    let code =
                        CloseCode::from(u16::from_be_bytes([self.control[0], self.control[1]]));
                    if !code.is_allowed()
                        || std::str::from_utf8(&self.control[2..self.control_have]).is_err()
                    {
                        return Err(invalid_data("WebSocket close payload is invalid"));
                    }
                }
                self.peer_close = true;
                self.queue_control(Control::Close);
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::Error::new(
                self.read_error.unwrap_or(io::ErrorKind::InvalidData),
                "WebSocket frame stream failed",
            )));
        }
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..CONTROL_BUDGET {
            if !self.shutdown_transport_started {
                if let Poll::Ready(Err(error)) = self.poll_drain(cx, true) {
                    return Poll::Ready(Err(error));
                }
            }
            if self.peer_close {
                if !self.shutdown_started {
                    ready!(self.poll_drain(cx, true))?;
                    ready!(self.poll_inner_flush(cx, true))?;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if self.incoming.is_none() && !ready!(self.poll_header(cx))? {
                return Poll::Ready(Ok(()));
            }
            let control = matches!(self.incoming.as_ref().unwrap().opcode, OpCode::Control(_));
            if self.remaining != 0 {
                if control {
                    let mut scratch = [0; 125];
                    let mut part = ReadBuf::new(&mut scratch[..self.remaining as usize]);
                    ready!(self.poll_source(cx, &mut part))?;
                    let length = part.filled().len();
                    if length == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "WebSocket control payload is truncated",
                        )));
                    }
                    self.control[self.control_have..self.control_have + length]
                        .copy_from_slice(part.filled());
                    self.control_have += length;
                    self.remaining -= length as u64;
                } else {
                    let capacity = self.remaining.min(output.remaining() as u64) as usize;
                    let mut part = ReadBuf::new(&mut output.initialize_unfilled()[..capacity]);
                    ready!(self.poll_source(cx, &mut part))?;
                    let length = part.filled().len();
                    if length == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "WebSocket data payload is truncated",
                        )));
                    }
                    self.remaining -= length as u64;
                    if self.text {
                        self.utf8.check(
                            part.filled(),
                            self.remaining == 0 && self.incoming.as_ref().unwrap().is_final,
                        )?;
                    }
                    output.advance(length);
                    if self.remaining == 0 {
                        self.complete_frame()?;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
            if self.remaining == 0 {
                self.complete_frame()?;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    pub(super) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = self.poll_read_inner(cx, output);
        if let Poll::Ready(Err(error)) = &result {
            self.failed = true;
            self.read_error = Some(error.kind());
        }
        result
    }

    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.failed || self.shutdown_started || self.peer_close {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.poll_drain(cx, false))?;
        let length = bytes.len().min(WRITE_CHUNK);
        if length != 0 {
            self.queue(OpCode::Data(Data::Binary), &bytes[..length])?;
        }
        Poll::Ready(Ok(length))
    }

    pub(super) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(invalid_data("WebSocket frame stream failed")));
        }
        if self.shutdown_transport_started {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_drain(cx, false))?;
        self.poll_inner_flush(cx, false)
    }

    pub(super) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if self.failed {
            return Poll::Ready(Err(invalid_data("WebSocket frame stream failed")));
        }
        self.shutdown_started = true;
        if !self.shutdown_transport_started {
            ready!(self.poll_drain(cx, false))?;
            ready!(self.poll_inner_flush(cx, false))?;
            self.shutdown_transport_started = true;
        }
        ready!(self.poll_inner_shutdown(cx))?;
        self.shutdown_done = true;
        Poll::Ready(Ok(()))
    }
}
