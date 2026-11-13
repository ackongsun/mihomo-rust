use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};

use aes::cipher::{BlockEncrypt, KeyInit};
use shadowsocks::crypto::{v2::tcp::TcpCipher, CipherKind};
use shadowsocks::relay::socks5::Address;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{now, Keys};
use crate::{invalid_data, invalid_input};

const TAG: usize = 16;
const MAX_PAYLOAD: usize = 65535;

#[derive(Clone, Copy)]
enum ReadPhase {
    Header,
    Length,
    Payload(usize),
    Buffered(usize),
    Eof,
    Failed,
}

/// One serial state machine; buffers grow only to the largest authenticated
/// frame actually seen, capped at 65,551 read / 65,569 write bytes. No tasks,
/// replay maps or library UDP cipher caches are involved.
pub(crate) struct Stream<S> {
    stream: S,
    keys: Arc<Keys>,
    request_salt: Vec<u8>,
    reader: Option<TcpCipher>,
    writer: TcpCipher,
    phase: ReadPhase,
    read_buffer: Vec<u8>,
    read_filled: usize,
    write_buffer: Vec<u8>,
    write_position: usize,
    write_failed: bool,
    write_waiter: Option<Waker>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Stream<S> {
    pub(crate) async fn connect(stream: S, keys: Arc<Keys>, target: &Address) -> io::Result<Self> {
        let mut salt = vec![0; keys.method.salt_len()];
        entropy(&mut salt)?;
        let mut writer = TcpCipher::new(keys.method, keys.user_key(), &salt);
        let mut packet = salt.clone();
        for pair in keys.keys.windows(2) {
            let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 identity subkey");
            hasher.update(&pair[0]);
            hasher.update(&salt);
            let mut subkey = [0; 32];
            hasher
                .finalize_xof()
                .fill(&mut subkey[..keys.method.key_len()]);
            let hash = blake3::hash(&pair[1]);
            let mut block = aes::Block::clone_from_slice(&hash.as_bytes()[..16]);
            match keys.method {
                CipherKind::AEAD2022_BLAKE3_AES_128_GCM => {
                    aes::Aes128::new_from_slice(&subkey[..16])
                        .expect("validated AES key")
                        .encrypt_block(&mut block)
                }
                CipherKind::AEAD2022_BLAKE3_AES_256_GCM => aes::Aes256::new_from_slice(&subkey)
                    .expect("validated AES key")
                    .encrypt_block(&mut block),
                _ => return Err(invalid_input("Shadowsocks 2022 identity method is invalid")),
            }
            packet.extend_from_slice(&block);
        }
        let mut random = [0; 2];
        entropy(&mut random)?;
        let padding = usize::from(u16::from_be_bytes(random)) % 900 + 1;
        let mut body = Vec::with_capacity(target.serialized_len() + 2 + padding + TAG);
        target.write_to_buf(&mut body);
        body.extend_from_slice(&(padding as u16).to_be_bytes());
        let padding_start = body.len();
        body.resize(padding_start + padding, 0);
        entropy(&mut body[padding_start..])?;
        let mut header = Vec::with_capacity(27);
        header.push(0);
        header.extend_from_slice(&now()?.to_be_bytes());
        header.extend_from_slice(&(body.len() as u16).to_be_bytes());
        header.resize(header.len() + TAG, 0);
        writer.encrypt_packet(&mut header);
        body.resize(body.len() + TAG, 0);
        writer.encrypt_packet(&mut body);
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&body);
        let mut result = Self {
            stream,
            keys,
            request_salt: salt,
            reader: None,
            writer,
            phase: ReadPhase::Header,
            read_buffer: Vec::new(),
            read_filled: 0,
            write_buffer: packet,
            write_position: 0,
            write_failed: false,
            write_waiter: None,
        };
        poll_fn(|cx| result.poll_drain(cx)).await?;
        Ok(result)
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_failed {
            self.wake_writer();
            return Poll::Ready(Err(invalid_data("Shadowsocks 2022 writer has failed")));
        }
        while self.write_position < self.write_buffer.len() {
            match ready!(Pin::new(&mut self.stream)
                .poll_write(cx, &self.write_buffer[self.write_position..]))
            {
                Ok(0) => {
                    self.write_failed = true;
                    self.wake_writer();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Shadowsocks 2022 write made no progress",
                    )));
                }
                Ok(count) => self.write_position += count,
                Err(error) => {
                    self.write_failed = true;
                    self.wake_writer();
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.write_buffer.clear();
        self.write_position = 0;
        self.wake_writer();
        Poll::Ready(Ok(()))
    }

    fn poll_drain_writer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_drain(cx);
        if result.is_pending() {
            // A reader may replace the transport's write waker while helping
            // drain this buffer. Preserve the separate waiting writer too.
            self.write_waiter = Some(cx.waker().clone());
        }
        result
    }

    fn wake_writer(&mut self) {
        if let Some(waker) = self.write_waiter.take() {
            waker.wake();
        }
    }

    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        length: usize,
        allow_eof: bool,
    ) -> Poll<io::Result<bool>> {
        if length > self.read_buffer.capacity() {
            self.read_buffer
                .reserve_exact(length - self.read_buffer.len());
        }
        self.read_buffer.resize(length, 0);
        while self.read_filled < length {
            let mut output = ReadBuf::new(&mut self.read_buffer[self.read_filled..]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut output))?;
            let count = output.filled().len();
            if count == 0 {
                if allow_eof && self.read_filled == 0 {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Shadowsocks 2022 frame was truncated",
                )));
            }
            self.read_filled += count;
        }
        self.read_filled = 0;
        Poll::Ready(Ok(true))
    }

    fn poll_plain(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.phase {
                ReadPhase::Header => {
                    let salt_len = self.keys.method.salt_len();
                    if !ready!(self.poll_fill(cx, 2 * salt_len + 27, true))? {
                        self.phase = ReadPhase::Eof;
                        continue;
                    }
                    let (salt, header) = self.read_buffer.split_at_mut(salt_len);
                    let mut cipher = TcpCipher::new(self.keys.method, self.keys.user_key(), salt);
                    if !cipher.decrypt_packet(header) {
                        return Poll::Ready(Err(invalid_data(
                            "Shadowsocks 2022 response authentication failed",
                        )));
                    }
                    let timestamp =
                        u64::from_be_bytes(header[1..9].try_into().expect("fixed response time"));
                    if header[0] != 1
                        || now()?.abs_diff(timestamp) > 30
                        || header[9..9 + salt_len] != self.request_salt
                    {
                        return Poll::Ready(Err(invalid_data(
                            "Shadowsocks 2022 response header is invalid",
                        )));
                    }
                    let length = u16::from_be_bytes(
                        header[9 + salt_len..11 + salt_len]
                            .try_into()
                            .expect("fixed response length"),
                    ) as usize;
                    self.reader = Some(cipher);
                    self.phase = ReadPhase::Payload(length);
                }
                ReadPhase::Length => {
                    if !ready!(self.poll_fill(cx, 2 + TAG, true))? {
                        self.phase = ReadPhase::Eof;
                        continue;
                    }
                    if !self
                        .reader
                        .as_mut()
                        .expect("authenticated reader")
                        .decrypt_packet(&mut self.read_buffer)
                    {
                        return Poll::Ready(Err(invalid_data(
                            "Shadowsocks 2022 length authentication failed",
                        )));
                    }
                    let length = u16::from_be_bytes(
                        self.read_buffer[..2]
                            .try_into()
                            .expect("fixed record length"),
                    ) as usize;
                    self.phase = ReadPhase::Payload(length);
                }
                ReadPhase::Payload(length) => {
                    ready!(self.poll_fill(cx, length + TAG, false))?;
                    if !self
                        .reader
                        .as_mut()
                        .expect("authenticated reader")
                        .decrypt_packet(&mut self.read_buffer)
                    {
                        return Poll::Ready(Err(invalid_data(
                            "Shadowsocks 2022 payload authentication failed",
                        )));
                    }
                    self.read_buffer.truncate(length);
                    self.phase = ReadPhase::Buffered(0);
                }
                ReadPhase::Buffered(position) => {
                    let length = output.remaining().min(self.read_buffer.len() - position);
                    if length != 0 {
                        output.put_slice(&self.read_buffer[position..position + length]);
                        self.phase = ReadPhase::Buffered(position + length);
                        return Poll::Ready(Ok(()));
                    }
                    self.phase = ReadPhase::Length;
                }
                ReadPhase::Eof => return Poll::Ready(Ok(())),
                ReadPhase::Failed => {
                    return Poll::Ready(Err(invalid_data("Shadowsocks 2022 reader has failed")))
                }
            }
        }
    }
}

fn entropy(output: &mut [u8]) -> io::Result<()> {
    getrandom::fill(output).map_err(|_| io::Error::other("Shadowsocks 2022 entropy is unavailable"))
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        // A blocked upload must not prevent the peer from making progress
        // on its response. Explicit flush/shutdown still drain strictly.
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            this.phase = ReadPhase::Failed;
            return Poll::Ready(Err(error));
        }
        let result = this.poll_plain(cx, output);
        if matches!(result, Poll::Ready(Err(_))) {
            this.phase = ReadPhase::Failed;
            this.write_failed = true;
            this.wake_writer();
        }
        result
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain_writer(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let length = input.len().min(MAX_PAYLOAD);
        this.write_buffer.reserve_exact(length + 2 + 2 * TAG);
        this.write_buffer
            .extend_from_slice(&(length as u16).to_be_bytes());
        this.write_buffer.resize(2 + TAG, 0);
        this.writer.encrypt_packet(&mut this.write_buffer);
        this.write_buffer.extend_from_slice(&input[..length]);
        this.write_buffer.resize(2 + TAG + length + TAG, 0);
        this.writer
            .encrypt_packet(&mut this.write_buffer[2 + TAG..]);
        // Ownership of the copied plaintext transfers immediately. A canceled
        // subsequent flush/read retains the exact encrypted pending suffix.
        match this.poll_drain(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(length)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_writer(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_writer(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "tcp_tests.rs"]
mod tcp_tests;
