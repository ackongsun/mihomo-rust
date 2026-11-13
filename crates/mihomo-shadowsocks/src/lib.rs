//! Classic and SS2022 Shadowsocks transports. DNS, sockets, deadlines and
//! task ownership stay with the caller; no plugin or extra runtime is enabled.

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use mihomo_common::Destination;
use mihomo_protocol::{
    encode_socks5_connect_request, encode_socks5_udp_header, parse_socks_address,
    socks_address_to_destination, valid_endpoint_host, Parse, ATYP_DOMAIN,
};
use shadowsocks::config::{ReplayAttackPolicy, ServerType};
use shadowsocks::context::Context as CryptoContext;
use shadowsocks::crypto::{v1::Cipher, CipherKind};
use shadowsocks::relay::socks5::Address;
use shadowsocks::{ProxyClientStream, ServerAddr, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

mod ss2022;
pub use ss2022::udp::SsUdpSession;

const MAX_UDP_WIRE: usize = 65507;
const MAX_UDP_BUFFER: usize = 65536;

/// Validated method and master key. Its Debug never exposes the password,
/// derived key, server name or upstream library configuration.
#[derive(Clone)]
pub struct SsConfig {
    inner: ServerConfig,
    pub(crate) aead2022: Option<Arc<ss2022::Keys>>,
}

impl fmt::Debug for SsConfig {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SsConfig")
            .field("cipher", &self.inner.method().to_string())
            .finish_non_exhaustive()
    }
}

impl SsConfig {
    pub fn new(server: &Destination, port: u16, cipher: &str, password: &str) -> io::Result<Self> {
        let method = match cipher {
            "aes-128-gcm" => CipherKind::AES_128_GCM,
            "aes-256-gcm" => CipherKind::AES_256_GCM,
            "chacha20-ietf-poly1305" => CipherKind::CHACHA20_POLY1305,
            "2022-blake3-aes-128-gcm" => CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            "2022-blake3-aes-256-gcm" => CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            "2022-blake3-chacha20-poly1305" => CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Shadowsocks cipher is not supported",
                ));
            }
        };
        if port == 0 {
            return Err(invalid_input("Shadowsocks server port is zero"));
        }
        if password.is_empty() {
            return Err(invalid_input("Shadowsocks password is missing"));
        }
        let address = match server {
            Destination::Ip(ip) => ServerAddr::SocketAddr(SocketAddr::new(*ip, port)),
            Destination::Domain(host) if valid_endpoint_host(host) => {
                ServerAddr::DomainName(host.clone(), port)
            }
            Destination::Domain(_) => {
                return Err(invalid_input("Shadowsocks server name is invalid"));
            }
        };
        let aead2022 = ss2022::Keys::parse(cipher, password)?.map(Arc::new);
        let canonical = aead2022.as_ref().map(|keys| keys.password());
        let inner = ServerConfig::new(address, canonical.as_deref().unwrap_or(password), method)
            .map_err(|_| invalid_input("Shadowsocks configuration is invalid"))?;
        Ok(Self { inner, aead2022 })
    }
}

/// Shared, bounded client replay filter. All clones share the same Local
/// context: two 5,000-entry Bloom filters, roughly 90 KiB total. There is no
/// timer, background task, per-peer map or server-sized filter. The upstream
/// SS2022 salt set stays empty: our outbound codec uses request-salt binding
/// and never inserts SS2022 salts into this classic replay context.
#[derive(Clone)]
pub struct SsContext {
    inner: Arc<CryptoContext>,
}

impl fmt::Debug for SsContext {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SsContext").finish_non_exhaustive()
    }
}

impl Default for SsContext {
    fn default() -> Self {
        Self::new()
    }
}

impl SsContext {
    pub fn new() -> Self {
        let mut context = CryptoContext::new(ServerType::Local);
        context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        Self {
            inner: Arc::new(context),
        }
    }

    /// Send the encrypted address on an already connected socket. Classic
    /// AEAD has no positive server acknowledgement; returning success means
    /// the address was written, not that the remote password was accepted.
    pub async fn connect(
        &self,
        stream: TcpStream,
        config: &SsConfig,
        target: &Destination,
        port: u16,
    ) -> io::Result<SsStream> {
        if port == 0 || encode_socks5_connect_request(target, port).is_none() {
            return Err(invalid_input("Shadowsocks target address is invalid"));
        }
        let target = match target {
            Destination::Ip(ip) => Address::SocketAddress(SocketAddr::new(*ip, port)),
            Destination::Domain(host) => Address::DomainNameAddress(host.clone(), port),
        };
        let local = stream.local_addr()?;
        let peer = stream.peer_addr()?;
        if let Some(keys) = &config.aead2022 {
            let inner = ss2022::tcp::Stream::connect(stream, keys.clone(), &target).await?;
            return Ok(SsStream {
                inner: SsInner::Aead2022(Box::new(inner)),
                local,
                peer,
            });
        }
        let mut inner =
            ProxyClientStream::from_stream(self.inner.clone(), stream, &config.inner, target);
        // AsyncWriteExt::write_all([]) does not poll. The ecosystem codec
        // requires an explicit first poll to emit the address for server-first
        // protocols. Keeping that first packet small also avoids its oversized
        // first-write assumption when addr + initial payload exceeds 0x3fff.
        poll_fn(|cx| Pin::new(&mut inner).poll_write(cx, &[]))
            .await
            .map_err(stream_error)?;
        Ok(SsStream {
            inner: SsInner::Classic(Box::new(inner)),
            local,
            peer,
        })
    }

    /// Encode an IP-target packet within the caller's initialized storage.
    /// The existing payload range may overlap its encrypted destination. The
    /// Buffer storage never grows; no per-packet payload allocation is made.
    /// The result starts at offset zero and includes salt/address/tag.
    pub fn encode_udp(
        &self,
        config: &SsConfig,
        target: SocketAddr,
        buffer: &mut [u8],
        payload_start: usize,
        payload_end: usize,
    ) -> io::Result<usize> {
        if config.aead2022.is_some() {
            return Err(invalid_input("Shadowsocks 2022 UDP requires a session"));
        }
        if target.port() == 0
            || buffer.len() > MAX_UDP_BUFFER
            || payload_start > payload_end
            || payload_end > buffer.len()
        {
            return Err(invalid_input("Shadowsocks UDP buffer or target is invalid"));
        }
        let header = encode_socks5_udp_header(&Destination::Ip(target.ip()), target.port())
            .ok_or_else(|| invalid_input("Shadowsocks UDP target is invalid"))?;
        let address = &header.as_bytes()[3..];
        let method = config.inner.method();
        let salt_len = method.salt_len();
        let payload_len = payload_end - payload_start;
        let payload_offset = salt_len + address.len();
        let wire_len = payload_offset + payload_len + method.tag_len();
        if wire_len > MAX_UDP_WIRE || wire_len > buffer.len() {
            return Err(invalid_input(
                "Shadowsocks UDP packet exceeds its buffer or wire limit",
            ));
        }
        buffer.copy_within(payload_start..payload_end, payload_offset);
        buffer[salt_len..payload_offset].copy_from_slice(address);
        self.inner
            .generate_nonce(method, &mut buffer[..salt_len], true);
        let (salt, body) = buffer[..wire_len].split_at_mut(salt_len);
        let mut cipher = Cipher::new(method, config.inner.key(), salt);
        cipher.encrypt_packet(body);
        Ok(wire_len)
    }

    /// Authenticate and decode in place. Replies must carry an IP source and
    /// nonzero port; the returned range borrows plaintext in the original
    /// buffer, excluding salt, address and tag. Bad authentication cannot add
    /// salts to the replay filter. A rejected buffer must be discarded.
    pub fn decode_udp(
        &self,
        config: &SsConfig,
        buffer: &mut [u8],
    ) -> io::Result<(SocketAddr, Range<usize>)> {
        if config.aead2022.is_some() {
            return Err(invalid_input("Shadowsocks 2022 UDP requires a session"));
        }
        let method = config.inner.method();
        let salt_len = method.salt_len();
        let tag_len = method.tag_len();
        if buffer.len() < salt_len + tag_len || buffer.len() > MAX_UDP_WIRE {
            return Err(invalid_data("Shadowsocks UDP packet length is invalid"));
        }
        let plain_end = buffer.len() - tag_len;
        let (salt, body) = buffer.split_at_mut(salt_len);
        let mut cipher = Cipher::new(method, config.inner.key(), salt);
        if !cipher.decrypt_packet(body) {
            return Err(invalid_data("Shadowsocks UDP authentication failed"));
        }
        self.inner
            .check_nonce_replay(method, salt)
            .map_err(|_| invalid_data("Shadowsocks UDP salt was replayed"))?;
        let Parse::Ready((address, consumed)) = parse_socks_address(&body[..body.len() - tag_len])
        else {
            return Err(invalid_data("Shadowsocks UDP source address is invalid"));
        };
        if address.atyp == ATYP_DOMAIN || address.port == 0 {
            return Err(invalid_data(
                "Shadowsocks UDP source must be an IP with a nonzero port",
            ));
        }
        let Some(Destination::Ip(ip)) = socks_address_to_destination(&address) else {
            return Err(invalid_data("Shadowsocks UDP source address is invalid"));
        };
        Ok((
            SocketAddr::new(ip, address.port),
            salt_len + consumed..plain_end,
        ))
    }
}

/// An owned encrypted TCP stream. Classic frames are bounded to 0x3fff bytes;
/// SS2022 frames to 0xffff bytes. Drop releases all state without detached work.
pub struct SsStream {
    inner: SsInner,
    local: SocketAddr,
    peer: SocketAddr,
}

enum SsInner {
    Classic(Box<ProxyClientStream<TcpStream>>),
    Aead2022(Box<ss2022::tcp::Stream<TcpStream>>),
}

impl fmt::Debug for SsStream {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("SsStream").finish_non_exhaustive()
    }
}

impl SsStream {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }
}

impl AsyncRead for SsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            SsInner::Classic(inner) => Pin::new(inner).poll_read(cx, out),
            SsInner::Aead2022(inner) => Pin::new(inner).poll_read(cx, out),
        }
        .map_err(stream_error)
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            SsInner::Classic(inner) => Pin::new(inner).poll_write(cx, data),
            SsInner::Aead2022(inner) => Pin::new(inner).poll_write(cx, data),
        }
        .map_err(stream_error)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            SsInner::Classic(inner) => Pin::new(inner).poll_flush(cx),
            SsInner::Aead2022(inner) => Pin::new(inner).poll_flush(cx),
        }
        .map_err(stream_error)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            SsInner::Classic(inner) => Pin::new(inner).poll_shutdown(cx),
            SsInner::Aead2022(inner) => Pin::new(inner).poll_shutdown(cx),
        }
        .map_err(stream_error)
    }
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn stream_error(error: io::Error) -> io::Error {
    let kind = match error.kind() {
        io::ErrorKind::Other => io::ErrorKind::InvalidData,
        kind => kind,
    };
    io::Error::new(kind, "Shadowsocks encrypted stream failed")
}

#[cfg(test)]
mod tests;
