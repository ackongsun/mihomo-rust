//! Shared Rustls configuration and owned TLS streams for proxy endpoints.
//!
//! TLS 1.2/1.3 use ring, with no session cache, early data or ALPN. The 16 KiB
//! writer limit bounds pending application writes, not total TLS memory: rustls
//! independently limits handshake reassembly/certificate messages to 64 KiB and
//! TLS records to their protocol limits. No task, thread or queue is spawned.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const WRITE_BUFFER_LIMIT: usize = 16 * 1024;

/// An owned plain or encrypted proxy transport. Dropping a handshake or stream
/// closes its socket; deadlines and cancellation belong to the caller.
pub enum ProxyStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl fmt::Debug for ProxyStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyStream")
            .field("encrypted", &matches!(self, Self::Tls(_)))
            .finish_non_exhaustive()
    }
}

impl From<TcpStream> for ProxyStream {
    fn from(stream: TcpStream) -> Self {
        Self::Plain(stream)
    }
}

impl ProxyStream {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.local_addr(),
            Self::Tls(stream) => stream.get_ref().0.local_addr(),
        }
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.peer_addr(),
            Self::Tls(stream) => stream.get_ref().0.peer_addr(),
        }
    }
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, out),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, out),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, bytes),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, bytes),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bytes),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bytes),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(stream) => stream.is_write_vectored(),
            Self::Tls(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Two shared immutable configurations: ordinary verification, and explicit
/// chain/name/expiry bypass which still verifies the peer's handshake signature.
#[derive(Clone)]
pub struct TlsClient {
    verified: Arc<ClientConfig>,
    insecure: Arc<ClientConfig>,
}

impl fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsClient").finish_non_exhaustive()
    }
}

impl TlsClient {
    /// Read native roots only when a supported node requires verification.
    /// Native loading/import errors are startup failures; webpki roots do not
    /// silently substitute for a failed custom/native trust store.
    pub fn from_system(need_verified: bool) -> io::Result<Self> {
        Self::from_roots(load_roots(
            need_verified,
            rustls_native_certs::load_native_certs,
        )?)
    }

    /// Build shared configurations using a caller-supplied trust store.
    /// An empty store is valid, and rejects verified handshakes as untrusted.
    pub fn from_roots(roots: RootCertStore) -> io::Result<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| io::Error::other("cannot configure TLS protocol versions"))?;
        let mut verified = builder
            .clone()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut insecure = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipChainVerification { provider }))
            .with_no_client_auth();
        for config in [&mut verified, &mut insecure] {
            config.resumption = rustls::client::Resumption::disabled();
            config.enable_early_data = false;
            config.alpn_protocols.clear();
        }
        Ok(Self {
            verified: Arc::new(verified),
            insecure: Arc::new(insecure),
        })
    }

    /// Complete TLS on an already connected socket. DNS names produce SNI; IP
    /// identities use IP SAN verification and omit SNI as required by rustls.
    pub async fn connect(
        &self,
        stream: TcpStream,
        server_name: &str,
        skip_verify: bool,
    ) -> io::Result<ProxyStream> {
        let name = ServerName::try_from(server_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?
            .to_owned();
        let config = if skip_verify {
            self.insecure.clone()
        } else {
            self.verified.clone()
        };
        let stream = TlsConnector::from(config)
            .connect_with(name, stream, |connection| {
                connection.set_buffer_limit(Some(WRITE_BUFFER_LIMIT));
            })
            .await?;
        Ok(ProxyStream::Tls(Box::new(stream)))
    }
}

/// Validate the rustls DNS/IP identity without reading trust stores or opening
/// sockets. Host:port, URL, bracketed IP and invalid DNS text are not identities.
pub fn valid_tls_server_name(name: &str) -> bool {
    ServerName::try_from(name).is_ok()
}

fn load_roots(
    need_verified: bool,
    loader: impl FnOnce() -> rustls_native_certs::CertificateResult,
) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if !need_verified {
        return Ok(roots);
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = loader();
    if !native.errors.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cannot load native TLS roots",
        ));
    }
    for certificate in native.certs {
        roots.add(certificate).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "cannot import native TLS root")
        })?;
    }
    Ok(roots)
}

struct SkipChainVerification {
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for SkipChainVerification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SkipChainVerification")
    }
}

impl ServerCertVerifier for SkipChainVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tests;
