//! Shared Rustls configuration and owned TLS streams for proxy endpoints.
//!
//! TLS 1.2/1.3 use ring, with no session cache or early data. Ordinary profiles
//! omit ALPN; HTTP/1 offers http/1.1 for WebSocket, and verified HTTPS offers
//! h2/http/1.1 for DNS. The 16 KiB
//! writer limit bounds pending application writes, not total TLS memory: rustls
//! independently limits handshake reassembly/certificate messages to 64 KiB and
//! TLS records to their protocol limits. No task, thread or queue is spawned.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const WRITE_BUFFER_LIMIT: usize = 16 * 1024;

pub use crate::proxy_stream::ProxyStream;

/// Shared immutable configurations: ordinary verification, and explicit
/// chain/name/expiry bypass which still verifies the peer's handshake signature.
/// Each policy has ordinary and HTTP/1 ALPN profiles sharing its verifier;
/// the additional HTTPS profile always verifies the peer.
#[derive(Clone)]
pub struct TlsClient {
    verified: Arc<ClientConfig>,
    insecure: Arc<ClientConfig>,
    http1_verified: Arc<ClientConfig>,
    http1_insecure: Arc<ClientConfig>,
    http_verified: Arc<ClientConfig>,
    vision_verified: Arc<ClientConfig>,
    vision_insecure: Arc<ClientConfig>,
}

impl fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsClient").finish_non_exhaustive()
    }
}

/// A bounded owner for verified TLS material, independent of any runtime pin.
/// Only success is retained so a failed optional HTTPS load can be retried.
#[derive(Default)]
pub struct VerifiedTls {
    client: Mutex<Option<TlsClient>>,
}

impl VerifiedTls {
    pub fn get(&self) -> io::Result<TlsClient> {
        self.get_or_init(|| TlsClient::from_system(true))
    }

    /// Use an explicit trust source if no successful client has been prepared.
    /// The synchronous factory must not reenter this owner. Returned clones
    /// share all immutable profiles; requests retain their verification policy.
    pub fn get_or_init(
        &self,
        factory: impl FnOnce() -> io::Result<TlsClient>,
    ) -> io::Result<TlsClient> {
        let mut cached = self
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(client) = cached.as_ref() {
            return Ok(client.clone());
        }
        let client = factory()?;
        *cached = Some(client.clone());
        Ok(client)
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
        let roots = Arc::new(roots);
        let skip_verifier = Arc::new(SkipChainVerification {
            provider: provider.clone(),
        });
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| io::Error::other("cannot configure TLS protocol versions"))?;
        let mut verified = builder
            .clone()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let mut insecure = builder
            .dangerous()
            .with_custom_certificate_verifier(skip_verifier.clone())
            .with_no_client_auth();
        let vision_builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| io::Error::other("cannot configure Vision TLS protocol version"))?;
        let mut vision_verified = vision_builder
            .clone()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut vision_insecure = vision_builder
            .dangerous()
            .with_custom_certificate_verifier(skip_verifier)
            .with_no_client_auth();
        for config in [
            &mut verified,
            &mut insecure,
            &mut vision_verified,
            &mut vision_insecure,
        ] {
            config.resumption = rustls::client::Resumption::disabled();
            config.enable_early_data = false;
            config.alpn_protocols.clear();
            // Reality enables Brotli at workspace level; ordinary proxy TLS
            // keeps its existing ClientHello and certificate memory budget.
            config.cert_decompressors.clear();
            config.cert_compressors.clear();
        }
        let mut http1_verified = verified.clone();
        let mut http1_insecure = insecure.clone();
        for config in [&mut http1_verified, &mut http1_insecure] {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        let mut http_verified = verified.clone();
        http_verified.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            verified: Arc::new(verified),
            insecure: Arc::new(insecure),
            http1_verified: Arc::new(http1_verified),
            http1_insecure: Arc::new(http1_insecure),
            http_verified: Arc::new(http_verified),
            vision_verified: Arc::new(vision_verified),
            vision_insecure: Arc::new(vision_insecure),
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
        let config = if skip_verify {
            &self.insecure
        } else {
            &self.verified
        };
        Self::connect_with_config(stream, server_name, config.clone()).await
    }

    /// Offer a bounded node-specific ALPN list while retaining the ordinary
    /// verifier and TLS limits. An empty list omits ALPN. Cloning the config
    /// shares roots, verifier and crypto provider; existing profiles stay fixed.
    pub async fn connect_alpn(
        &self,
        stream: TcpStream,
        server_name: &str,
        skip_verify: bool,
        protocols: &[Vec<u8>],
    ) -> io::Result<ProxyStream> {
        if protocols.len() > 16
            || protocols
                .iter()
                .any(|name| name.is_empty() || name.len() > 255)
            || protocols.iter().map(|name| name.len() + 1).sum::<usize>() > 2048
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS ALPN list exceeds its bounds",
            ));
        }
        let base = if skip_verify {
            &self.insecure
        } else {
            &self.verified
        };
        let mut config = base.as_ref().clone();
        config.alpn_protocols = protocols.to_vec();
        Self::connect_with_config(stream, server_name, Arc::new(config)).await
    }

    /// Use HTTP/1 ALPN for an HTTP/1 Upgrade over an already connected socket.
    /// Certificate policy and write limits match ordinary proxy TLS.
    pub async fn connect_http1(
        &self,
        stream: TcpStream,
        server_name: &str,
        skip_verify: bool,
    ) -> io::Result<ProxyStream> {
        let config = if skip_verify {
            &self.http1_insecure
        } else {
            &self.http1_verified
        };
        Self::connect_with_config(stream, server_name, config.clone()).await
    }

    /// Authenticate a destination inside an established proxy tunnel. The
    /// underlying stream remains generic so handshake over-read bytes and
    /// protocol framing are preserved. No additional task is spawned.
    pub async fn connect_http1_stream<S>(
        &self,
        stream: S,
        server_name: &str,
    ) -> io::Result<tokio_rustls::client::TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let name = ServerName::try_from(server_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?
            .to_owned();
        TlsConnector::from(self.http1_verified.clone())
            .connect_with(name, stream, |connection| {
                connection.set_buffer_limit(Some(WRITE_BUFFER_LIMIT));
            })
            .await
    }

    /// Authenticate TLS over caller-owned IO without offering ALPN. DNS names
    /// use SNI and IP identities use IP SAN verification; neither can bypass
    /// verification. The caller owns cancellation and the whole stream lifetime.
    pub async fn connect_stream<S>(
        &self,
        stream: S,
        server_name: &str,
    ) -> io::Result<tokio_rustls::client::TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let name = ServerName::try_from(server_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?
            .to_owned();
        TlsConnector::from(self.verified.clone())
            .connect_with(name, stream, |connection| {
                connection.set_buffer_limit(Some(WRITE_BUFFER_LIMIT));
            })
            .await
    }

    /// Authenticate HTTPS over caller-owned IO and negotiate HTTP/2 or HTTP/1.
    /// DNS identity and certificate verification remain mandatory for this profile.
    pub async fn connect_http_stream<S>(
        &self,
        stream: S,
        server_name: &str,
    ) -> io::Result<tokio_rustls::client::TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let name = ServerName::try_from(server_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?
            .to_owned();
        TlsConnector::from(self.http_verified.clone())
            .connect_with(name, stream, |connection| {
                connection.set_buffer_limit(Some(WRITE_BUFFER_LIMIT));
            })
            .await
    }

    /// Authenticate TLS 1.3 while preserving record boundaries for Vision's
    /// later raw handoff. No VLESS/application bytes are sent by this method.
    pub async fn connect_vision(
        &self,
        stream: TcpStream,
        server_name: &str,
        skip_verify: bool,
    ) -> io::Result<mihomo_tls::TlsRecordStream<TcpStream>> {
        let name = ServerName::try_from(server_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?
            .to_owned();
        let config = if skip_verify {
            &self.vision_insecure
        } else {
            &self.vision_verified
        };
        let mut connection = rustls::ClientConnection::new(config.clone(), name)
            .map_err(|_| io::Error::other("cannot initialize Vision TLS client"))?;
        connection.set_buffer_limit(Some(WRITE_BUFFER_LIMIT));
        mihomo_tls::connect(stream, connection).await
    }

    async fn connect_with_config(
        stream: TcpStream,
        server_name: &str,
        config: Arc<ClientConfig>,
    ) -> io::Result<ProxyStream> {
        let name = ServerName::try_from(server_name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?
            .to_owned();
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

#[cfg(test)]
#[path = "verified_tls_tests.rs"]
mod verified_tls_tests;
