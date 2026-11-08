use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use ring::{aead, hkdf, hmac, rand::SecureRandom};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{RealityCallback, Resumption};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, NamedGroup, SignatureScheme,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::profile::Fingerprint;

/// Credential-free categories for invalid Reality configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RealityConfigError {
    ServerName,
    PublicKey,
    ShortId,
    Fingerprint,
}

impl fmt::Display for RealityConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ServerName => "Reality server name is invalid",
            Self::PublicKey => "Reality public key is invalid",
            Self::ShortId => "Reality short ID is invalid",
            Self::Fingerprint => "Reality fingerprint is unsupported",
        })
    }
}

impl std::error::Error for RealityConfigError {}

fn config_error(reason: RealityConfigError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

#[derive(Clone)]
pub struct RealityConfig {
    server_name: ServerName<'static>,
    public_key: [u8; 32],
    short_id: [u8; 8],
    fingerprint: Fingerprint,
}

impl fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityConfig")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl RealityConfig {
    pub fn new(
        name: &str,
        public_key_b64: &str,
        short_id_hex: &str,
        fingerprint: &str,
    ) -> io::Result<Self> {
        let server_name = ServerName::try_from(name.to_owned())
            .map_err(|_| config_error(RealityConfigError::ServerName))?;
        if !matches!(server_name, ServerName::DnsName(_)) {
            return Err(config_error(RealityConfigError::ServerName));
        }
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(public_key_b64)
            .map_err(|_| config_error(RealityConfigError::PublicKey))?;
        let public_key: [u8; 32] = decoded
            .try_into()
            .map_err(|_| config_error(RealityConfigError::PublicKey))?;
        // All known low-order X25519 inputs produce zero with any clamped scalar.
        let probe = StaticSecret::from([0x5a; 32]).diffie_hellman(&PublicKey::from(public_key));
        if !probe.was_contributory() {
            return Err(config_error(RealityConfigError::PublicKey));
        }
        if short_id_hex.len() > 16 || !short_id_hex.len().is_multiple_of(2) {
            return Err(config_error(RealityConfigError::ShortId));
        }
        let mut short_id = [0; 8];
        for (output, input) in short_id
            .iter_mut()
            .zip(short_id_hex.as_bytes().as_chunks::<2>().0.iter())
        {
            let digit = |byte: u8| (byte as char).to_digit(16).map(|n| n as u8);
            *output = digit(input[0])
                .zip(digit(input[1]))
                .map(|(a, b)| (a << 4) | b)
                .ok_or_else(|| config_error(RealityConfigError::ShortId))?;
        }
        Ok(Self {
            server_name,
            public_key,
            short_id,
            fingerprint: Fingerprint::parse(fingerprint).map_err(config_error)?,
        })
    }

    /// Use the default fixed Chrome profile when the requested browser profile
    /// is unavailable. Server identity and authentication remain strictly checked.
    pub fn new_with_fingerprint_fallback(
        name: &str,
        public_key_b64: &str,
        short_id_hex: &str,
        requested: Option<&str>,
    ) -> io::Result<Self> {
        Self::new(
            name,
            public_key_b64,
            short_id_hex,
            Fingerprint::fallback_name(requested),
        )
    }
}

pub(crate) struct State {
    auth_key: Mutex<Option<Zeroizing<[u8; 32]>>>,
    public_key: [u8; 32],
    short_id: [u8; 8],
    pub(crate) authenticated: AtomicBool,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityAuthentication")
            .finish_non_exhaustive()
    }
}

impl RealityCallback for State {
    fn apply_reality(
        &self,
        kx: &dyn ActiveKeyExchange,
        random: &[u8; 32],
        session_id: &mut [u8; 32],
        raw_hello: &[u8],
    ) -> Result<(), Error> {
        if raw_hello.len() < 71 || raw_hello[38] != 32 || raw_hello[39..71] != [0; 32] {
            return Err(tls_error("Reality ClientHello session ID is invalid"));
        }
        let ecdh = Zeroizing::new(
            kx.extract_reality_key(&self.public_key)
                .ok_or_else(|| tls_error("Reality X25519 agreement failed"))?,
        );
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]);
        let prk = salt.extract(&ecdh);
        let mut auth_key = Zeroizing::new([0; 32]);
        prk.expand(&[b"REALITY"], hkdf::HKDF_SHA256)
            .and_then(|key| key.fill(auth_key.as_mut()))
            .map_err(|_| tls_error("Reality key derivation failed"))?;
        let mut plain = Zeroizing::new([0; 16]);
        plain[..3].copy_from_slice(&[1, 8, 2]);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| tls_error("Reality clock is before the Unix epoch"))?
            .as_secs();
        let timestamp = u32::try_from(timestamp)
            .map_err(|_| tls_error("Reality timestamp exceeds its protocol range"))?;
        plain[4..8].copy_from_slice(&timestamp.to_be_bytes());
        plain[8..].copy_from_slice(&self.short_id);
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, auth_key.as_ref())
            .map_err(|_| tls_error("Reality cipher initialization failed"))?;
        let nonce = aead::Nonce::try_assume_unique_for_key(&random[20..])
            .map_err(|_| tls_error("Reality nonce is invalid"))?;
        let tag = aead::LessSafeKey::new(key)
            .seal_in_place_separate_tag(nonce, aead::Aad::from(raw_hello), plain.as_mut())
            .map_err(|_| tls_error("Reality session authentication failed"))?;
        session_id[..16].copy_from_slice(plain.as_ref());
        session_id[16..].copy_from_slice(tag.as_ref());
        *self
            .auth_key
            .lock()
            .map_err(|_| tls_error("Reality state is unavailable"))? = Some(auth_key);
        Ok(())
    }
}

impl ServerCertVerifier for State {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let (remaining, cert) = x509_parser::parse_x509_certificate(cert.as_ref())
            .map_err(|_| tls_error("Reality certificate is invalid"))?;
        let spki = &cert.tbs_certificate.subject_pki;
        if !remaining.is_empty()
            || spki.algorithm.algorithm.to_id_string() != "1.3.101.112"
            || spki.subject_public_key.unused_bits != 0
            || cert.signature_value.unused_bits != 0
            || spki.subject_public_key.data.len() != 32
            || cert.signature_value.data.len() != 64
        {
            return Err(tls_error(
                "Reality certificate is not an authenticated Ed25519 certificate",
            ));
        }
        let guard = self
            .auth_key
            .lock()
            .map_err(|_| tls_error("Reality state is unavailable"))?;
        let key = guard
            .as_ref()
            .ok_or_else(|| tls_error("Reality authentication key is unavailable"))?;
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA512, key.as_ref()),
            &spki.subject_public_key.data,
            &cert.signature_value.data,
        )
        .map_err(|_| tls_error("Reality server authentication failed"))?;
        self.authenticated.store(true, Ordering::Release);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(tls_error("Reality requires TLS 1.3"))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // Reality uses an Ed25519 temporary certificate even when the browser's
        // original signature list omits Ed25519. Verify the actual CV signature.
        if signature.scheme != SignatureScheme::ED25519 {
            return Err(tls_error("Reality CertificateVerify is not Ed25519"));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct RealityGroup {
    second_share: bool,
}
static CHROME_GROUP: RealityGroup = RealityGroup {
    second_share: false,
};
static FIREFOX_GROUP: RealityGroup = RealityGroup { second_share: true };

impl SupportedKxGroup for RealityGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut bytes = Zeroizing::new([0; 32]);
        ring::rand::SystemRandom::new()
            .fill(bytes.as_mut())
            .map_err(|_| tls_error("Reality random generation failed"))?;
        let secret = StaticSecret::from(*bytes);
        let public = PublicKey::from(&secret).to_bytes();
        let second = if self.second_share {
            Some(rustls::crypto::ring::kx_group::SECP256R1.start()?)
        } else {
            None
        };
        Ok(Box::new(RealityExchange {
            secret,
            public,
            second,
        }))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct RealityExchange {
    secret: StaticSecret,
    public: [u8; 32],
    second: Option<Box<dyn ActiveKeyExchange>>,
}

impl fmt::Debug for RealityExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityExchange").finish_non_exhaustive()
    }
}

impl RealityExchange {
    fn agree(&self, public: &[u8]) -> Option<Vec<u8>> {
        let bytes: [u8; 32] = public.try_into().ok()?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(bytes));
        shared
            .was_contributory()
            .then(|| shared.as_bytes().to_vec())
    }
}

impl ActiveKeyExchange for RealityExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.agree(peer)
            .map(SharedSecret::from)
            .ok_or_else(|| rustls::PeerMisbehaved::InvalidKeyShare.into())
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
    fn extract_reality_key(&self, peer: &[u8]) -> Option<Vec<u8>> {
        self.agree(peer)
    }
    // rustls already supports preserving two active exchanges for a first hello.
    // Its component selector also works for Firefox's independent P256 share.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.second
            .as_ref()
            .map(|second| (second.group(), second.pub_key()))
    }
    fn complete_hybrid_component(mut self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.second
            .take()
            .ok_or_else(|| tls_error("Reality second key share is unavailable"))?
            .complete(peer)
    }
}

pub(crate) fn connection(config: &RealityConfig) -> io::Result<(ClientConnection, Arc<State>)> {
    let state = Arc::new(State {
        auth_key: Mutex::new(None),
        public_key: config.public_key,
        short_id: config.short_id,
        authenticated: AtomicBool::new(false),
    });
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() != NamedGroup::X25519);
    provider.kx_groups.insert(
        0,
        if config.fingerprint == Fingerprint::Firefox120 {
            &FIREFOX_GROUP
        } else {
            &CHROME_GROUP
        },
    );
    let mut tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(state.clone())
        .with_no_client_auth();
    tls.resumption = Resumption::disabled();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tls.reality_callback = Some(state.clone());
    tls.client_hello_callback = Some(Arc::new(config.fingerprint));
    let mut connection = ClientConnection::new(Arc::new(tls), config.server_name.clone())
        .map_err(io::Error::other)?;
    connection.set_buffer_limit(Some(16 * 1024));
    Ok((connection, state))
}

fn tls_error(message: &'static str) -> Error {
    Error::General(message.into())
}
