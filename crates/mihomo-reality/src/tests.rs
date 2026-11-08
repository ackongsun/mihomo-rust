use super::*;
use base64::Engine;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

fn public_key() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([7; 32])).as_bytes(),
    )
}

#[test]
fn validates_all_config_boundaries_without_exposing_credentials() {
    for fingerprint in ["chrome", "chrome120", "firefox", "firefox120"] {
        let config =
            RealityConfig::new("example.test", &public_key(), "ab12", fingerprint).unwrap();
        let debug = format!("{config:?}");
        assert!(!debug.contains(&public_key()));
        assert!(!debug.contains("ab12"));
    }
    for (name, key, short_id, fingerprint) in [
        ("", public_key(), "", "chrome"),
        ("example.test", "invalid".into(), "", "chrome"),
        ("example.test", public_key(), "a", "chrome"),
        ("example.test", public_key(), "zz", "chrome"),
        ("example.test", public_key(), "123456789012345678", "chrome"),
        ("example.test", public_key(), "", "chrome133"),
    ] {
        assert!(RealityConfig::new(name, &key, short_id, fingerprint).is_err());
    }
}

#[test]
fn low_order_reality_public_key_is_rejected() {
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0; 32]);
    assert!(RealityConfig::new("example.test", &key, "", "chrome").is_err());
}

#[test]
fn unavailable_optional_profiles_use_chrome_while_supported_profiles_remain_exact() {
    for (requested, firefox) in [
        (None, false),
        (Some(""), false),
        (Some("none"), false),
        (Some("safari"), false),
        (Some("ios"), false),
        (Some("private-profile-sentinel"), false),
        (Some("chrome"), false),
        (Some("chrome120"), false),
        (Some("firefox"), true),
        (Some("firefox120"), true),
    ] {
        let config = RealityConfig::new_with_fingerprint_fallback(
            "example.test",
            &public_key(),
            "ab12",
            requested,
        )
        .unwrap();
        let (mut connection, _) = auth::connection(&config).unwrap();
        let mut wire = Vec::new();
        connection.write_tls(&mut wire).unwrap();
        let hello = profile::Hello::parse(&wire[5..]).unwrap();
        let shares = hello.extension(51).unwrap();
        if firefox {
            assert_eq!(&shares[2..6], &[0, 29, 0, 32]);
            assert_eq!(hello.ciphers[1], 0x1303);
        } else {
            assert_eq!(&shares[7..11], &[0, 29, 0, 32]);
            assert_eq!(&hello.ciphers[1..3], &[0x1301, 0x1302]);
        }
        assert!(!format!("{config:?}").contains("private-profile-sentinel"));
    }
    // The strict constructor still rejects unsupported profile requests.
    let error = RealityConfig::new("example.test", &public_key(), "", "safari").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<RealityConfigError>(),
        Some(&RealityConfigError::Fingerprint)
    );
}

#[test]
fn fingerprint_fallback_never_relaxes_authentication_and_diagnostics_are_typed() {
    let low_order = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0; 32]);
    let wrong_length = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7; 31]);
    for (name, key, short_id, expected) in [
        (
            "private invalid name",
            public_key(),
            "",
            RealityConfigError::ServerName,
        ),
        (
            "127.0.0.1",
            public_key(),
            "",
            RealityConfigError::ServerName,
        ),
        (
            "example.test",
            "private-key-sentinel".into(),
            "",
            RealityConfigError::PublicKey,
        ),
        (
            "example.test",
            wrong_length,
            "",
            RealityConfigError::PublicKey,
        ),
        ("example.test", low_order, "", RealityConfigError::PublicKey),
        (
            "example.test",
            public_key(),
            "a",
            RealityConfigError::ShortId,
        ),
        (
            "example.test",
            public_key(),
            "private-short-id",
            RealityConfigError::ShortId,
        ),
        (
            "example.test",
            public_key(),
            "123456789012345678",
            RealityConfigError::ShortId,
        ),
    ] {
        let error =
            RealityConfig::new_with_fingerprint_fallback(name, &key, short_id, Some("safari"))
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<RealityConfigError>(),
            Some(&expected)
        );
        assert!(!format!("{error:?}").contains("private"));
    }
}

#[test]
fn profiles_preserve_real_key_shares_and_browser_signature_lists() {
    for browser in ["chrome", "firefox"] {
        let config = RealityConfig::new("example.test", &public_key(), "", browser).unwrap();
        let (mut connection, _) = auth::connection(&config).unwrap();
        let mut wire = Vec::new();
        connection.write_tls(&mut wire).unwrap();
        let hello = &wire[5..];
        let parsed = profile::Hello::parse(hello).unwrap();
        let signatures = parsed.extension(13).unwrap();
        assert!(!signatures[2..].as_chunks::<2>().0.contains(&[8, 7]));
        let shares = parsed.extension(51).unwrap();
        if browser == "firefox" {
            assert_eq!(&shares[2..6], &[0, 29, 0, 32]);
            assert_eq!(&shares[38..42], &[0, 23, 0, 65]);
            assert_eq!(shares[42], 4);
            assert_eq!(parsed.ciphers[0], 0x1301);
            assert_eq!(parsed.ciphers[1], 0x1303);
        } else {
            assert_eq!(&shares[7..11], &[0, 29, 0, 32]);
            assert_eq!(parsed.ciphers[1], 0x1301);
            assert_eq!(parsed.ciphers[2], 0x1302);
        }
        assert_eq!(hello[38], 32);
        assert_ne!(&hello[39..71], &[0; 32]);
    }
}

#[tokio::test]
async fn ordinary_tls_never_counts_as_authenticated_reality() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let config = RealityConfig::new("example.test", &public_key(), "", "chrome").unwrap();
    let client = connect(socket, &config);
    let server = async move {
        let mut prefix = [0; 5];
        server.read_exact(&mut prefix).await.unwrap();
        let len = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
        let mut hello = vec![0; len];
        server.read_exact(&mut hello).await.unwrap();
        server.write_all(&[21, 3, 3, 0, 2, 2, 40]).await.unwrap();
    };
    let (result, ()) = tokio::join!(client, server);
    assert!(result.is_err());
}

// Read the real ClientHello before constructing a local server's authenticated
// temporary certificate. All keys and endpoints are synthetic and local.
pub(crate) async fn server_config(
    socket: &mut tokio::net::TcpStream,
    p256: bool,
    bad_hmac: bool,
    bad_signature: bool,
) -> io::Result<(Vec<u8>, rustls::ServerConfig)> {
    let mut header = [0; 5];
    socket.read_exact(&mut header).await?;
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    assert!(length <= 16_384);
    let mut wire = header.to_vec();
    wire.resize(5 + length, 0);
    socket.read_exact(&mut wire[5..]).await?;
    let hello = &wire[5..];
    let parsed = profile::Hello::parse(hello).map_err(io::Error::other)?;
    let shares = parsed.extension(51).unwrap();
    let mut cursor = 2;
    let mut public = None;
    while cursor < shares.len() {
        let group = u16::from_be_bytes([shares[cursor], shares[cursor + 1]]);
        let length = u16::from_be_bytes([shares[cursor + 2], shares[cursor + 3]]) as usize;
        cursor += 4;
        if group == 29 {
            public = Some(<[u8; 32]>::try_from(&shares[cursor..cursor + length]).unwrap());
        }
        cursor += length;
    }
    let secret = x25519_dalek::StaticSecret::from([7; 32]);
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(public.unwrap()));
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, &hello[6..26]);
    let mut auth_key = [0; 32];
    salt.extract(shared.as_bytes())
        .expand(&[b"REALITY"], ring::hkdf::HKDF_SHA256)
        .unwrap()
        .fill(&mut auth_key)
        .unwrap();
    // Assert protocol plaintext and AEAD associated data against an independent
    // server-side derivation, including the fixed client version and short ID.
    let mut aad = hello.to_vec();
    aad[39..71].fill(0);
    let mut encrypted = hello[39..71].to_vec();
    let key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &auth_key).unwrap(),
    );
    let plaintext = key
        .open_in_place(
            ring::aead::Nonce::try_assume_unique_for_key(&hello[26..38]).unwrap(),
            ring::aead::Aad::from(&aad),
            &mut encrypted,
        )
        .unwrap();
    assert_eq!(&plaintext[..4], &[1, 8, 2, 0]);
    assert_eq!(&plaintext[8..], &[0xab, 0x12, 0, 0, 0, 0, 0, 0]);

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["example.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut certificate = certificate.der().to_vec();
    let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
    let public = parsed
        .tbs_certificate
        .subject_pki
        .subject_public_key
        .data
        .to_vec();
    let signature = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA512, &auth_key),
        &public,
    );
    let signature_position = certificate.len() - 64;
    certificate[signature_position..].copy_from_slice(signature.as_ref());
    if bad_hmac {
        certificate[signature_position] ^= 1;
    }
    let private = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let mut provider = rustls::crypto::ring::default_provider();
    if p256 {
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
    }
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth();
    let signing = rustls::crypto::ring::sign::any_supported_type(&private.into()).unwrap();
    let certified = rustls::sign::CertifiedKey::new(
        vec![certificate.into()],
        Arc::new(RealitySigningKey {
            inner: signing,
            corrupt: bad_signature,
        }),
    );
    let mut config =
        builder.with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok((wire, config))
}

#[derive(Debug)]
struct RealitySigningKey {
    inner: Arc<dyn rustls::sign::SigningKey>,
    corrupt: bool,
}
impl rustls::sign::SigningKey for RealitySigningKey {
    fn choose_scheme(
        &self,
        _schemes: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        // Go Reality forces Ed25519 regardless of the browser's original list.
        self.inner
            .choose_scheme(&[rustls::SignatureScheme::ED25519])
            .map(|signer| {
                if self.corrupt {
                    Box::new(BadSigner(signer)) as Box<dyn rustls::sign::Signer>
                } else {
                    signer
                }
            })
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.inner.algorithm()
    }
}
#[derive(Debug)]
struct BadSigner(Box<dyn rustls::sign::Signer>);
impl rustls::sign::Signer for BadSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut signature = self.0.sign(message)?;
        signature[0] ^= 1;
        Ok(signature)
    }
    fn scheme(&self) -> rustls::SignatureScheme {
        self.0.scheme()
    }
}

pub(crate) struct PrefixSocket {
    pub(crate) socket: tokio::net::TcpStream,
    pub(crate) prefix: Vec<u8>,
    pub(crate) position: usize,
}
impl AsyncRead for PrefixSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position < self.prefix.len() {
            let count = buf.remaining().min(self.prefix.len() - self.position);
            buf.put_slice(&self.prefix[self.position..self.position + count]);
            self.position += count;
            Poll::Ready(Ok(()))
        } else {
            // Preserve raw bytes after the final TLS record in this fixture.
            let mut byte = [0; 1];
            let mut one = ReadBuf::new(&mut byte);
            match Pin::new(&mut self.socket).poll_read(cx, &mut one) {
                Poll::Ready(Ok(())) => {
                    buf.put_slice(one.filled());
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }
}
impl AsyncWrite for PrefixSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn authenticates_both_profiles_and_real_firefox_p256_selection() {
    for (browser, p256) in [
        ("chrome", false),
        ("firefox", false),
        ("firefox", true),
        ("safari", false),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let config = if browser == "safari" {
            RealityConfig::new_with_fingerprint_fallback(
                "example.test",
                &public_key(),
                "ab12",
                Some(browser),
            )
            .unwrap()
        } else {
            RealityConfig::new("example.test", &public_key(), "ab12", browser).unwrap()
        };
        let client = async {
            let mut client = connect(socket, &config).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            let mut pong = [0; 4];
            client.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"pong");
        };
        let server = async {
            let (prefix, config) = server_config(&mut server, p256, false, false)
                .await
                .unwrap();
            let mut server = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(PrefixSocket {
                    socket: server,
                    prefix,
                    position: 0,
                })
                .await
                .unwrap();
            let mut ping = [0; 4];
            server.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            server.write_all(b"pong").await.unwrap();
            server.flush().await.unwrap();
        };
        tokio::join!(client, server);
    }
}

#[tokio::test]
async fn authenticated_certificate_cannot_bypass_certificate_verify() {
    for (browser, bad_hmac, bad_signature) in [
        ("chrome", true, false),
        ("chrome", false, true),
        ("firefox", true, false),
        ("firefox", false, true),
        ("safari", true, false),
        ("safari", false, true),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let config = if browser == "safari" {
            RealityConfig::new_with_fingerprint_fallback(
                "example.test",
                &public_key(),
                "ab12",
                Some(browser),
            )
            .unwrap()
        } else {
            RealityConfig::new("example.test", &public_key(), "ab12", browser).unwrap()
        };
        let client = connect(socket, &config);
        let server = async {
            let (prefix, config) = server_config(&mut server, false, bad_hmac, bad_signature)
                .await
                .unwrap();
            let _ = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(PrefixSocket {
                    socket: server,
                    prefix,
                    position: 0,
                })
                .await;
        };
        let (result, ()) = tokio::join!(client, server);
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn raw_handoff_drains_plaintext_and_flushes_tls_before_raw_without_close_notify() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let config = RealityConfig::new("example.test", &public_key(), "ab12", "firefox").unwrap();
    let client = async {
        let mut client = connect(socket, &config).await.unwrap();
        client.write_all(b"encrypted").await.unwrap();
        // The transition must flush the preceding encrypted application record.
        std::future::poll_fn(|cx| Pin::new(&mut client).poll_write_direct(cx, b"direct"))
            .await
            .unwrap();
        std::future::poll_fn(|cx| Pin::new(&mut client).poll_shutdown_direct(cx))
            .await
            .unwrap();
        let mut initial = [0; 3];
        client.read_exact(&mut initial).await.unwrap();
        assert_eq!(&initial, b"tls");
        let mut bytes = Vec::new();
        loop {
            let mut chunk = [0; 2];
            let mut read = ReadBuf::new(&mut chunk);
            std::future::poll_fn(|cx| Pin::new(&mut client).poll_read_direct(cx, &mut read))
                .await
                .unwrap();
            if read.filled().is_empty() {
                break;
            }
            bytes.extend_from_slice(read.filled());
        }
        assert_eq!(&bytes, b"-tailraw-tail");
    };
    let server = async {
        let (prefix, config) = server_config(&mut server, false, false, false)
            .await
            .unwrap();
        let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(PrefixSocket {
                socket: server,
                prefix,
                position: 0,
            })
            .await
            .unwrap();
        let mut encrypted = [0; 9];
        tls.read_exact(&mut encrypted).await.unwrap();
        assert_eq!(&encrypted, b"encrypted");
        tls.write_all(b"tls-tail").await.unwrap();
        tls.flush().await.unwrap();
        let (mut raw, _) = tls.into_inner();
        let mut direct = Vec::new();
        raw.read_to_end(&mut direct).await.unwrap();
        assert_eq!(&direct, b"direct");
        raw.write_all(b"raw-tail").await.unwrap();
        raw.shutdown().await.unwrap();
    };
    tokio::join!(client, server);
}

#[path = "finished_tests.rs"]
mod finished_tests;
