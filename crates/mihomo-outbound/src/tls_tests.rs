use std::io;
use std::sync::Arc;
use std::time::Duration;

use mihomo_common::Destination;
use mihomo_transport::TlsClient;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::{http_connect, socks5_connect, socks5_udp_associate};

const TLS_NAME: &str = "proxy.integration.test";
const TIMEOUT: Duration = Duration::from_secs(5);

fn tls_fixture() -> (TlsClient, TlsAcceptor) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![TLS_NAME.into()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let certificate = params.signed_by(&key, &issuer).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    let client = TlsClient::from_roots(roots).unwrap();
    let server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone(), issuer.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
    (client, TlsAcceptor::from(Arc::new(server)))
}

async fn head<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 8192);
        bytes.push(stream.read_u8().await.unwrap());
    }
    bytes
}

async fn socks_auth<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 2]);
    stream.write_all(&[5, 2]).await.unwrap();
    stream.flush().await.unwrap();
    let mut credentials = [0; 9];
    stream.read_exact(&mut credentials).await.unwrap();
    assert_eq!(&credentials, b"\x01\x03bob\x03pwd");
    stream.write_all(&[1, 0]).await.unwrap();
    stream.flush().await.unwrap();
}

fn closed(result: io::Result<usize>) {
    match result {
        Ok(count) => assert_eq!(count, 0),
        Err(error) => assert!(
            matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ),
            "unexpected close error kind: {:?}",
            error.kind()
        ),
    }
}

#[tokio::test]
async fn http_tls_preserves_auth_remote_domain_prefix_and_half_close() {
    tokio::time::timeout(TIMEOUT, async {
        let (client, acceptor) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(socket).await.unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some(TLS_NAME));
            let request = head(&mut tls).await;
            assert!(request.starts_with(b"CONNECT remote.invalid:443 HTTP/1.1\r\n"));
            assert!(request
                .windows(b"Proxy-Authorization: Basic Ym9iOnB3ZA==\r\n".len())
                .any(|bytes| bytes == b"Proxy-Authorization: Basic Ym9iOnB3ZA==\r\n"));
            tls.write_all(b"HTTP/1.1 200 OK\r\n\r\nearly")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            let mut upload = Vec::new();
            tls.read_to_end(&mut upload).await.unwrap();
            assert_eq!(upload, b"upload");
            tls.write_all(b"after-eof").await.unwrap();
            tls.shutdown().await.unwrap();
        });
        let socket = TcpStream::connect(address).await.unwrap();
        let local = socket.local_addr().unwrap();
        let stream = client.connect(socket, TLS_NAME, false).await.unwrap();
        let mut tunnel = http_connect(
            stream,
            &Destination::Domain("remote.invalid".into()),
            443,
            &[],
            Some(("bob", "pwd")),
        )
        .await
        .unwrap();
        assert_eq!(tunnel.local_addr().unwrap(), local);
        assert_eq!(tunnel.prefix_remaining(), 5);
        let mut early = [0; 5];
        tunnel.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"early");
        tunnel.write_all(b"upload").await.unwrap();
        tunnel.shutdown().await.unwrap();
        let mut response = Vec::new();
        tunnel.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"after-eof");
        server.await.unwrap();
    })
    .await
    .expect("HTTP over TLS must retain authentication, early payload and half-close");
}

#[tokio::test]
async fn socks_tls_preserves_auth_remote_domain_and_half_close() {
    tokio::time::timeout(TIMEOUT, async {
        let (client, acceptor) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(socket).await.unwrap();
            socks_auth(&mut tls).await;
            let mut request = [0; 5];
            tls.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 3, 14]);
            let mut target = [0; 16];
            tls.read_exact(&mut target).await.unwrap();
            assert_eq!(&target[..14], b"remote.invalid");
            assert_eq!(&target[14..], &[1, 187]);
            tls.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            tls.flush().await.unwrap();
            let mut upload = Vec::new();
            tls.read_to_end(&mut upload).await.unwrap();
            assert_eq!(upload, b"socks-upload");
            tls.write_all(b"socks-reply").await.unwrap();
            tls.shutdown().await.unwrap();
        });
        let stream = client
            .connect(TcpStream::connect(address).await.unwrap(), TLS_NAME, false)
            .await
            .unwrap();
        let mut tunnel = socks5_connect(
            stream,
            &Destination::Domain("remote.invalid".into()),
            443,
            Some((b"bob", b"pwd")),
        )
        .await
        .unwrap();
        tunnel.write_all(b"socks-upload").await.unwrap();
        tunnel.shutdown().await.unwrap();
        let mut response = Vec::new();
        tunnel.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"socks-reply");
        server.await.unwrap();
    })
    .await
    .expect("SOCKS CONNECT must accept an authenticated TLS transport");
}

#[tokio::test]
async fn udp_associate_retains_tls_control_and_drop_closes_it() {
    tokio::time::timeout(TIMEOUT, async {
        let (client, acceptor) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(socket).await.unwrap();
            socks_auth(&mut tls).await;
            let mut request = [0; 10];
            tls.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1, 0x7d, 1];
            reply.extend_from_slice(b"control-early");
            tls.write_all(&reply).await.unwrap();
            tls.flush().await.unwrap();
            closed(tls.read(&mut [0]).await);
        });
        let stream = client
            .connect(TcpStream::connect(address).await.unwrap(), TLS_NAME, false)
            .await
            .unwrap();
        let mut association = socks5_udp_associate(stream, Some((b"bob", b"pwd")))
            .await
            .unwrap();
        assert_eq!(association.port, 32001);
        assert_eq!(
            association.bound,
            Destination::Ip("127.0.0.1".parse().unwrap())
        );
        assert_eq!(association.control.peer_addr().unwrap(), address);
        let mut early = [0; 13];
        association.control.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"control-early");
        drop(association);
        server.await.unwrap();
    })
    .await
    .expect("UDP must keep the TLS control socket owned until association drop");
}

#[tokio::test]
async fn failed_tls_verification_never_starts_proxy_authentication() {
    tokio::time::timeout(TIMEOUT, async {
        let (_, acceptor) = tls_fixture();
        let (client, _) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            assert!(
                acceptor.accept(socket).await.is_err(),
                "application credentials must not precede a verified TLS channel"
            );
        });
        let result = async {
            let stream = client
                .connect(TcpStream::connect(address).await?, TLS_NAME, false)
                .await?;
            http_connect(
                stream,
                &Destination::Domain("remote.invalid".into()),
                443,
                &[],
                Some(("bob", "pwd")),
            )
            .await
        }
        .await;
        assert!(result.is_err());
        server.await.unwrap();
    })
    .await
    .expect("failed TLS verification must close before HTTP authentication");
}

#[tokio::test]
async fn cancelling_tls_setup_closes_socket_before_proxy_handshake() {
    tokio::time::timeout(TIMEOUT, async {
        let (client, _) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (hello, observed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 16384];
            let count = socket.read(&mut bytes).await.unwrap();
            assert!(count > 0);
            hello.send(()).unwrap();
            let mut total = count;
            loop {
                let count = socket.read(&mut bytes).await.unwrap();
                if count == 0 {
                    break;
                }
                total += count;
                assert!(
                    total <= 16384,
                    "pending TLS client exceeded its bounded hello"
                );
            }
        });
        let task = tokio::spawn(async move {
            let stream = client
                .connect(TcpStream::connect(address).await?, TLS_NAME, false)
                .await?;
            socks5_connect(
                stream,
                &Destination::Domain("remote.invalid".into()),
                443,
                Some((b"bob", b"pwd")),
            )
            .await
        });
        observed.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        server.await.unwrap();
    })
    .await
    .expect("cancelling TLS setup must release the underlying TCP socket");
}

#[tokio::test]
async fn cancelling_established_tls_proxy_handshakes_closes_the_socket() {
    tokio::time::timeout(TIMEOUT, async {
        for socks in [false, true] {
            let (client, acceptor) = tls_fixture();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (started, pending) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(socket).await.unwrap();
                if socks {
                    let mut greeting = [0; 3];
                    tls.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting, [5, 1, 2]);
                } else {
                    assert!(head(&mut tls)
                        .await
                        .starts_with(b"CONNECT remote.invalid:443 HTTP/1.1\r\n"));
                }
                started.send(()).unwrap();
                closed(tls.read(&mut [0]).await);
            });
            let task = tokio::spawn(async move {
                let stream = client
                    .connect(TcpStream::connect(address).await?, TLS_NAME, false)
                    .await?;
                if socks {
                    socks5_connect(
                        stream,
                        &Destination::Domain("remote.invalid".into()),
                        443,
                        Some((b"bob", b"pwd")),
                    )
                    .await
                } else {
                    http_connect(
                        stream,
                        &Destination::Domain("remote.invalid".into()),
                        443,
                        &[],
                        Some(("bob", "pwd")),
                    )
                    .await
                }
            });
            pending.await.unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            server.await.unwrap();
        }
    })
    .await
    .expect("cancelling HTTP/SOCKS over TLS must release the established transport");
}
