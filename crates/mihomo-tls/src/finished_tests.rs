//! A valid certificate/CV must not authorize a forged TLS Finished. Secrets
//! from this synthetic in-process server stay in memory and are never logged.

use std::fmt;
use std::io::{self, Cursor};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ring::{aead, hkdf};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, KeyLog, RootCertStore, ServerConfig, ServerConnection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[derive(Default)]
struct EphemeralSecret(Mutex<Option<Vec<u8>>>);

impl fmt::Debug for EphemeralSecret {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("EphemeralFinishedFixture")
    }
}

impl KeyLog for EphemeralSecret {
    fn log(&self, label: &str, _random: &[u8], secret: &[u8]) {
        if label == "SERVER_HANDSHAKE_TRAFFIC_SECRET" {
            *self.0.lock().unwrap() = Some(secret.to_vec());
        }
    }

    fn will_log(&self, label: &str) -> bool {
        label == "SERVER_HANDSHAKE_TRAFFIC_SECRET"
    }
}

struct OutputLength(usize);
impl hkdf::KeyType for OutputLength {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(secret: &[u8], label: &[u8], size: usize) -> Vec<u8> {
    let mut info = (size as u16).to_be_bytes().to_vec();
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut output = vec![0; size];
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret)
        .expand(&[&info], OutputLength(size))
        .unwrap()
        .fill(&mut output)
        .unwrap();
    output
}

fn replace_finished(flight: &mut [u8], secret: &[u8]) {
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, &expand(secret, b"key", 16)).unwrap(),
    );
    let iv: [u8; 12] = expand(secret, b"iv", 12).try_into().unwrap();
    let mut offset = 0;
    let mut sequence = 0u64;
    let mut replacements = 0;
    while offset < flight.len() {
        let header: [u8; 5] = flight[offset..offset + 5].try_into().unwrap();
        let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let wire = &mut flight[offset + 5..offset + 5 + size];
        if header[0] == 23 {
            let mut nonce = iv;
            for (byte, counter) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
                *byte ^= counter;
            }
            sequence += 1;
            let mut plain = wire.to_vec();
            let length = key
                .open_in_place(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(header),
                    &mut plain,
                )
                .unwrap()
                .len();
            plain.truncate(length);
            let content_end = plain.iter().rposition(|byte| *byte != 0).unwrap();
            assert_eq!(plain[content_end], 22, "fixture sends handshake records");
            let mut message = 0;
            while message < content_end {
                let length = (usize::from(plain[message + 1]) << 16)
                    | (usize::from(plain[message + 2]) << 8)
                    | usize::from(plain[message + 3]);
                assert!(message + 4 + length <= content_end);
                if plain[message] == 20 {
                    assert_eq!(length, 32);
                    plain[message + 4] ^= 1;
                    replacements += 1;
                }
                message += 4 + length;
            }
            key.seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(header),
                &mut plain,
            )
            .unwrap();
            assert_eq!(plain.len(), wire.len());
            wire.copy_from_slice(&plain);
        }
        offset += 5 + size;
    }
    assert_eq!(
        replacements, 1,
        "mutate only the server Finished verify data"
    );
}

async fn server_flight(
    mut socket: TcpStream,
    mut tls: ServerConnection,
    secret: Arc<EphemeralSecret>,
    corrupt: bool,
) -> io::Result<bool> {
    let mut header = [0; 5];
    socket.read_exact(&mut header).await?;
    let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
    assert!(size < 16384);
    let mut hello = header.to_vec();
    hello.resize(5 + size, 0);
    socket.read_exact(&mut hello[5..]).await?;
    tls.read_tls(&mut Cursor::new(hello))?;
    tls.process_new_packets().map_err(io::Error::other)?;
    let mut flight = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut flight)?;
    }
    assert!(flight.len() < 16384);
    if corrupt {
        let secret = secret.0.lock().unwrap().take().unwrap();
        replace_finished(&mut flight, &secret);
    }
    socket.write_all(&flight).await?;
    socket.flush().await?;
    // Keep the peer open until Client Finished or the failing client's EOF.
    while tls.is_handshaking() {
        let mut input = [0; 4096];
        let size = socket.read(&mut input).await?;
        if size == 0 {
            return Ok(false);
        }
        tls.read_tls(&mut Cursor::new(&input[..size]))?;
        if tls.process_new_packets().is_err() {
            return Ok(false);
        }
    }
    Ok(true)
}

#[tokio::test]
async fn authenticated_certificate_and_valid_record_tags_do_not_bypass_server_finished() {
    for corrupt in [false, true] {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["finished.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut provider = rustls::crypto::ring::default_provider();
        provider
            .cipher_suites
            .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        let provider = Arc::new(provider);
        let secret = Arc::new(EphemeralSecret::default());
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        server.key_log = secret.clone();
        server.send_tls13_tickets = 0;
        let mut roots = RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.resumption = rustls::client::Resumption::disabled();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let tls = ClientConnection::new(
            Arc::new(client),
            ServerName::try_from("finished.test").unwrap(),
        )
        .unwrap();
        let (sent, done) = oneshot::channel();
        let client = async {
            let connection = crate::connect(socket, tls).await;
            assert_eq!(connection.is_ok(), !corrupt);
            assert_eq!(done.await.unwrap(), !corrupt);
            drop(connection);
        };
        let server = async {
            let accepted = server_flight(
                peer,
                ServerConnection::new(Arc::new(server)).unwrap(),
                secret,
                corrupt,
            )
            .await
            .unwrap();
            let _ = sent.send(accepted);
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }
}
