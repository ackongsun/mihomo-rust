//! Synthetic Reality authentication must not bypass TLS Finished validation.
//! Reuse the TLS record fixture's HKDF/AEAD construction; all synthetic
//! handshake secrets remain in memory, are redacted from Debug and zeroized.

use std::fmt;
use std::io::{self, Cursor};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ring::{aead, hkdf};
use rustls::{KeyLog, ServerConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

#[derive(Default)]
struct EphemeralSecret(Mutex<Option<Zeroizing<Vec<u8>>>>);

impl fmt::Debug for EphemeralSecret {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("EphemeralFinishedFixture")
    }
}

impl KeyLog for EphemeralSecret {
    fn log(&self, label: &str, _random: &[u8], secret: &[u8]) {
        if label == "SERVER_HANDSHAKE_TRAFFIC_SECRET" {
            *self.0.lock().unwrap() = Some(Zeroizing::new(secret.to_vec()));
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

fn expand(secret: &[u8], label: &[u8], size: usize) -> Zeroizing<Vec<u8>> {
    let mut info = (size as u16).to_be_bytes().to_vec();
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut output = Zeroizing::new(vec![0; size]);
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret)
        .expand(&[&info], OutputLength(size))
        .unwrap()
        .fill(&mut output)
        .unwrap();
    output
}

fn replace_finished(flight: &mut [u8], secret: &[u8], corrupt: bool) {
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, &expand(secret, b"key", 16)).unwrap(),
    );
    let iv: [u8; 12] = expand(secret, b"iv", 12).as_slice().try_into().unwrap();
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
                    if corrupt {
                        plain[message + 4] ^= 1;
                    }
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
    prefix: Vec<u8>,
) -> io::Result<bool> {
    tls.read_tls(&mut Cursor::new(prefix))?;
    tls.process_new_packets().map_err(io::Error::other)?;
    let mut flight = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut flight)?;
    }
    assert!(flight.len() < 16384);
    assert_eq!(
        tls.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        "fixture HKDF and AEAD match the negotiated suite"
    );
    let original = flight.clone();
    let handshake_secret = secret.0.lock().unwrap().take().unwrap();
    replace_finished(&mut flight, &handshake_secret, corrupt);
    assert_eq!(flight == original, !corrupt);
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
async fn reality_hmac_and_certificate_verify_do_not_bypass_finished() {
    for browser in ["chrome120", "firefox120"] {
        for corrupt in [false, true] {
            let secret = Arc::new(EphemeralSecret::default());
            let config = crate::RealityConfig::new(
                "example.test",
                &crate::tests::public_key(),
                "ab12",
                browser,
            )
            .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let socket = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let (tls, authentication) = crate::auth::connection(&config).unwrap();
            let (sent, done) = oneshot::channel();
            let client = async {
                let connection = mihomo_tls::connect(socket, tls).await;
                assert_eq!(connection.is_ok(), !corrupt, "{browser}/{corrupt}");
                if let Err(error) = &connection {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                }
                // The genuine Reality HMAC was accepted before the forged
                // Finished failed. It cannot alone make the stream usable.
                assert!(authentication.authenticated.load(Ordering::Acquire));
                assert_eq!(done.await.unwrap(), !corrupt);
                drop(connection);
            };
            let server = async {
                let (prefix, mut config) =
                    crate::tests::server_config(&mut peer, false, false, false)
                        .await
                        .unwrap();
                config.ignore_client_order = false;
                config.key_log = secret.clone();
                config.send_tls13_tickets = 0;
                let accepted = server_flight(
                    peer,
                    ServerConnection::new(Arc::new(config)).unwrap(),
                    secret,
                    corrupt,
                    prefix,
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
}
