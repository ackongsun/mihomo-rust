//! SOCKS5 client-side dial handshake.
//!
//! Functional port of mihomo-cpp `//src/outbound/socks5_outbound.cc`'s opening
//! phase: offer no-auth or RFC 1929 username/password (never both), negotiate,
//! authenticate when the server demands it, send CONNECT or UDP ASSOCIATE,
//! and verify the reply. Instead of cpp's nonblocking pump state machine this uses plain
//! sequential async I/O with exact-sized reads, so tunnel payload is never
//! pre-read and the established stream needs no replay prefix.
//!
//! Error semantics match cpp: a server that accepts no offered method or
//! rejects credentials fails with [`io::ErrorKind::PermissionDenied`] (EACCES),
//! REP 1-8 denials map to the documented errno equivalents, and structural
//! wire violations fail with [`io::ErrorKind::InvalidData`] (EPROTO). A peer
//! that closes mid-handshake surfaces as [`io::ErrorKind::ConnectionReset`]
//! (cpp's ECONNRESET). There is no built-in handshake deadline, matching cpp's
//! channel; callers may wrap with `tokio::time::timeout`.

use std::io;

use mihomo_common::Destination;
use mihomo_protocol::{
    encode_auth_request, encode_greeting, encode_socks5_connect_request,
    encode_socks5_udp_associate_request, parse_connect_reply, ConnectReply, Parse, ReplyCode,
    Socks5Header, MAX_SOCKS5_HEADER, SOCKS5_NO_AUTH, SOCKS5_PASSWORD,
};
use mihomo_transport::ProxyStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpStream;

use crate::tunnel_stream::TunnelStream;

/// Rewrite the `UnexpectedEof` tokio reports for truncated exact reads into
/// cpp's ECONNRESET semantics for a peer that closed mid-handshake.
fn eof_as_reset(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            "proxy closed during SOCKS5 handshake",
        )
    } else {
        error
    }
}

/// Map a REP 1-8 denial to its errno equivalent, matching cpp's `ReplyError`.
fn denial_error(code: ReplyCode) -> io::Error {
    let kind = match code {
        ReplyCode::GeneralFailure => io::ErrorKind::Other, // EIO
        ReplyCode::NotAllowed => io::ErrorKind::PermissionDenied, // EACCES
        ReplyCode::NetworkUnreachable => io::ErrorKind::NetworkUnreachable,
        ReplyCode::HostUnreachable => io::ErrorKind::HostUnreachable,
        ReplyCode::ConnectionRefused => io::ErrorKind::ConnectionRefused,
        ReplyCode::TtlExpired => io::ErrorKind::TimedOut,
        ReplyCode::CommandNotSupported => io::ErrorKind::Unsupported,
        ReplyCode::AddressTypeNotSupported => io::ErrorKind::AddrNotAvailable,
    };
    io::Error::new(kind, format!("SOCKS5 request denied: {code:?}"))
}

/// Run the SOCKS5 handshake on `stream` and return the established tunnel.
///
/// `credentials` enables the password greeting and authentication; an empty
/// username is treated as no credentials, matching cpp's
/// `has_credentials_(!username.empty())`. Credential fields over 255 bytes
/// fail before touching the wire.
pub async fn socks5_connect(
    stream: impl Into<ProxyStream>,
    destination: &Destination,
    port: u16,
    credentials: Option<(&[u8], &[u8])>,
) -> io::Result<TunnelStream> {
    let mut stream = stream.into();
    negotiate(&mut stream, credentials).await?;
    let request = encode_socks5_connect_request(destination, port).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 destination cannot be encoded",
        )
    })?;
    request_reply(&mut stream, &request).await?;
    Ok(TunnelStream::new(stream, Vec::new()))
}

/// An authenticated UDP association's control socket and advertised relay.
/// The owning layer resolves domain BND addresses, interprets unspecified IPs,
/// and closes its UDP channel when `control` reaches EOF or is dropped.
#[derive(Debug)]
pub struct Socks5UdpHandshake {
    pub control: ProxyStream,
    pub bound: Destination,
    pub port: u16,
}

/// Negotiate UDP ASSOCIATE without performing DNS or allocating a UDP socket.
/// BND port zero is rejected; domain and unspecified BND addresses are returned
/// unchanged for the owning layer. Reads consume exactly the reply, preserving
/// subsequent control bytes. A caller owns setup deadlines and cancellation.
/// Credential limits and method fallback match [`socks5_connect`].
pub async fn socks5_udp_associate(
    stream: impl Into<ProxyStream>,
    credentials: Option<(&[u8], &[u8])>,
) -> io::Result<Socks5UdpHandshake> {
    let mut stream = stream.into();
    negotiate(&mut stream, credentials).await?;
    let (bound, port) = request_reply(&mut stream, &encode_socks5_udp_associate_request()).await?;
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 UDP relay port is zero",
        ));
    }
    Ok(Socks5UdpHandshake {
        control: stream,
        bound,
        port,
    })
}

async fn negotiate(
    stream: &mut ProxyStream,
    credentials: Option<(&[u8], &[u8])>,
) -> io::Result<()> {
    let credentials = credentials.filter(|(username, _)| !username.is_empty());
    let auth_request = credentials
        .map(|(username, password)| {
            encode_auth_request(username, password).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SOCKS5 credential field exceeds 255 bytes",
                )
            })
        })
        .transpose()?;

    stream
        .write_all(&encode_greeting(credentials.is_some()))
        .await?;

    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.map_err(eof_as_reset)?;
    if reply[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 method reply has a wrong version",
        ));
    }
    match reply[1] {
        SOCKS5_NO_AUTH => {}
        SOCKS5_PASSWORD => {
            let Some(request) = auth_request else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SOCKS5 server demanded credentials but none were configured",
                ));
            };
            stream.write_all(&request).await?;
            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .await
                .map_err(eof_as_reset)?;
            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                let kind = if auth_reply[1] != 0 {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::InvalidData
                };
                return Err(io::Error::new(kind, "SOCKS5 authentication failed"));
            }
        }
        0xFF => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 server accepted none of the offered methods",
            ));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 server selected an unexpected method",
            ));
        }
    }
    Ok(())
}

async fn request_reply(
    stream: &mut ProxyStream,
    request: &Socks5Header,
) -> io::Result<(Destination, u16)> {
    stream.write_all(request.as_bytes()).await?;

    // cpp judges the reply only once four bytes (VER REP RSV ATYP) are in.
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(eof_as_reset)?;
    if head[0] != 0x05 || head[2] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 reply has a wrong version or reserved field",
        ));
    }
    if head[1] != 0x00 {
        return Err(match ReplyCode::from_byte(head[1]) {
            Some(code) => denial_error(code),
            None => io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 reply has an unknown REP code",
            ),
        });
    }

    // Read exactly the bound address so early tunnel payload stays in the
    // socket; the assembled reply then goes through the shared codec, which
    // also enforces the UTF-8 domain tightening.
    let mut reply = [0u8; MAX_SOCKS5_HEADER];
    reply[..4].copy_from_slice(&head);
    let mut filled = 4usize;
    if head[3] == 0x03 {
        stream
            .read_exact(&mut reply[filled..filled + 1])
            .await
            .map_err(eof_as_reset)?;
        filled += 1;
    }
    let address_tail = match head[3] {
        0x01 => 6,
        0x03 => usize::from(reply[4]) + 2,
        0x04 => 18,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 reply has an unknown address type",
            ));
        }
    };
    let total = filled + address_tail;
    stream
        .read_exact(&mut reply[filled..total])
        .await
        .map_err(eof_as_reset)?;
    match parse_connect_reply(&reply[..total]) {
        Parse::Ready((ConnectReply::Granted { bound, port }, consumed)) if consumed == total => {
            Ok((bound, port))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 reply has a malformed bound address",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::net::TcpListener;

    const GRANTED: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

    fn domain(name: &str) -> Destination {
        Destination::Domain(name.to_string())
    }

    fn ip_v4(octets: [u8; 4]) -> Destination {
        Destination::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
    }

    /// Read and validate the client's CONNECT request, then send a granted reply.
    async fn finish_connect_phases(socket: &mut TcpStream, granted_reply: &[u8]) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut head = [0u8; 4];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..3], &[0x05, 0x01, 0x00]);
            let address_bytes = match head[3] {
                0x01 => 6,
                0x03 => {
                    let mut length = [0u8; 1];
                    socket.read_exact(&mut length).await.unwrap();
                    usize::from(length[0]) + 2
                }
                0x04 => 18,
                _ => unreachable!("client must send a known ATYP"),
            };
            let mut address = vec![0u8; address_bytes];
            socket.read_exact(&mut address).await.unwrap();
            socket.write_all(granted_reply).await.unwrap();
        })
        .await
        .expect("the fixture must consume exactly one CONNECT frame");
    }

    #[tokio::test]
    async fn no_auth_tunnel_relays_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            finish_connect_phases(&mut socket, &GRANTED).await;
            let mut data = [0u8; 4];
            socket.read_exact(&mut data).await.unwrap();
            socket.write_all(&data).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let mut tunnel = socks5_connect(stream, &domain("example.com"), 443, None)
            .await
            .unwrap();
        tunnel.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        tunnel.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn password_auth_succeeds_with_matching_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x02]);
            socket.write_all(&[0x05, 0x02]).await.unwrap();
            let mut head = [0u8; 2];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(head, [0x01, 0x03]);
            let mut user = [0u8; 3];
            socket.read_exact(&mut user).await.unwrap();
            assert_eq!(&user, b"bob");
            let mut pass_len = [0u8; 1];
            socket.read_exact(&mut pass_len).await.unwrap();
            let mut pass = vec![0u8; usize::from(pass_len[0])];
            socket.read_exact(&mut pass).await.unwrap();
            assert_eq!(&pass, b"secret");
            socket.write_all(&[0x01, 0x00]).await.unwrap();
            finish_connect_phases(&mut socket, &GRANTED).await;
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let tunnel = socks5_connect(
            stream,
            &domain("example.com"),
            443,
            Some((b"bob", b"secret")),
        )
        .await
        .unwrap();
        assert_eq!(tunnel.prefix_remaining(), 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn auth_rejection_maps_to_permission_denied() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x02]);
            socket.write_all(&[0x05, 0x02]).await.unwrap();
            let mut head = [0u8; 2];
            socket.read_exact(&mut head).await.unwrap();
            socket.write_all(&[0x01, 0x01]).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(
            stream,
            &domain("example.com"),
            443,
            Some((b"bob", b"wrong")),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn auth_wrong_version_maps_to_invalid_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[0x05, 0x02]).await.unwrap();
            let mut head = [0u8; 2];
            socket.read_exact(&mut head).await.unwrap();
            socket.write_all(&[0x02, 0x00]).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(
            stream,
            &domain("example.com"),
            443,
            Some((b"bob", b"secret")),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn password_selected_without_credentials_is_a_protocol_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            socket.write_all(&[0x05, 0x02]).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(stream, &domain("example.com"), 443, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn no_acceptable_method_maps_to_permission_denied() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[0x05, 0xFF]).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(stream, &domain("example.com"), 443, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_method_reply_version_is_a_protocol_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[0x04, 0x00]).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(stream, &domain("example.com"), 443, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn connect_denial_maps_each_rep_code() {
        let cases: [(u8, io::ErrorKind, &str); 8] = [
            (0x01, io::ErrorKind::Other, "GeneralFailure"),
            (0x02, io::ErrorKind::PermissionDenied, "NotAllowed"),
            (
                0x03,
                io::ErrorKind::NetworkUnreachable,
                "NetworkUnreachable",
            ),
            (0x04, io::ErrorKind::HostUnreachable, "HostUnreachable"),
            (0x05, io::ErrorKind::ConnectionRefused, "ConnectionRefused"),
            (0x06, io::ErrorKind::TimedOut, "TtlExpired"),
            (0x07, io::ErrorKind::Unsupported, "CommandNotSupported"),
            (
                0x08,
                io::ErrorKind::AddrNotAvailable,
                "AddressTypeNotSupported",
            ),
        ];
        for (rep, kind, name) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut greeting = [0u8; 3];
                socket.read_exact(&mut greeting).await.unwrap();
                socket.write_all(&[0x05, 0x00]).await.unwrap();
                let mut head = [0u8; 4];
                socket.read_exact(&mut head).await.unwrap();
                assert_eq!(&head[..3], &[0x05, 0x01, 0x00]);
                socket.write_all(&[0x05, rep, 0x00, 0x01]).await.unwrap();
            });
            let stream = TcpStream::connect(server_addr).await.unwrap();
            let error = socks5_connect(stream, &domain("example.com"), 443, None)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), kind, "REP {rep:#04x}");
            assert!(
                error.to_string().contains(name),
                "message must name the REP: {error}"
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn malformed_connect_reply_is_a_protocol_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 4];
            socket.read_exact(&mut head).await.unwrap();
            // Wrong reply version.
            socket
                .write_all(&[0x04, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(stream, &domain("example.com"), 443, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 4];
            socket.read_exact(&mut head).await.unwrap();
            // Unknown address type in an otherwise granted reply.
            socket.write_all(&[0x05, 0x00, 0x00, 0x02]).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(stream, &domain("example.com"), 443, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn early_tunnel_payload_is_delivered_after_the_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 4];
            socket.read_exact(&mut head).await.unwrap();
            let mut address = [0u8; 6];
            socket.read_exact(&mut address).await.unwrap();
            socket.write_all(&GRANTED).await.unwrap();
            socket.write_all(b"early").await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let mut tunnel = socks5_connect(stream, &ip_v4([1, 2, 3, 4]), 443, None)
            .await
            .unwrap();
        let mut data = [0u8; 5];
        tunnel.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"early");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn empty_username_offers_no_authentication() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            finish_connect_phases(&mut socket, &GRANTED).await;
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let tunnel = socks5_connect(stream, &domain("example.com"), 443, Some((b"", b"x")))
            .await
            .unwrap();
        assert_eq!(tunnel.prefix_remaining(), 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_credentials_fail_before_any_handshake_bytes() {
        let long_username = vec![b'u'; 256];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // The documented credential bound is checked before greeting I/O.
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(
            stream,
            &domain("example.com"),
            443,
            Some((&long_username, b"p")),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn port_zero_is_rejected_before_the_connect_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            // The client must fail locally and close without a CONNECT request.
            let mut head = [0u8; 4];
            assert!(socket.read_exact(&mut head).await.is_err());
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(stream, &domain("example.com"), 0, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn peer_close_during_handshake_maps_to_connection_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            drop(socket);
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        let error = socks5_connect(stream, &domain("example.com"), 443, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn domain_destination_is_sent_verbatim_in_the_connect_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 4];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..3], &[0x05, 0x01, 0x00]);
            assert_eq!(head[3], 0x03);
            let mut length = [0u8; 1];
            socket.read_exact(&mut length).await.unwrap();
            let mut address = vec![0u8; usize::from(length[0]) + 2];
            socket.read_exact(&mut address).await.unwrap();
            assert_eq!(&address[..11], b"example.com");
            assert_eq!(&address[11..], &[0x01, 0xBB]);
            socket.write_all(&GRANTED).await.unwrap();
        });
        let stream = TcpStream::connect(server_addr).await.unwrap();
        socks5_connect(stream, &domain("example.com"), 443, None)
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[test]
    fn denial_errors_name_their_rep_code() {
        let error = denial_error(ReplyCode::ConnectionRefused);
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(error.to_string().contains("ConnectionRefused"));
    }
}

#[cfg(test)]
#[path = "socks5_udp_tests.rs"]
mod udp_tests;
