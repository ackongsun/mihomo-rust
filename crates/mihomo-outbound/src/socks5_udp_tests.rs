use super::*;
use mihomo_protocol::encode_socks5_reply;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::net::TcpListener;

const CLIENT_REQUEST: [u8; 10] = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];

async fn read_udp_request(socket: &mut TcpStream) {
    let mut request = [0; 10];
    socket.read_exact(&mut request).await.unwrap();
    assert_eq!(request, CLIENT_REQUEST);
}

async fn no_auth(socket: &mut TcpStream) {
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).await.unwrap();
    read_udp_request(socket).await;
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

#[tokio::test]
async fn udp_handshake_preserves_each_bound_family_and_control_bytes_without_preread() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for bound in [
            Destination::Ip(Ipv4Addr::LOCALHOST.into()),
            Destination::Ip(Ipv4Addr::UNSPECIFIED.into()),
            Destination::Ip(Ipv6Addr::LOCALHOST.into()),
            Destination::Ip(Ipv6Addr::UNSPECIFIED.into()),
            Destination::Domain("relay.integration.test".into()),
        ] {
            let (client, mut server) = pair().await;
            let response = encode_socks5_reply(0, &bound, 32001).unwrap();
            let server = tokio::spawn(async move {
                no_auth(&mut server).await;
                let mut combined = response.as_bytes().to_vec();
                combined.extend_from_slice(b"control-early");
                server.write_all(&combined).await.unwrap();
                let mut upload = [0; 4];
                server.read_exact(&mut upload).await.unwrap();
                assert_eq!(&upload, b"ping");
            });
            let mut opened = socks5_udp_associate(client, None).await.unwrap();
            assert_eq!(opened.bound, bound);
            assert_eq!(opened.port, 32001);
            let mut early = [0; 13];
            opened.control.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"control-early");
            opened.control.write_all(b"ping").await.unwrap();
            server.await.unwrap();
        }
    })
    .await
    .expect("UDP handshake must preserve the complete BND and control ownership");
}

#[tokio::test]
async fn udp_authentication_and_bound_reply_survive_every_reply_split() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let bound = Destination::Domain("relay.integration.test".into());
        let encoded = encode_socks5_reply(0, &bound, 32002).unwrap();
        for split in 1..encoded.len() {
            let (client, mut server) = pair().await;
            let response = encoded.as_bytes().to_vec();
            let server = tokio::spawn(async move {
                let mut greeting = [0; 3];
                server.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 2]);
                server.write_all(&[5]).await.unwrap();
                tokio::task::yield_now().await;
                server.write_all(&[2]).await.unwrap();
                let mut auth = [0; 9];
                server.read_exact(&mut auth).await.unwrap();
                assert_eq!(&auth, b"\x01\x03bob\x03pwd");
                server.write_all(&[1]).await.unwrap();
                tokio::task::yield_now().await;
                server.write_all(&[0]).await.unwrap();
                read_udp_request(&mut server).await;
                server.write_all(&response[..split]).await.unwrap();
                tokio::task::yield_now().await;
                server.write_all(&response[split..]).await.unwrap();
            });
            let opened = socks5_udp_associate(client, Some((b"bob", b"pwd")))
                .await
                .unwrap();
            assert_eq!(opened.bound, bound);
            assert_eq!(opened.port, 32002);
            server.await.unwrap();
        }
    })
    .await
    .expect("fragmented UDP method/auth/BND replies must complete");
}

#[tokio::test]
async fn udp_configured_credentials_allow_go_compatible_no_auth_fallback() {
    let (client, mut server) = pair().await;
    let server = tokio::spawn(async move {
        let mut greeting = [0; 3];
        server.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        server.write_all(&[5, 0]).await.unwrap();
        read_udp_request(&mut server).await;
        server
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x7d, 0x03])
            .await
            .unwrap();
    });
    let opened = socks5_udp_associate(client, Some((b"bob", b"pwd")))
        .await
        .unwrap();
    assert_eq!(opened.port, 32003);
    server.await.unwrap();
}

#[tokio::test]
async fn udp_denials_keep_all_rep_error_mappings() {
    for (rep, kind) in [
        (1, io::ErrorKind::Other),
        (2, io::ErrorKind::PermissionDenied),
        (3, io::ErrorKind::NetworkUnreachable),
        (4, io::ErrorKind::HostUnreachable),
        (5, io::ErrorKind::ConnectionRefused),
        (6, io::ErrorKind::TimedOut),
        (7, io::ErrorKind::Unsupported),
        (8, io::ErrorKind::AddrNotAvailable),
    ] {
        let (client, mut server) = pair().await;
        let server = tokio::spawn(async move {
            no_auth(&mut server).await;
            server.write_all(&[5, rep, 0, 1]).await.unwrap();
        });
        assert_eq!(
            socks5_udp_associate(client, None).await.unwrap_err().kind(),
            kind
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn udp_invalid_bound_headers_and_zero_port_are_rejected() {
    for reply in [
        vec![4, 0, 0, 1],
        vec![5, 0, 1, 1],
        vec![5, 9, 0, 1],
        vec![5, 0, 0, 2],
        vec![5, 0, 0, 1, 127, 0, 0, 1, 0, 0],
        vec![5, 0, 0, 3, 0, 0x7d, 1],
        vec![5, 0, 0, 3, 1, 0xff, 0x7d, 1],
        vec![5, 0, 0, 3, 3, b'a', 0, b'b', 0x7d, 1],
    ] {
        let (client, mut server) = pair().await;
        let server = tokio::spawn(async move {
            no_auth(&mut server).await;
            server.write_all(&reply).await.unwrap();
        });
        assert_eq!(
            socks5_udp_associate(client, None).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn udp_method_and_authentication_failures_reject_before_associate_request() {
    for (method, credentials, auth_reply, kind) in [
        ([5, 255], None, None, io::ErrorKind::PermissionDenied),
        ([4, 0], None, None, io::ErrorKind::InvalidData),
        ([5, 1], None, None, io::ErrorKind::InvalidData),
        ([5, 2], None, None, io::ErrorKind::InvalidData),
        (
            [5, 2],
            Some((b"bob".as_slice(), b"pwd".as_slice())),
            Some([1, 1]),
            io::ErrorKind::PermissionDenied,
        ),
        (
            [5, 2],
            Some((b"bob".as_slice(), b"pwd".as_slice())),
            Some([2, 0]),
            io::ErrorKind::InvalidData,
        ),
    ] {
        let (client, mut server) = pair().await;
        let server = tokio::spawn(async move {
            let mut greeting = [0; 3];
            server.read_exact(&mut greeting).await.unwrap();
            server.write_all(&method).await.unwrap();
            if let Some(reply) = auth_reply {
                let mut auth = [0; 9];
                server.read_exact(&mut auth).await.unwrap();
                server.write_all(&reply).await.unwrap();
            }
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        });
        assert_eq!(
            socks5_udp_associate(client, credentials)
                .await
                .unwrap_err()
                .kind(),
            kind
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn udp_oversized_credentials_fail_before_any_wire_io() {
    let oversized = [b'x'; 256];
    for (username, password) in [
        (&oversized[..], b"p".as_slice()),
        (b"u".as_slice(), &oversized[..]),
    ] {
        let (client, mut server) = pair().await;
        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(2),
                socks5_udp_associate(client, Some((username, password))),
            )
            .await
            .expect("oversized credentials must fail before reading a method reply")
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn cancelling_udp_handshake_closes_control_in_every_stage() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for stage in 0..4 {
            let (client, mut server) = pair().await;
            let task =
                tokio::spawn(
                    async move { socks5_udp_associate(client, Some((b"bob", b"pwd"))).await },
                );
            let mut greeting = [0; 3];
            server.read_exact(&mut greeting).await.unwrap();
            if stage >= 1 {
                server.write_all(&[5, 2]).await.unwrap();
                let mut auth = [0; 9];
                server.read_exact(&mut auth).await.unwrap();
            }
            if stage >= 2 {
                server.write_all(&[1, 0]).await.unwrap();
                read_udp_request(&mut server).await;
            }
            if stage >= 3 {
                server.write_all(&[5, 0, 0, 3, 3, b'a']).await.unwrap();
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            match server.read(&mut [0]).await {
                Ok(count) => assert_eq!(count, 0),
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset),
            }
        }
    })
    .await
    .expect("cancelling an incomplete UDP association must release its control socket");
}

#[tokio::test]
async fn udp_truncated_bound_reply_is_a_connection_reset() {
    for reply in [
        vec![],
        vec![5],
        vec![5, 0, 0],
        vec![5, 0, 0, 1, 127],
        vec![5, 0, 0, 3, 4, b'a'],
    ] {
        let (client, mut server) = pair().await;
        let server = tokio::spawn(async move {
            no_auth(&mut server).await;
            server.write_all(&reply).await.unwrap();
        });
        assert_eq!(
            socks5_udp_associate(client, None).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        server.await.unwrap();
    }
}
