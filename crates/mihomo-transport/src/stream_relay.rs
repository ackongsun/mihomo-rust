//! Protocol-neutral bidirectional TCP relay.
//!
//! Behavioral counterpart of mihomo-cpp `//src/transport/stream_relay`: bytes
//! flow both ways until one side reaches EOF, whose half-close is propagated
//! to the peer's write side, and both byte counts are reported.

use std::io;

use tokio::io::{AsyncRead, AsyncWrite};

/// Byte counts of one completed relay.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayStats {
    /// Bytes relayed from the client to the upstream.
    pub upload_bytes: u64,
    /// Bytes relayed from the upstream to the client.
    pub download_bytes: u64,
}

/// Relay bytes between `client` and `upstream` in both directions.
///
/// [`tokio::io::copy_bidirectional`] shuts down the opposite write side when
/// one side reaches EOF, so an orderly client shutdown reaches the upstream
/// and the upstream's close reaches back (half-close propagation). Both
/// owned streams are dropped when the relay completes, fails, or is cancelled.
/// Generic async streams include TCP sockets and established proxy tunnels.
pub async fn relay_bidirectional<A, B>(mut client: A, mut upstream: B) -> io::Result<RelayStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (upload_bytes, download_bytes) =
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(RelayStats {
        upload_bytes,
        download_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// Start an echo server and return its address; every accepted connection
    /// is echoed back until the peer closes.
    async fn echo_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    loop {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(count) => {
                                if stream.write_all(&buffer[..count]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        address
    }

    #[tokio::test]
    async fn relay_echoes_upload_back_as_download() {
        // Loopback pair: one end is the relay "client", the other is driven by
        // the test.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pair_address = listener.local_addr().unwrap();
        let client = TcpStream::connect(pair_address).await.unwrap();
        let (mut test_peer, _) = listener.accept().await.unwrap();

        let upstream_address = echo_server().await;
        let upstream = TcpStream::connect(upstream_address).await.unwrap();

        let relay = tokio::spawn(relay_bidirectional(client, upstream));

        // Push bytes through the relay: test peer -> relay -> echo server ->
        // relay -> test peer.
        let payload = b"hello through the relay";
        test_peer.write_all(payload).await.unwrap();
        let mut echoed = [0u8; 64];
        let count = test_peer.read(&mut echoed).await.unwrap();
        assert_eq!(&echoed[..count], payload);

        // Half-close the test side; the relay propagates EOF and completes
        // with matching counts.
        test_peer.shutdown().await.unwrap();
        let stats = tokio::time::timeout(Duration::from_secs(5), relay)
            .await
            .expect("relay must finish after half-close")
            .unwrap()
            .expect("relay must succeed");
        assert_eq!(stats.upload_bytes, payload.len() as u64);
        assert_eq!(stats.download_bytes, payload.len() as u64);
    }

    #[tokio::test]
    async fn relay_propagates_upstream_close() {
        // An upstream that closes immediately: the client side must observe
        // EOF without hanging.
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((stream, _)) = upstream_listener.accept().await else {
                return;
            };
            drop(stream); // immediate close
        });

        let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pair_address = client_listener.local_addr().unwrap();
        let client = TcpStream::connect(pair_address).await.unwrap();
        let (mut test_peer, _) = client_listener.accept().await.unwrap();
        let upstream = TcpStream::connect(upstream_address).await.unwrap();

        let relay = tokio::spawn(relay_bidirectional(client, upstream));
        let mut buffer = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(5), test_peer.read(&mut buffer))
            .await
            .expect("client must observe upstream close");
        assert!(matches!(read, Ok(0) | Err(_)));
        // copy_bidirectional also waits for the client side to reach EOF; the
        // test peer must close its end for the relay to complete.
        drop(test_peer);
        tokio::time::timeout(Duration::from_secs(5), relay)
            .await
            .expect("relay must complete after both sides close")
            .expect("relay task must not panic")
            .expect("relay must succeed");
    }

    #[tokio::test]
    async fn relay_fails_when_upstream_unreachable() {
        // A port nothing listens on: connect fails before the relay starts.
        let result = TcpStream::connect("127.0.0.1:1").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn relay_handles_partial_writes_and_half_close_on_generic_streams() {
        let (mut peer, client) = tokio::io::duplex(1);
        let (upstream, mut target) = tokio::io::duplex(3);
        let upload = vec![0x5a; 4097];
        let download = vec![0xa5; 2051];
        let expected_upload = upload.clone();
        let expected_download = download.clone();

        let stats = tokio::time::timeout(Duration::from_secs(5), async move {
            let relay = tokio::spawn(relay_bidirectional(client, upstream));
            let target = tokio::spawn(async move {
                let mut received = Vec::new();
                target.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, expected_upload);
                target.write_all(&download).await.unwrap();
                target.shutdown().await.unwrap();
            });
            peer.write_all(&upload).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected_download);
            target.await.unwrap();
            relay.await.unwrap().unwrap()
        })
        .await
        .expect("partial writes and the client half-close must not deadlock");

        assert_eq!(stats.upload_bytes, 4097);
        assert_eq!(stats.download_bytes, 2051);
    }
}
