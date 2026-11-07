//! Destination-aware TCP dialing.
//!
//! Behavioral counterpart of mihomo-cpp `//src/outbound/async_tcp_dial` for
//! the simple case: IP literals connect directly, domains resolve through the
//! tokio resolver (`getaddrinfo`) before connecting. Scheduling, retries and
//! deadline heaps arrive with the outbound adapter batch.

use std::io;

use mihomo_common::Destination;
use tokio::net::TcpStream;

/// Connect to `destination:port`.
///
/// Port zero is rejected with [`io::ErrorKind::InvalidInput`]. A [`Destination::Ip`]
/// connects directly; a [`Destination::Domain`] resolves first (the caller is
/// responsible for any DNS policy).
pub async fn connect_destination(destination: &Destination, port: u16) -> io::Result<TcpStream> {
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination port is zero",
        ));
    }
    match destination {
        Destination::Ip(ip) => TcpStream::connect((*ip, port)).await,
        Destination::Domain(name) => TcpStream::connect((name.as_str(), port)).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    async fn listener_address() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                drop(stream);
            }
        });
        address
    }

    #[tokio::test]
    async fn connects_ip_literal() {
        let address = listener_address().await;
        let destination = Destination::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let stream = connect_destination(&destination, address.port())
            .await
            .unwrap();
        let peer = stream.peer_addr().unwrap();
        assert_eq!(peer.port(), address.port());
    }

    #[tokio::test]
    async fn connects_local_domain() {
        let address = listener_address().await;
        // "localhost" resolves through the tokio resolver; it never leaves the
        // machine.
        let destination = Destination::Domain("localhost".to_string());
        let stream = connect_destination(&destination, address.port())
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), address.port());
    }

    #[tokio::test]
    async fn rejects_port_zero_before_connecting() {
        let destination = Destination::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let error = connect_destination(&destination, 0).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn fails_when_nothing_listens() {
        // Port 1 is unassigned and nothing listens there.
        let destination = Destination::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let result =
            tokio::time::timeout(Duration::from_secs(5), connect_destination(&destination, 1))
                .await;
        assert!(result.is_err() || result.unwrap().is_err());
    }
}
