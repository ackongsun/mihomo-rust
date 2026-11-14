//! Kernel liveness checks release disconnected peers without expiring healthy
//! idle streams or adding one timer/task per connection.
use std::io;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::io::Interest;
use tokio::net::TcpStream;

const ERROR_RECHECK: Duration = Duration::from_millis(250);

/// Wait for a terminal kernel error without reading data or treating a legal
/// write half-close as disconnection. The caller owns cancellation/deadlines.
pub async fn wait_for_error(stream: &TcpStream) -> io::Result<()> {
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    stream.ready(Interest::ERROR).await?;
    loop {
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
        // Another operation may have consumed SO_ERROR while ERROR readiness
        // remains cached. Avoid spinning on that event or faking WouldBlock.
        // Healthy sockets create no timer; only this exceptional path polls.
        tokio::time::sleep(ERROR_RECHECK).await;
    }
}

/// Apply kernel keepalive and bounded unacknowledged-write detection.
pub fn configure(stream: &TcpStream) -> io::Result<()> {
    let socket = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    ))]
    let keepalive = keepalive.with_retries(4);
    socket.set_tcp_keepalive(&keepalive)?;
    // Bound unacknowledged writes as well as keepalive probes. This does not
    // impose a lifetime limit on an idle peer that still acknowledges probes.
    #[cfg(target_os = "linux")]
    socket.set_tcp_user_timeout(Some(Duration::from_secs(90)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configures_kernel_liveness_on_connected_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        for stream in [&client, &server] {
            configure(stream).unwrap();
            let socket = SockRef::from(stream);
            assert!(socket.keepalive().unwrap());
            assert_eq!(
                socket.tcp_keepalive_time().unwrap(),
                Duration::from_secs(60)
            );
            assert_eq!(
                socket.tcp_keepalive_interval().unwrap(),
                Duration::from_secs(15)
            );
            #[cfg(target_os = "linux")]
            assert_eq!(
                socket.tcp_user_timeout().unwrap(),
                Some(Duration::from_secs(90))
            );
        }
    }
}
