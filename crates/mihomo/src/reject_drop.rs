//! Virtual DROP keeps half-closed peers until the original deadline, while
//! terminal kernel socket errors can release the connection owner early.

use std::future::Future;
use std::time::Duration;

use mihomo_transport::wait_for_tcp_error as wait_for_socket_error;
use tokio::net::TcpStream;

const DROP_DELAY: Duration = Duration::from_secs(60);

pub(crate) async fn until_cancelled(cancelled: impl Future<Output = ()>) {
    tokio::select! {
        biased;
        _ = cancelled => {}
        _ = tokio::time::sleep(DROP_DELAY) => {}
    }
}

/// Keep the original socket and its receive backpressure. No application bytes
/// are read, written or counted; a FIN alone cannot identify a full disconnect.
pub(crate) async fn wait(socket: TcpStream, cancelled: impl Future<Output = ()>) {
    tokio::select! {
        biased;
        _ = until_cancelled(cancelled) => {}
        _ = wait_for_socket_error(&socket) => {}
    }
    drop(socket);
}

#[cfg(test)]
#[path = "reject_drop_tests.rs"]
mod tests;
