//! Virtual DROP keeps half-closed peers until the original deadline, while
//! terminal kernel socket errors can release the connection owner early.

use std::future::Future;
use std::io;
use std::time::Duration;

use tokio::io::Interest;
use tokio::net::TcpStream;

const DROP_DELAY: Duration = Duration::from_secs(60);
const ERROR_RECHECK: Duration = Duration::from_millis(250);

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

async fn wait_for_socket_error(socket: &TcpStream) -> io::Result<()> {
    if let Some(error) = socket.take_error()? {
        return Err(error);
    }
    socket.ready(Interest::ERROR).await?;
    loop {
        if let Some(error) = socket.take_error()? {
            return Err(error);
        }
        // SO_ERROR may already have been consumed despite cached ERROR
        // readiness. It cannot clear Tokio's readiness state, so do not poll
        // that same event again or synthesize a WouldBlock IO operation.
        // Only this exceptional path polls; the outer deadline is unchanged.
        tokio::time::sleep(ERROR_RECHECK).await;
    }
}

#[cfg(test)]
#[path = "reject_drop_tests.rs"]
mod tests;
