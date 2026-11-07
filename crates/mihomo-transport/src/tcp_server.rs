//! Bounded-concurrency TCP accept loop.
//!
//! Behavioral counterpart of the accept side of mihomo-cpp
//! `//src/transport/tcp_server`: one task per accepted connection with a hard
//! cap on concurrent handlers. Connections that arrive at capacity are closed
//! immediately (bounded behavior; no unbounded queue). When the accept loop
//! ends — the listener is closed or a fatal accept error occurs — the error is
//! returned to the caller; already-spawned handlers keep running to
//! completion.

use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// Accept connections on `listener` and run `handler` per connection, holding
/// at most `max_concurrent` handlers at once.
///
/// Connections accepted while the cap is reached are dropped without invoking
/// the handler. The loop ends when `accept` fails (including when the listener
/// is closed), returning that error.
pub async fn serve<F, Fut>(
    listener: TcpListener,
    max_concurrent: usize,
    handler: F,
) -> io::Result<()>
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let handler = Arc::new(handler);
    let semaphore = Arc::new(Semaphore::new(max_concurrent));
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => return Err(error),
        };
        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                // At capacity: reject the connection outright.
                drop(stream);
                continue;
            }
        };
        let handler = handler.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handler(stream).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn serves_each_connection_with_a_handler() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (hits, mut hit_rx) = tokio::sync::mpsc::channel(8);
        let server = tokio::spawn(serve(listener, 4, move |mut stream| {
            let hits = hits.clone();
            async move {
                let _ = hits.send(()).await;
                let mut buffer = [0u8; 64];
                let _ = stream.read(&mut buffer).await;
            }
        }));

        let mut client = TcpStream::connect(address).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), hit_rx.recv())
            .await
            .expect("handler must run")
            .expect("handler must signal");
        let _ = client.write_all(b"x").await;
        drop(client);
        server.abort();
    }

    #[tokio::test]
    async fn caps_concurrent_handlers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (started, mut started_rx) = tokio::sync::mpsc::channel(4);
        let server = tokio::spawn(serve(listener, 1, move |_stream| {
            let started = started.clone();
            async move {
                let _ = started.send(()).await;
                // Hold the only permit long enough for the second connection
                // to arrive at capacity.
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }));

        let first = TcpStream::connect(address).await.unwrap();
        started_rx.recv().await.expect("first handler starts");
        // The second connection arrives while the permit is held: it is
        // dropped, so the client observes a reset or immediate EOF.
        let mut second = TcpStream::connect(address).await.unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(2), second.read(&mut [0u8; 1]))
            .await
            .expect("over-capacity connection must be closed promptly");
        assert!(
            matches!(outcome, Ok(0) | Err(_)),
            "over-capacity connection must be reset or EOF, got {outcome:?}"
        );
        drop(first);
        drop(second);
        server.abort();
    }

    #[tokio::test]
    async fn handler_panic_does_not_stop_accepting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (hits, mut hit_rx) = tokio::sync::mpsc::channel(8);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler_calls = calls.clone();
        let handler_hits = hits.clone();
        let server = tokio::spawn(serve(listener, 4, move |_stream| {
            let calls = handler_calls.clone();
            let hits = handler_hits.clone();
            async move {
                if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    panic!("first handler panics on purpose");
                }
                hits.send(()).await.ok();
            }
        }));

        // First connection hits the panicking branch, second must still be
        // served.
        let first = TcpStream::connect(address).await.unwrap();
        drop(first);
        let second = TcpStream::connect(address).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), hit_rx.recv())
            .await
            .expect("accept loop must survive a panicking handler")
            .expect("second handler must run");
        drop(second);
        server.abort();
    }
}
