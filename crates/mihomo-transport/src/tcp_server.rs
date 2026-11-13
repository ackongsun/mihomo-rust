//! Bounded-concurrency TCP accept loop.
//!
//! Behavioral counterpart of the accept side of mihomo-cpp
//! `//src/transport/tcp_server`: one task per accepted connection with a hard
//! cap on concurrent handlers. Connections that arrive at capacity are closed
//! immediately (bounded behavior; no unbounded queue). When the accept loop
//! ends — the listener is closed or a fatal accept error occurs — the error is
//! returned to the caller. Explicit shutdown and accept errors abort and join
//! all active handlers before returning. Cancelling the server future also
//! aborts its handlers through their task set.

use mihomo_budget::Budget;
use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Accept connections on `listener` and run `handler` per connection, holding
/// at most `max_concurrent` handlers at once.
///
/// Connections accepted while the cap is reached are dropped without invoking
/// the handler. The loop ends when `accept` fails (including when the listener
/// is closed), returning that error after stopping all handlers. Cancelling
/// the future also aborts its handlers. Zero capacity is rejected immediately.
pub async fn serve<F, Fut>(
    listener: TcpListener,
    max_concurrent: usize,
    handler: F,
) -> io::Result<()>
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    if max_concurrent == 0 || max_concurrent > Semaphore::MAX_PERMITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP server concurrency is outside the supported range",
        ));
    }
    serve_with_shutdown(
        listener,
        Arc::new(Budget::new(max_concurrent)),
        std::future::pending(),
        handler,
    )
    .await
}

/// Serve with a connection budget shared across listeners and an explicit
/// shutdown signal. A permit is acquired before spawning each handler; at
/// capacity the accepted socket is closed immediately without queuing a task.
/// Shutdown and accept failure abort and join all handlers before returning.
pub async fn serve_with_shutdown<F, Fut, S>(
    listener: TcpListener,
    budget: Arc<Budget>,
    shutdown: S,
    handler: F,
) -> io::Result<()>
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
    S: Future<Output = ()>,
{
    let handler = Arc::new(handler);
    let mut handlers = JoinSet::new();
    tokio::pin!(shutdown);
    let result = loop {
        let (stream, _peer) = tokio::select! {
            biased;
            _ = &mut shutdown => break Ok(()),
            _ = handlers.join_next(), if !handlers.is_empty() => continue,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => break Err(error),
            },
        };
        // Reap completions concurrent with accept so retained task entries
        // remain bounded. Handler panics do not stop the accept loop.
        while handlers.try_join_next().is_some() {}
        let permit = match budget.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => continue,
        };
        if crate::tcp_liveness::configure(&stream).is_err() {
            continue;
        }
        let handler = handler.clone();
        handlers.spawn(async move {
            let _permit = permit;
            handler(stream).await;
        });
    };
    handlers.shutdown().await;
    result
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

    #[tokio::test]
    async fn zero_capacity_is_rejected_before_accepting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            serve(listener, 0, |_stream| async {}),
        )
        .await
        .expect("zero capacity must fail immediately");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn cancelling_server_drops_active_handlers_and_closes_connections() {
        struct NotifyOnDrop(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (started, mut started_rx) = tokio::sync::mpsc::channel(1);
        let (dropped, dropped_rx) = tokio::sync::oneshot::channel();
        let dropped = Arc::new(std::sync::Mutex::new(Some(dropped)));
        let server = tokio::spawn(serve(listener, 1, move |mut stream| {
            let started = started.clone();
            let dropped = dropped.clone();
            async move {
                let _guard = NotifyOnDrop(dropped.lock().unwrap().take());
                started.send(()).await.unwrap();
                let _ = stream.read(&mut [0u8; 1]).await;
            }
        }));
        let mut peer = TcpStream::connect(address).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .unwrap()
            .unwrap();

        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(2), dropped_rx)
            .await
            .expect("a cancelled server must drop its handler")
            .unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut [0u8; 1]))
            .await
            .expect("a cancelled server must close active connections");
        assert!(matches!(outcome, Ok(0) | Err(_)));
    }

    #[tokio::test]
    async fn completed_handlers_release_capacity_for_later_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, 1, |mut stream| async move {
            stream.write_all(b"ok").await.unwrap();
        }));

        tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..32 {
                let mut peer = TcpStream::connect(address).await.unwrap();
                let mut received = Vec::new();
                peer.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, b"ok");
            }
        })
        .await
        .expect("completed handlers must not consume the concurrency budget");
        server.abort();
    }

    #[tokio::test]
    async fn shared_budget_limits_handlers_across_listeners() {
        let first_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_address = first_listener.local_addr().unwrap();
        let second_address = second_listener.local_addr().unwrap();
        let budget = Arc::new(Budget::new(1));
        let (started, mut started_rx) = tokio::sync::mpsc::channel(2);
        let handler = move |mut socket: TcpStream| {
            let started = started.clone();
            async move {
                started.send(()).await.unwrap();
                let _ = socket.read(&mut [0u8; 1]).await;
            }
        };
        let (first_stop, first_stopped) = tokio::sync::oneshot::channel();
        let (second_stop, second_stopped) = tokio::sync::oneshot::channel();
        let first_server = tokio::spawn(serve_with_shutdown(
            first_listener,
            budget.clone(),
            async {
                let _ = first_stopped.await;
            },
            handler.clone(),
        ));
        let second_server = tokio::spawn(serve_with_shutdown(
            second_listener,
            budget.clone(),
            async {
                let _ = second_stopped.await;
            },
            handler,
        ));

        let first = TcpStream::connect(first_address).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let mut second = TcpStream::connect(second_address).await.unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(2), second.read(&mut [0u8; 1]))
            .await
            .expect("the shared budget must close an over-capacity connection");
        assert!(matches!(outcome, Ok(0) | Err(_)));
        assert!(started_rx.try_recv().is_err());

        drop(first);
        let released = tokio::time::timeout(Duration::from_secs(2), budget.clone().acquire_owned())
            .await
            .expect("finished handlers must release the shared budget")
            .unwrap();
        drop(released);
        let _third = TcpStream::connect(second_address).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .unwrap()
            .unwrap();

        first_stop.send(()).unwrap();
        second_stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            first_server.await.unwrap().unwrap();
            second_server.await.unwrap().unwrap();
        })
        .await
        .expect("both listeners must stop");
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test]
    async fn explicit_shutdown_waits_for_handler_drop_before_returning() {
        struct NotifyOnDrop(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let budget = Arc::new(Budget::new(1));
        let (started, mut started_rx) = tokio::sync::mpsc::channel(1);
        let (dropped, mut dropped_rx) = tokio::sync::oneshot::channel();
        let dropped = Arc::new(std::sync::Mutex::new(Some(dropped)));
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve_with_shutdown(
            listener,
            budget.clone(),
            async {
                let _ = stopped.await;
            },
            move |mut socket| {
                let started = started.clone();
                let dropped = dropped.clone();
                async move {
                    let _guard = NotifyOnDrop(dropped.lock().unwrap().take());
                    started.send(()).await.unwrap();
                    let _ = socket.read(&mut [0u8; 1]).await;
                }
            },
        ));
        let mut peer = TcpStream::connect(address).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .unwrap()
            .unwrap();

        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("explicit shutdown must finish")
            .unwrap()
            .unwrap();
        assert_eq!(dropped_rx.try_recv(), Ok(()));
        assert_eq!(budget.available_permits(), 1);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), peer.read(&mut [0u8; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}
