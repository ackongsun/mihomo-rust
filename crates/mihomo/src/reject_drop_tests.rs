use super::{wait, wait_for_socket_error};
use std::future::{pending, Future};
use std::io;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const PAYLOAD: &[u8] = b"owned-drop-fixture\x00\xff";

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(3), future)
        .await
        .expect("owned REJECT-DROP fixture deadline")
}

async fn incoming() -> (TcpStream, TcpStream) {
    let listener = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
    let peer = bounded(TcpStream::connect(listener.local_addr().unwrap()))
        .await
        .unwrap();
    let (socket, _) = bounded(listener.accept()).await.unwrap();
    (peer, socket)
}

async fn assert_pending<F: Future>(mut future: Pin<&mut F>) {
    std::future::poll_fn(|context| {
        assert!(future.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
}

async fn prepare_peer(peer: &mut TcpStream, socket: &TcpStream, data: bool, fin: bool) {
    if data {
        bounded(peer.write_all(PAYLOAD)).await.unwrap();
        let mut first = [0; 1];
        // Confirm data reached this socket without consuming the prefix.
        assert_eq!(bounded(socket.peek(&mut first)).await.unwrap(), 1);
        assert_eq!(first[0], PAYLOAD[0]);
    }
    if fin {
        bounded(peer.shutdown()).await.unwrap();
        // Give the reactor a real FIN observation period before any RST.
        // A FIN remains legal, including with unread application data.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), wait_for_socket_error(socket))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn real_rst_is_observed_without_consuming_error_or_queued_data() {
    for (data, fin) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut peer, socket) = incoming().await;
        prepare_peer(&mut peer, &socket, data, fin).await;
        peer.set_zero_linger().unwrap();
        drop(peer);

        // Readiness confirms a real kernel error but does not consume SO_ERROR.
        // Pass that exact socket into production, without retrying the request.
        let ready = bounded(socket.ready(tokio::io::Interest::ERROR))
            .await
            .unwrap();
        assert!(ready.is_error(), "data={data}, fin={fin}");
        let error = bounded(wait_for_socket_error(&socket)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }
}

#[tokio::test]
async fn ordinary_data_and_fin_are_preserved_and_do_not_end_error_wait() {
    for (data, fin) in [(true, false), (false, true), (true, true)] {
        let (mut peer, mut socket) = incoming().await;
        prepare_peer(&mut peer, &socket, data, fin).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(30), wait_for_socket_error(&socket))
                .await
                .is_err()
        );
        if data {
            let mut actual = vec![0; PAYLOAD.len()];
            bounded(socket.read_exact(&mut actual)).await.unwrap();
            assert_eq!(actual, PAYLOAD);
        }
        if fin {
            assert_eq!(bounded(socket.read(&mut [0; 1])).await.unwrap(), 0);
        }
        bounded(socket.write_all(b"tail-after-legal-fin"))
            .await
            .unwrap();
        let mut tail = [0; 20];
        bounded(peer.read_exact(&mut tail)).await.unwrap();
        assert_eq!(&tail, b"tail-after-legal-fin");
    }
}

#[tokio::test]
async fn cancellation_finishes_wait_and_closes_the_owned_socket() {
    let (mut peer, socket) = incoming().await;
    let (cancel, cancelled) = oneshot::channel();
    let owner = wait(socket, async { cancelled.await.unwrap() });
    tokio::pin!(owner);
    assert_pending(owner.as_mut()).await;
    cancel.send(()).unwrap();
    bounded(owner).await;
    assert_eq!(bounded(peer.read(&mut [0; 1])).await.unwrap(), 0);
}

#[tokio::test]
async fn original_sixty_second_deadline_still_closes_healthy_drop_socket() {
    let (mut peer, socket) = incoming().await;
    tokio::time::pause();
    let owner = wait(socket, pending());
    tokio::pin!(owner);
    assert_pending(owner.as_mut()).await;
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_pending(owner.as_mut()).await;
    assert!(matches!(
        peer.try_read(&mut [0; 1]),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock
    ));
    tokio::time::advance(Duration::from_secs(1)).await;
    bounded(owner).await;
    tokio::time::resume();
    assert_eq!(bounded(peer.read(&mut [0; 1])).await.unwrap(), 0);
}

#[tokio::test]
async fn dropping_wait_future_releases_socket_without_a_detached_monitor() {
    let (mut peer, socket) = incoming().await;
    let mut owner = Box::pin(wait(socket, pending()));
    assert_pending(owner.as_mut()).await;
    drop(owner);
    assert_eq!(bounded(peer.read(&mut [0; 1])).await.unwrap(), 0);
}

#[tokio::test]
async fn consumed_error_with_cached_readiness_waits_and_remains_cancellable() {
    let (peer, socket) = incoming().await;
    peer.set_zero_linger().unwrap();
    drop(peer);
    assert!(bounded(socket.ready(tokio::io::Interest::ERROR))
        .await
        .unwrap()
        .is_error());
    assert_eq!(
        socket.take_error().unwrap().unwrap().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert!(socket.take_error().unwrap().is_none());

    // SO_ERROR was deliberately consumed; the cached ERROR is now stale.
    // Production must return Pending rather than repeatedly poll that event.
    let (cancel, cancelled) = oneshot::channel();
    let owner = wait(socket, async { cancelled.await.unwrap() });
    tokio::pin!(owner);
    assert_pending(owner.as_mut()).await;
    cancel.send(()).unwrap();
    bounded(owner).await;
}
