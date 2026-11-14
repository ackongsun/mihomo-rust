//! Session-owned HTTP drivers: these tests are registered after Session exists.
use super::*;
use crate::doh::{stale_transport, Session};
use std::pin::Pin;
use tokio::io::AsyncRead;
use tokio::sync::oneshot;

type H2Connection = h2::server::Connection<tokio_rustls::server::TlsStream<TcpStream>, Bytes>;

async fn session(address: SocketAddr, tls: &TlsClient) -> Session {
    Session::connect(
        Box::new(TcpStream::connect(address).await.unwrap()),
        tls,
        "resolver.test",
    )
    .await
    .unwrap()
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
        assert!(head.len() <= REQUEST_URI_LIMIT + HEADER_LIMIT);
    }
    head
}

async fn await_eof<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut bytes = [0; 1024];
    loop {
        match stream.read(&mut bytes).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

fn check_get(request: &Request<h2::RecvStream>, wire: &[u8]) {
    assert_eq!(request.method(), "GET");
    assert_eq!(request.headers()[ACCEPT], "application/dns-message");
    assert!(request.body().is_end_stream());
    assert_eq!(
        request.uri().path_and_query().unwrap().as_str(),
        format!("/dns-query?dns={}", URL_SAFE_NO_PAD.encode(wire))
    );
}

async fn h2_body(
    connection: &mut H2Connection,
    mut response: h2::server::SendResponse<Bytes>,
    bytes: Vec<u8>,
) {
    let mut stream = response
        .send_response(
            hyper::http::Response::builder()
                .status(200)
                .header(CONTENT_LENGTH, bytes.len())
                .body(())
                .unwrap(),
            bytes.is_empty(),
        )
        .unwrap();
    let send = async move {
        let mut offset = 0;
        while offset < bytes.len() {
            let wanted = (bytes.len() - offset).min(4096);
            stream.reserve_capacity(wanted);
            let capacity = poll_fn(|cx| stream.poll_capacity(cx))
                .await
                .unwrap()
                .unwrap();
            let length = wanted.min(capacity);
            if length == 0 {
                continue;
            }
            let end = offset + length;
            stream
                .send_data(
                    Bytes::copy_from_slice(&bytes[offset..end]),
                    end == bytes.len(),
                )
                .unwrap();
            offset = end;
        }
    };
    tokio::pin!(send);
    poll_fn(|cx| {
        assert!(connection.poll_closed(cx).is_pending());
        let ready = send.as_mut().poll(cx);
        // Also flush DATA queued by the final send operation.
        assert!(connection.poll_closed(cx).is_pending());
        ready
    })
    .await;
}

async fn idle_until_closed(session: &mut Session) {
    poll_fn(|cx| session.poll_idle(cx)).await;
    assert!(!session.reusable());
    // A completed driver must be removed rather than polled again.
    poll_fn(|cx| {
        assert!(session.poll_idle(cx).is_ready());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn h1_session_reuses_one_tls_connection_for_two_distinct_gets() {
    bounded(async {
        for alpn in [Some(b"http/1.1".as_slice()), None] {
            let (tls, config) = tls_material(alpn);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
                for wire in [b"first".as_slice(), b"second".as_slice()] {
                    let request = String::from_utf8(read_head(&mut stream).await).unwrap();
                    assert!(request.starts_with(&format!(
                        "GET /dns-query?dns={} HTTP/1.1\r\n",
                        URL_SAFE_NO_PAD.encode(wire)
                    )));
                    assert!(request
                        .to_ascii_lowercase()
                        .contains(&format!("host: resolver.test:{}\r\n", address.port())));
                    let response =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", wire.len());
                    for fragment in response.as_bytes().chunks(3) {
                        stream.write_all(fragment).await.unwrap();
                    }
                    stream.write_all(wire).await.unwrap();
                    stream.flush().await.unwrap();
                }
                await_eof(&mut stream).await;
            });
            let mut session = session(address, &tls).await;
            let mut read = session.read_bytes();
            for wire in [b"first".as_slice(), b"second".as_slice()] {
                assert_eq!(
                    session.exchange(&endpoint(address), wire).await.unwrap(),
                    wire
                );
                assert!(session.reusable());
                assert!(session.read_bytes() > read + wire.len() as u64);
                read = session.read_bytes();
            }
            drop(session);
            server.await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn h2_session_reuses_one_driver_and_releases_flow_capacity_for_both_bodies() {
    bounded(async {
        let (tls, config) = tls_material(Some(b"h2"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            for (wire, size) in [(b"first".as_slice(), 65535), (b"second".as_slice(), 32768)] {
                let (request, response) = connection.accept().await.unwrap().unwrap();
                check_get(&request, wire);
                h2_body(&mut connection, response, vec![wire[0]; size]).await;
            }
            let _ = poll_fn(|cx| connection.poll_closed(cx)).await;
        });
        let mut session = session(address, &tls).await;
        for (wire, size) in [(b"first".as_slice(), 65535), (b"second".as_slice(), 32768)] {
            let before = session.read_bytes();
            assert_eq!(
                session.exchange(&endpoint(address), wire).await.unwrap(),
                vec![wire[0]; size]
            );
            assert!(session.reusable());
            assert!(session.read_bytes() >= before + size as u64);
        }
        drop(session);
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn complete_h1_response_with_close_returns_body_but_is_not_reusable() {
    bounded(async {
        let (address, tls, server) = h1_origin(
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload"
                    .to_vec(),
            ],
            Some(b"http/1.1"),
        )
        .await;
        let mut session = session(address, &tls).await;
        assert_eq!(
            session
                .exchange(&endpoint(address), b"first")
                .await
                .unwrap(),
            b"payload"
        );
        assert!(!session.reusable());
        server.await.unwrap();
        drop(session);
    })
    .await;
}

#[tokio::test]
async fn h1_idle_eof_is_driven_without_a_new_query_or_detached_task() {
    bounded(async {
        let (tls, config) = tls_material(Some(b"http/1.1"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (close, closed) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
            read_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            closed.await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let mut session = session(address, &tls).await;
        assert_eq!(
            session
                .exchange(&endpoint(address), b"first")
                .await
                .unwrap(),
            b"one"
        );
        assert!(session.reusable());
        close.send(()).unwrap();
        idle_until_closed(&mut session).await;
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn h2_idle_ping_is_acknowledged_and_counted_before_the_next_query() {
    bounded(async {
        let (tls, config) = tls_material(Some(b"h2"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (start, started) = oneshot::channel();
        let (acknowledged, mut ack) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let mut ping = connection.ping_pong().unwrap();
            let (request, response) = connection.accept().await.unwrap().unwrap();
            check_get(&request, b"first");
            h2_body(&mut connection, response, b"one".to_vec()).await;
            started.await.unwrap();
            tokio::select! {
                result = ping.ping(h2::Ping::opaque()) => { result.unwrap(); }
                closed = poll_fn(|cx| connection.poll_closed(cx)) => panic!("peer closed during idle PING: {closed:?}"),
            }
            acknowledged.send(()).unwrap();
            let (request, response) = connection.accept().await.unwrap().unwrap();
            check_get(&request, b"second");
            h2_body(&mut connection, response, b"two".to_vec()).await;
            let _ = poll_fn(|cx| connection.poll_closed(cx)).await;
        });
        let mut session = session(address, &tls).await;
        assert_eq!(session.exchange(&endpoint(address), b"first").await.unwrap(), b"one");
        let before = session.read_bytes();
        start.send(()).unwrap();
        poll_fn(|cx| {
            assert!(session.poll_idle(cx).is_pending());
            Pin::new(&mut ack).poll(cx)
        }).await.unwrap();
        assert!(session.reusable());
        assert!(session.read_bytes() > before, "idle control frames count as response progress");
        assert_eq!(session.exchange(&endpoint(address), b"second").await.unwrap(), b"two");
        drop(session);
        server.await.unwrap();
    }).await;
}

#[tokio::test]
async fn h2_idle_goaway_prevents_reuse_even_if_the_driver_has_not_finished() {
    bounded(async {
        let (tls, config) = tls_material(Some(b"h2"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (close, closed) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let (request, response) = connection.accept().await.unwrap().unwrap();
            check_get(&request, b"first");
            h2_body(&mut connection, response, b"one".to_vec()).await;
            closed.await.unwrap();
            connection.graceful_shutdown();
            let _ = poll_fn(|cx| connection.poll_closed(cx)).await;
        });
        let mut session = session(address, &tls).await;
        assert_eq!(
            session
                .exchange(&endpoint(address), b"first")
                .await
                .unwrap(),
            b"one"
        );
        close.send(()).unwrap();
        idle_until_closed(&mut session).await;
        drop(session);
        server.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn http_status_partial_body_and_resource_errors_poison_sessions_without_stale_retry() {
    bounded(async {
        let responses = [
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\npartial".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Len".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n".to_vec(),
            format!(
                "HTTP/1.1 200 OK\r\n{}Content-Length: 0\r\n\r\n",
                "X-Field: value\r\n".repeat(33)
            )
            .into_bytes(),
            format!(
                "HTTP/1.1 200 OK\r\nX-Field: {}\r\nContent-Length: 0\r\n\r\n",
                "x".repeat(HEADER_LIMIT)
            )
            .into_bytes(),
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n{}\r\n0\r\n\r\n",
                "x".repeat(65536)
            )
            .into_bytes(),
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n{}\r\n",
                "X-Trailer: value\r\n".repeat(33)
            )
            .into_bytes(),
        ];
        for response in responses {
            let (address, tls, server) = h1_origin(vec![response], Some(b"http/1.1")).await;
            let mut session = session(address, &tls).await;
            let before = session.read_bytes();
            let error = session
                .exchange(&endpoint(address), b"first")
                .await
                .unwrap_err();
            assert!(!session.reusable());
            assert!(session.read_bytes() > before);
            assert!(
                !stale_transport(&error),
                "partial or invalid HTTP is not a stale transport"
            );
            drop(session);
            server.await.unwrap();
        }
        for (size, trailers) in [(65536, false), (1, true)] {
            let (address, tls, server) = h2_origin(size, trailers).await;
            let mut session = session(address, &tls).await;
            let error = session
                .exchange(&endpoint(address), b"first")
                .await
                .unwrap_err();
            assert!(!session.reusable());
            assert!(!stale_transport(&error));
            drop(session);
            server.await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn stale_transport_requires_typed_provenance_and_no_http_response_progress() {
    bounded(async {
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
        ] {
            assert!(!stale_transport(&io::Error::new(
                kind,
                "DNS HTTPS transport failed"
            )));
        }
        let (address, tls, server) = h1_origin(vec![], Some(b"http/1.1")).await;
        let mut session = session(address, &tls).await;
        let before = session.read_bytes();
        let error = session
            .exchange(&endpoint(address), b"first")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(session.read_bytes(), before);
        assert!(stale_transport(&error));
        assert!(!session.reusable());
        drop(session);
        server.await.unwrap();
        let error = Session::connect(
            Box::new(tokio::io::duplex(64).0),
            &TlsClient::from_roots(RootCertStore::empty()).unwrap(),
            "invalid server name",
        )
        .await
        .err()
        .expect("TLS identity must fail before HTTP");
        assert!(!stale_transport(&error));
    })
    .await;
}

#[tokio::test]
async fn cancelling_exchange_poisoned_session_closes_its_socket_on_drop_without_child_driver() {
    bounded(async {
        for alpn in [b"http/1.1".as_slice(), b"h2".as_slice()] {
            let (tls, config) = tls_material(Some(alpn));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (ready, received) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
                ready.send(()).unwrap();
                await_eof(&mut stream).await;
            });
            let mut session = session(address, &tls).await;
            let endpoint = endpoint(address);
            let mut exchange = Box::pin(session.exchange(&endpoint, b"first"));
            tokio::select! {
                result = &mut exchange => panic!("unanswered request unexpectedly completed: {result:?}"),
                _ = received => {}
            }
            drop(exchange);
            assert!(!session.reusable());
            drop(session);
            server.await.unwrap();
        }
    }).await;
}
