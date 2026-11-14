use super::*;
use hyper::http::HeaderValue;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const WAIT: Duration = Duration::from_secs(5);

fn tls_material(alpn: Option<&[u8]>) -> (TlsClient, Arc<ServerConfig>) {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec!["resolver.test".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    server.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
    (TlsClient::from_roots(roots).unwrap(), Arc::new(server))
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("DoH fixture deadline")
}

fn endpoint(address: SocketAddr) -> DohEndpoint {
    DohEndpoint {
        host: "resolver.test".into(),
        port: address.port(),
        authority: format!("resolver.test:{}", address.port()),
        path: "/dns-query".into(),
        ip: None,
    }
}

async fn h1_origin(
    chunks: Vec<Vec<u8>>,
    alpn: Option<&[u8]>,
) -> (SocketAddr, TlsClient, JoinHandle<Vec<u8>>) {
    let (tls, config) = tls_material(alpn);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
        assert_eq!(stream.get_ref().1.server_name(), Some("resolver.test"));
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
            assert!(request.len() <= REQUEST_URI_LIMIT + HEADER_LIMIT);
        }
        for chunk in chunks {
            if stream.write_all(&chunk).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let _ = stream.shutdown().await;
        request
    });
    (address, tls, task)
}

#[tokio::test]
async fn http1_and_absent_alpn_preserve_get_wire_identity_and_fragmented_body() {
    bounded(async {
        for alpn in [Some(b"http/1.1".as_slice()), None] {
            let (address, tls, server) = h1_origin(
                vec![
                    b"HTTP/1.1 200 OK\r\nContent-Len".to_vec(),
                    b"gth: 7\r\n\r\npay".to_vec(),
                    b"load".to_vec(),
                ],
                alpn,
            )
            .await;
            let body = exchange(&endpoint(address), b"\0\0synthetic", address, &tls, None)
                .await
                .unwrap();
            assert_eq!(body, b"payload");
            let head = String::from_utf8(server.await.unwrap()).unwrap();
            assert!(head.starts_with("GET /dns-query?dns=AABzeW50aGV0aWM HTTP/1.1\r\n"));
            let lower = head.to_ascii_lowercase();
            assert!(lower.contains(&format!("host: resolver.test:{}\r\n", address.port())));
            assert!(lower.contains("accept: application/dns-message\r\n"));
        }
    })
    .await;
}

#[tokio::test]
async fn http1_status_lengths_headers_trailers_and_body_are_bounded() {
    bounded(async {
        let cases = vec![
            b"HTTP/1.1 302 Found\r\nLocation: https://outside.invalid/\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nshort".to_vec(),
            format!("HTTP/1.1 200 OK\r\n{}Content-Length: 0\r\n\r\n", "X-Field: value\r\n".repeat(33)).into_bytes(),
            format!("HTTP/1.1 200 OK\r\nX-Field: {}\r\nContent-Length: 0\r\n\r\n", "x".repeat(HEADER_LIMIT)).into_bytes(),
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n{}\r\n0\r\n\r\n", "x".repeat(65536)).into_bytes(),
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n{}\r\n", "X-Trailer: value\r\n".repeat(33)).into_bytes(),
        ];
        for response in cases {
            let (address, tls, server) = h1_origin(vec![response], Some(b"http/1.1")).await;
            let error = exchange(&endpoint(address), b"synthetic", address, &tls, None).await.unwrap_err();
            assert!(!error.to_string().contains("outside.invalid"));
            server.await.unwrap();
        }
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: 65535\r\n\r\n{}", "x".repeat(65535)).into_bytes();
        let (address, tls, server) = h1_origin(vec![response], Some(b"http/1.1")).await;
        assert_eq!(exchange(&endpoint(address), b"synthetic", address, &tls, None).await.unwrap().len(), 65535);
        server.await.unwrap();
    }).await;
}

async fn h2_origin(
    size: usize,
    excessive_trailers: bool,
) -> (SocketAddr, TlsClient, JoinHandle<String>) {
    let (tls, config) = tls_material(Some(b"h2"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        let (request, mut response) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), "GET");
        assert_eq!(request.headers()[ACCEPT], "application/dns-message");
        assert_eq!(
            request.uri().authority().unwrap().as_str(),
            format!("resolver.test:{}", address.port())
        );
        assert!(request.body().is_end_stream());
        let uri = request.uri().to_string();
        let operation = async move {
            let mut stream = response
                .send_response(
                    hyper::http::Response::builder()
                        .status(200)
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            let mut remaining = size;
            while remaining > 0 {
                let wanted = remaining.min(4096);
                stream.reserve_capacity(wanted);
                let Some(Ok(capacity)) = poll_fn(|cx| stream.poll_capacity(cx)).await else {
                    return;
                };
                let count = wanted.min(capacity);
                if count == 0 {
                    continue;
                }
                remaining -= count;
                if stream
                    .send_data(
                        Bytes::from(vec![b'x'; count]),
                        remaining == 0 && !excessive_trailers,
                    )
                    .is_err()
                {
                    return;
                }
            }
            if excessive_trailers {
                let mut trailers = HeaderMap::new();
                for _ in 0..33 {
                    trailers.append("x-trailer", HeaderValue::from_static("value"));
                }
                let _ = stream.send_trailers(trailers);
            } else if size == 0 {
                let _ = stream.send_data(Bytes::new(), true);
            }
        };
        tokio::pin!(operation);
        let mut sent = false;
        loop {
            tokio::select! {
                _ = &mut operation, if !sent => sent = true,
                request = connection.accept() => {
                    assert!(request.is_none() || request.as_ref().is_some_and(Result::is_err));
                    break;
                }
            }
        }
        uri
    });
    (address, tls, task)
}

#[tokio::test]
async fn http2_driver_flow_control_and_response_bound_are_owned() {
    bounded(async {
        for (size, trailers, success) in [
            (65535, false, true),
            (65536, false, false),
            (1, true, false),
        ] {
            let (address, tls, server) = h2_origin(size, trailers).await;
            let body = exchange(&endpoint(address), b"\0\0synthetic", address, &tls, None).await;
            assert_eq!(body.is_ok(), success);
            if success {
                assert_eq!(body.unwrap().len(), size);
            }
            let uri = server.await.unwrap();
            assert!(uri.ends_with("/dns-query?dns=AABzeW50aGV0aWM"));
        }
    })
    .await;
}

#[tokio::test]
async fn dropping_an_inflight_query_closes_tls_socket_without_detached_driver() {
    bounded(async {
        for alpn in [b"http/1.1".as_slice(), b"h2".as_slice()] {
            let (tls, config) = tls_material(Some(alpn));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (ready, received) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
                // Holding a partial HTTP response/HTTP2 preface must retain no
                // connection driver after the caller drops the whole query.
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
                let _ = ready.send(());
                loop { match stream.read(&mut byte).await { Ok(0) | Err(_) => break, Ok(_) => {} } }
            });
            let plan = endpoint(address);
            let mut query = Box::pin(exchange(&plan, b"synthetic", address, &tls, None));
            tokio::select! { _ = received => {}, result = &mut query => panic!("query completed before cancellation: {result:?}") }
            drop(query);
            server.await.unwrap();
        }
    }).await;
}

#[derive(Default)]
struct RefusingDialer {
    seen: std::sync::Mutex<Vec<(SocketAddr, Option<String>)>>,
}
impl DnsDialer for RefusingDialer {
    fn connect_tcp(
        &self,
        _address: SocketAddr,
    ) -> crate::dns_exchange::DnsFuture<'_, Box<dyn DnsStream>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "synthetic route rejected",
            ))
        })
    }
    fn connect_udp(
        &self,
        _address: SocketAddr,
    ) -> crate::dns_exchange::DnsFuture<'_, Box<dyn crate::dns_exchange::DnsDatagram>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "synthetic UDP unavailable",
            ))
        })
    }
    fn connect_tcp_target<'a>(
        &'a self,
        target: DnsDialTarget<'a>,
    ) -> crate::dns_exchange::DnsFuture<'a, Box<dyn DnsStream>> {
        self.seen
            .lock()
            .unwrap()
            .push((target.address, target.host.map(str::to_owned)));
        self.connect_tcp(target.address)
    }
}

#[tokio::test]
async fn routed_failure_keeps_hostname_and_bootstrap_ip_without_direct_fallback() {
    use futures_util::FutureExt;
    bounded(async {
        let (tls, _) = tls_material(None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let plan = endpoint(address);
        let dialer = RefusingDialer::default();
        // The full DNS message fits its bounded GET URI; the route failure is
        // terminal, and no native socket may reach the loopback listener.
        let error = exchange(
            &plan,
            &vec![0; MAX_DNS_MESSAGE_BYTES],
            address,
            &tls,
            Some(&dialer),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!error.to_string().contains("synthetic route"));
        assert_eq!(
            *dialer.seen.lock().unwrap(),
            vec![(address, Some("resolver.test".into()))]
        );
        assert!(listener.accept().now_or_never().is_none());
        assert!(exchange(
            &plan,
            &vec![0; MAX_DNS_MESSAGE_BYTES + 1],
            address,
            &tls,
            Some(&dialer)
        )
        .await
        .is_err());
        assert_eq!(dialer.seen.lock().unwrap().len(), 1);
    })
    .await;
}

#[path = "doh_session_tests.rs"]
mod session_tests;
