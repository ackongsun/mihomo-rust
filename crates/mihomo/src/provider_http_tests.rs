use super::*;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use mihomo_config::parse_config_str;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("HTTP provider fixture deadline")
}

fn snapshot(yaml: &str) -> Arc<RuntimeSnapshot> {
    let snapshot =
        Arc::new(RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap());
    snapshot.initialize_resolver().unwrap();
    snapshot
}

fn plan(url: &str) -> RuleProviderConfig {
    let plan: RuleProviderConfig =
        serde_yaml::from_str(&format!("type: http\nbehavior: domain\nurl: {url:?}")).unwrap();
    plan.validate().unwrap();
    plan
}

async fn head<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    head_with_limit(stream, 20 * 1024).await
}

async fn head_with_limit<S: AsyncRead + Unpin>(stream: &mut S, limit: usize) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
        assert!(head.len() <= limit);
    }
    head
}

fn field(head: &[u8], name: &str) -> Option<String> {
    String::from_utf8_lossy(head).lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

async fn origin(chunks: Vec<Vec<u8>>) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let owner = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = head(&mut stream).await;
        for chunk in chunks {
            if stream.write_all(&chunk).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let _ = stream.shutdown().await;
        request
    });
    (address, owner)
}

fn content(result: FetchResult) -> (Vec<u8>, Option<String>) {
    match result {
        FetchResult::Content { bytes, etag } => (bytes, etag),
        FetchResult::NotModified => panic!("expected complete provider bytes"),
    }
}

#[tokio::test]
async fn fragmented_informational_headers_and_body_keep_http_identity_and_etag() {
    bounded(async {
        let (address, owner) = origin(vec![
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Len".to_vec(),
            b"gth: 7\r\nETag: \"version-one\"\r\n\r\npay".to_vec(),
            b"load".to_vec(),
        ])
        .await;
        let state = snapshot("rules: ['MATCH,DIRECT']");
        let request = plan(&format!("http://{address}/rules?revision=one"));
        let result = Fetcher::new(false)
            .unwrap()
            .fetch(&state, &request, None, false)
            .await
            .unwrap();
        assert_eq!(
            content(result),
            (b"payload".to_vec(), Some("\"version-one\"".into()))
        );
        let request = owner.await.unwrap();
        assert!(request.starts_with(b"GET /rules?revision=one HTTP/1.1\r\n"));
        assert_eq!(field(&request, "host"), Some(address.to_string()));
        assert_eq!(field(&request, "connection").as_deref(), Some("close"));
        state.shutdown_resolver().await;
    })
    .await;
}

#[tokio::test]
async fn chunked_trailers_and_eof_half_close_deliver_exact_bounded_bytes() {
    bounded(async {
        for response in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\nX-End: yes\r\n\r\n".to_vec(),
            b"HTTP/1.0 200 OK\r\n\r\nabcd".to_vec(),
        ] {
            let (address, owner) = origin(vec![response]).await;
            let state = snapshot("rules: ['MATCH,DIRECT']");
            let mut request = plan(&format!("http://{address}/"));
            request.size_limit = 4;
            let result = Fetcher::new(false).unwrap().fetch(&state, &request, None, false).await.unwrap();
            let (bytes, _) = content(result);
            assert_eq!(bytes, b"abcd");
            assert!(bytes.capacity() <= 4);
            owner.await.unwrap();
            state.shutdown_resolver().await;
        }
    }).await;
}

#[tokio::test]
async fn invalid_status_lengths_headers_etag_and_truncated_body_fail_without_echo() {
    bounded(async {
        let excessive_headers = (0..65)
            .map(|index| format!("X-{index}: x\r\n"))
            .collect::<String>();
        let responses = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"
                .to_vec(),
            b"HTTP/1.0 200 OK\r\n\r\nabcde".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc".to_vec(),
            b"HTTP/1.1 404 private-provider-status\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec(),
            format!(
                "HTTP/1.1 200 OK\r\nETag: {}\r\nContent-Length: 0\r\n\r\n",
                "x".repeat(1025)
            )
            .into_bytes(),
            format!("HTTP/1.1 200 OK\r\n{excessive_headers}Content-Length: 0\r\n\r\n").into_bytes(),
            format!(
                "HTTP/1.1 200 OK\r\nX-Large: {}\r\nContent-Length: 0\r\n\r\n",
                "x".repeat(16 * 1024)
            )
            .into_bytes(),
        ];
        for response in responses {
            let (address, owner) = origin(vec![response]).await;
            let state = snapshot("rules: ['MATCH,DIRECT']");
            let mut request = plan(&format!(
                "http://private:secret@{address}/private-provider-url?token=private-provider-url"
            ));
            request.size_limit = 4;
            let error = Fetcher::new(false)
                .unwrap()
                .fetch(&state, &request, None, false)
                .await
                .err()
                .expect("malformed or oversized response must fail");
            assert!(!error.to_string().contains("private-provider"));
            owner.await.unwrap();
            state.shutdown_resolver().await;
        }
    })
    .await;
}

#[tokio::test]
async fn not_modified_requires_the_cached_etag_to_have_been_sent() {
    bounded(async {
        for cached in [true, false] {
            let (address, owner) = origin(vec![
                b"HTTP/1.1 304 Not Modified\r\nETag: \"old\"\r\n\r\n".to_vec(),
            ])
            .await;
            let state = snapshot("rules: ['MATCH,DIRECT']");
            let mut request = plan(&format!("http://{address}/"));
            request
                .header
                .insert("If-None-Match".into(), vec!["\"custom\"".into()]);
            let result = Fetcher::new(false)
                .unwrap()
                .fetch(&state, &request, cached.then_some("\"old\""), false)
                .await;
            let request = owner.await.unwrap();
            assert_eq!(
                field(&request, "if-none-match").as_deref(),
                Some(if cached { "\"old\"" } else { "\"custom\"" })
            );
            if cached {
                assert!(matches!(result, Ok(FetchResult::NotModified)));
            } else {
                assert!(result.is_err());
            }
            state.shutdown_resolver().await;
        }
    })
    .await;
}

#[tokio::test]
async fn redirects_keep_custom_headers_but_strip_cross_origin_credentials() {
    bounded(async {
        let (target, target_owner) = origin(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()]).await;
        let (address, first_owner) = origin(vec![format!("HTTP/1.1 302 Found\r\nLocation: http://redirect:private-provider-auth@{target}/next\r\nContent-Length: 0\r\n\r\n").into_bytes()]).await;
        let state = snapshot("rules: ['MATCH,DIRECT']");
        let mut request = plan(&format!("http://initial:secret@{address}/"));
        for (name, value) in [("Authorization", "Bearer explicit"), ("Cookie", "private-provider-cookie"), ("Proxy-Authorization", "private-provider-proxy-auth"), ("X-Custom", "preserved")] {
            request.header.insert(name.into(), vec![value.into()]);
        }
        let result = Fetcher::new(false).unwrap().fetch(&state, &request, None, false).await.unwrap();
        assert_eq!(content(result).0, b"ok");
        let first = first_owner.await.unwrap();
        assert_eq!(field(&first, "authorization").as_deref(), Some("Bearer explicit"));
        let target = target_owner.await.unwrap();
        for name in ["authorization", "cookie", "proxy-authorization"] { assert!(field(&target, name).is_none()); }
        assert_eq!(field(&target, "x-custom").as_deref(), Some("preserved"));
        state.shutdown_resolver().await;
    }).await;
}

#[tokio::test]
async fn relative_redirect_preserves_auth_and_percent_decoded_url_userinfo() {
    bounded(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let owner = tokio::spawn(async move {
            for path in ["/start", "/next"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = head(&mut stream).await;
                assert!(request.starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
                assert_eq!(field(&request, "authorization"), Some(format!("Basic {}", STANDARD.encode(b"user+name:p@ss"))));
                let response = if path == "/start" { b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n".as_slice() } else { b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice() };
                stream.write_all(response).await.unwrap();
            }
        });
        let state = snapshot("rules: ['MATCH,DIRECT']");
        let request = plan(&format!("http://user%2Bname:p%40ss@{address}/start"));
        assert_eq!(content(Fetcher::new(false).unwrap().fetch(&state, &request, None, false).await.unwrap()).0, b"ok");
        owner.await.unwrap();
        state.shutdown_resolver().await;
    }).await;
}

#[tokio::test]
async fn redirect_limits_and_invalid_locations_remain_bounded() {
    bounded(async {
        for location in [
            "ftp://private-provider-url.test/",
            "/next#private-provider-url",
        ] {
            let (address, owner) = origin(vec![format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
            )
            .into_bytes()])
            .await;
            let state = snapshot("rules: ['MATCH,DIRECT']");
            let error = Fetcher::new(false)
                .unwrap()
                .fetch(&state, &plan(&format!("http://{address}/")), None, false)
                .await
                .err()
                .unwrap();
            assert!(!error.to_string().contains("private-provider-url"));
            owner.await.unwrap();
            state.shutdown_resolver().await;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let owner = tokio::spawn(async move {
            for _ in 0..=10 {
                let (mut stream, _) = listener.accept().await.unwrap();
                head(&mut stream).await;
                stream
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await
                    .unwrap();
            }
        });
        let state = snapshot("rules: ['MATCH,DIRECT']");
        assert!(Fetcher::new(false)
            .unwrap()
            .fetch(&state, &plan(&format!("http://{address}/")), None, false)
            .await
            .is_err());
        owner.await.unwrap();
        state.shutdown_resolver().await;
    })
    .await;
}

#[tokio::test]
async fn cancellation_and_total_timeout_close_the_owned_http_socket() {
    for cancel in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sent, started) = tokio::sync::oneshot::channel();
        let owner = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\na")
                .await
                .unwrap();
            let _ = sent.send(());
            assert!(matches!(stream.read(&mut [0]).await, Ok(0) | Err(_)));
        });
        let state = snapshot("rules: ['MATCH,DIRECT']");
        let copied = state.clone();
        let request = plan(&format!("http://{address}/"));
        let client = tokio::spawn(async move {
            Fetcher::new(false)
                .unwrap()
                .fetch(&copied, &request, None, false)
                .await
        });
        bounded(started).await.unwrap();
        if cancel {
            client.abort();
            assert!(client
                .await
                .err()
                .expect("fetch task must cancel")
                .is_cancelled());
        } else {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(20)).await;
            let error = client.await.unwrap().err().unwrap();
            tokio::time::resume();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        bounded(owner).await.unwrap();
        state.shutdown_resolver().await;
    }
}

fn tls(names: &[&str]) -> (TlsAcceptor, TlsClient) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap()
    .signed_by(&key, &issuer)
    .unwrap();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone(), issuer.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    (
        TlsAcceptor::from(Arc::new(config)),
        TlsClient::from_roots(roots).unwrap(),
    )
}

#[tokio::test]
async fn real_http_proxy_and_rule_selection_preserve_resource_destination() {
    bounded(async {
        for initial in [true, false] {
            for forced in [true, false] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let owner = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    assert!(head(&mut stream).await.starts_with(b"CONNECT resource.test:18080 HTTP/1.1\r\n"));
                    stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                    let request = head(&mut stream).await;
                    assert_eq!(field(&request, "host").as_deref(), Some("resource.test:18080"));
                    assert!(request.starts_with(b"GET /rules HTTP/1.1\r\n"));
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                });
                let rules = if forced { "['MATCH,REJECT']" } else { "['DOMAIN,resource.test,tunnel', 'MATCH,REJECT']" };
                let state = snapshot(&format!("proxies: [{{name: tunnel, type: http, server: 127.0.0.1, port: {}}}]\nrules: {rules}", address.port()));
                let mut request = plan("http://resource.test:18080/rules");
                request.proxy = forced.then(|| "tunnel".into());
                assert_eq!(content(Fetcher::new(false).unwrap().fetch(&state, &request, None, initial).await.unwrap()).0, b"ok");
                owner.await.unwrap();
                state.shutdown_resolver().await;
            }
        }
    }).await;
}

#[tokio::test]
async fn verified_tls_over_proxy_rejects_wrong_roots_and_identity_and_preserves_sni() {
    bounded(async {
        for (correct_name, trusted, success) in [(true, true, true), (false, true, false), (true, false, false)] {
            let (acceptor, trusted_client) = tls(&[if correct_name { "resource.test" } else { "wrong.test" }]);
            let client = if trusted { trusted_client } else { TlsClient::from_roots(RootCertStore::empty()).unwrap() };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let owner = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                assert!(head(&mut stream).await.starts_with(b"CONNECT resource.test:443 HTTP/1.1\r\n"));
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                if let Ok(mut stream) = acceptor.accept(stream).await {
                    assert!(success);
                    assert_eq!(stream.get_ref().1.server_name(), Some("resource.test"));
                    assert_eq!(field(&head(&mut stream).await, "host").as_deref(), Some("resource.test"));
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                    stream.flush().await.unwrap();
                    let _ = stream.shutdown().await;
                } else { assert!(!success); }
            });
            let state = snapshot(&format!("proxies: [{{name: tunnel, type: http, server: 127.0.0.1, port: {}}}]\nrules: ['MATCH,REJECT']", address.port()));
            let mut request = plan("https://resource.test/rules");
            request.proxy = Some("tunnel".into());
            let result = Fetcher::with_tls(client).fetch(&state, &request, None, false).await;
            assert_eq!(result.is_ok(), success);
            if success { assert_eq!(content(result.unwrap()).0, b"ok"); }
            owner.await.unwrap();
            state.shutdown_resolver().await;
        }
    }).await;
}

#[tokio::test]
async fn tls_initialization_failures_are_redacted_and_only_success_is_cached() {
    bounded(async {
        let (acceptor, trusted) = tls(&["resource.test"]);
        let calls = Arc::new(AtomicUsize::new(0));
        let copied = calls.clone();
        let fetcher = Fetcher::with_tls_loader(Arc::new(move || {
            if copied.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(io::Error::other("private-provider-root-material"))
            } else { Ok(trusted.clone()) }
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let owner = tokio::spawn(async move {
            for attempt in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                head(&mut stream).await;
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                if attempt == 0 {
                    assert!(matches!(stream.read(&mut [0]).await, Ok(0) | Err(_)));
                } else {
                    let mut stream = acceptor.accept(stream).await.unwrap();
                    head(&mut stream).await;
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                    stream.flush().await.unwrap();
                    let _ = stream.shutdown().await;
                }
            }
        });
        let state = snapshot(&format!("proxies: [{{name: tunnel, type: http, server: 127.0.0.1, port: {}}}]\nrules: ['MATCH,REJECT']", address.port()));
        let mut request = plan("https://resource.test/rules");
        request.proxy = Some("tunnel".into());
        let error = fetcher.fetch(&state, &request, None, false).await.err().unwrap();
        assert!(!error.to_string().contains("private-provider-root-material"));
        for _ in 0..2 { assert_eq!(content(fetcher.fetch(&state, &request, None, false).await.unwrap()).0, b"ok"); }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        owner.await.unwrap();
        state.shutdown_resolver().await;
    }).await;
}

#[tokio::test]
async fn http_to_https_redirect_initializes_verified_trust_and_strips_authentication() {
    bounded(async {
        let (acceptor, trusted) = tls(&["resource.test"]);
        let calls = Arc::new(AtomicUsize::new(0));
        let copied = calls.clone();
        let fetcher = Fetcher::with_tls_loader(Arc::new(move || {
            copied.fetch_add(1, Ordering::SeqCst);
            Ok(trusted.clone())
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let owner = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            assert!(head(&mut first).await.starts_with(b"CONNECT origin.test:80 HTTP/1.1\r\n"));
            first.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            assert_eq!(field(&head(&mut first).await, "authorization").as_deref(), Some("Bearer synthetic"));
            first.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://resource.test/rules\r\nContent-Length: 0\r\n\r\n").await.unwrap();
            drop(first);
            let (mut second, _) = listener.accept().await.unwrap();
            assert!(head(&mut second).await.starts_with(b"CONNECT resource.test:443 HTTP/1.1\r\n"));
            second.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut second = acceptor.accept(second).await.unwrap();
            assert_eq!(second.get_ref().1.server_name(), Some("resource.test"));
            let request = head(&mut second).await;
            assert!(field(&request, "authorization").is_none());
            assert_eq!(field(&request, "host").as_deref(), Some("resource.test"));
            second.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
            second.flush().await.unwrap();
            let _ = second.shutdown().await;
        });
        let state = snapshot(&format!("proxies: [{{name: tunnel, type: http, server: 127.0.0.1, port: {}}}]\nrules: ['MATCH,REJECT']", address.port()));
        let mut request = plan("http://origin.test/start");
        request.proxy = Some("tunnel".into());
        request.header.insert("Authorization".into(), vec!["Bearer synthetic".into()]);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(content(fetcher.fetch(&state, &request, None, false).await.unwrap()).0, b"ok");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        owner.await.unwrap();
        state.shutdown_resolver().await;
    }).await;
}

#[tokio::test]
async fn legal_user_header_limits_leave_room_for_generated_request_headers() {
    bounded(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let owner = tokio::spawn(async move {
            // Only this request fixture accepts the generated-header margin;
            // response and trailer limits remain exercised by the other cases.
            let (mut stream, _) = listener.accept().await.unwrap();
            let received = head_with_limit(&mut stream, 36 * 1024).await;
            assert!(received.len() > 20 * 1024);
            let fields = String::from_utf8_lossy(&received)
                .lines()
                .skip(1)
                .filter(|line| !line.is_empty())
                .count();
            assert_eq!(fields, 69);
            assert!(field(&received, "authorization")
                .unwrap()
                .starts_with("Basic "));
            assert_eq!(field(&received, "if-none-match").unwrap().len(), 1024);
            assert_eq!(field(&received, "x-00").unwrap().len(), 16 * 1024 - 64 * 4);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let state = snapshot("rules: ['MATCH,DIRECT']");
        let mut request = plan(&format!(
            "http://{}:synthetic@{address}/rules",
            "u".repeat(3000)
        ));
        for index in 0..64 {
            request
                .header
                .insert(format!("X-{index:02}"), vec![String::new()]);
        }
        request.header.get_mut("X-00").unwrap()[0] = "x".repeat(16 * 1024 - 64 * 4);
        request.validate().unwrap();
        let old_etag = format!("\"{}\"", "e".repeat(1022));
        let result = Fetcher::new(false)
            .unwrap()
            .fetch(&state, &request, Some(&old_etag), false)
            .await
            .unwrap();
        assert_eq!(content(result).0, b"ok");
        owner.await.unwrap();
        state.shutdown_resolver().await;
    })
    .await;
}

#[tokio::test]
async fn rejected_or_unknown_download_routes_never_fall_back_to_direct() {
    bounded(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = snapshot("rules: ['MATCH,REJECT']");
        let fetcher = Fetcher::new(false).unwrap();
        for initial in [true, false] {
            for proxy in [None, Some("missing-proxy")] {
                let mut request = plan(&format!("http://{address}/"));
                request.proxy = proxy.map(str::to_owned);
                assert!(fetcher
                    .fetch(&state, &request, None, initial)
                    .await
                    .is_err());
                assert!(
                    tokio::time::timeout(Duration::from_millis(25), listener.accept())
                        .await
                        .is_err()
                );
            }
        }
        state.shutdown_resolver().await;
    })
    .await;
}
