use super::*;
use mihomo_config::parse_config_str;
use tokio::net::TcpListener;

fn state() -> HealthState {
    let snapshot = Arc::new(
        RuntimeSnapshot::from_config(&parse_config_str("rules: ['MATCH,REJECT']").unwrap())
            .unwrap(),
    );
    snapshot.initialize_resolver().unwrap();
    HealthState::with_tls(
        snapshot,
        TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap(),
    )
}

#[test]
fn url_and_expected_status_validation_is_bounded_and_preserves_http_identity() {
    for invalid in [
        "",
        "ftp://example.test",
        "http://user:password@example.test",
        "https://example.test/#fragment",
    ] {
        assert!(HealthUrl::parse(invalid).is_err());
    }
    let url = HealthUrl::parse("http://[::1]:8080/probe?x=1").unwrap();
    assert_eq!(url.authority, "[::1]:8080");
    assert_eq!(url.path, "/probe?x=1");
    assert!(matches!(url.flow.destination, Destination::Ip(_)));
    assert!(HealthUrl::parse(&format!("https://example.test/{}", "a".repeat(2048))).is_err());
    let expected = Expected::parse("200, 204/401-429/[503-500]").unwrap();
    assert!(expected.matches(204));
    assert!(expected.matches(502));
    assert!(!expected.matches(302));
    assert!(Expected::parse("*").unwrap().matches(599));
    for invalid in ["abc", "-1", "200-300-400", "65536"] {
        assert!(Expected::parse(invalid).is_err());
    }
    assert!(Expected::parse(&vec!["200"; 29].join("/")).is_err());
}

#[tokio::test]
async fn head_probe_bypasses_rules_handles_fragmented_informational_response_and_no_redirect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = vec![0; 4096];
        let mut used = 0;
        while !bytes[..used].windows(4).any(|x| x == b"\r\n\r\n") {
            used += socket.read(&mut bytes[used..]).await.unwrap();
        }
        assert!(bytes[..used].starts_with(b"HEAD /probe?x=1 HTTP/1.1\r\n"));
        tokio::time::sleep(Duration::from_millis(5)).await;
        for fragment in [
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 302 Found\r\nLoc".as_slice(),
            b"ation: http://127.0.0.1:1/\r\nContent-Length: 999999\r\n\r\n",
        ] {
            socket.write_all(fragment).await.unwrap();
            tokio::task::yield_now().await;
        }
    });
    let state = state();
    let url = HealthUrl::parse(&format!("http://{address}/probe?x=1")).unwrap();
    let result = state
        .probe(
            "DIRECT",
            &url,
            &Expected::parse("204").unwrap(),
            Instant::now() + Duration::from_secs(2),
        )
        .await;
    assert!(matches!(result, ProbeResult::Success(delay) if delay > 0));
    let mut view = json!({});
    state.overlay_proxy("DIRECT", &mut view);
    assert_eq!(view["alive"], true);
    assert_eq!(view["extra"][&url.key]["alive"], false);
    assert_eq!(view["extra"][&url.key]["history"][0]["delay"], 0);
    assert!(view["history"][0]["delay"].as_u64().unwrap() > 0);
    backend.await.unwrap();
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn timeout_records_failure_without_rule_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = state();
    let url = HealthUrl::parse(&format!("http://{address}/")).unwrap();
    assert_eq!(
        state
            .probe(
                "DIRECT",
                &url,
                &Expected::parse("").unwrap(),
                Instant::now() + Duration::from_millis(10)
            )
            .await,
        ProbeResult::Timeout
    );
    let mut view = json!({});
    state.overlay_proxy("DIRECT", &mut view);
    assert_eq!(view["alive"], false);
    assert_eq!(view["history"][0]["delay"], 0);
    assert_eq!(state.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn expired_group_work_does_not_dial_when_a_network_slot_is_available() {
    use futures_util::FutureExt;
    let state = state();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = HealthUrl::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let expected = Expected::parse("").unwrap();
    let result = state
        .queued_probe("DIRECT", &url, &expected, Instant::now())
        .await
        .1;
    assert!(!matches!(result, ProbeResult::Success(_)));
    assert!(listener.accept().now_or_never().is_none());
    assert!(state.histories.lock().unwrap().nodes.is_empty());
    assert_eq!(state.budget.available_permits(), MAX_PROBES);
    state.snapshot.shutdown_resolver().await;
}

#[test]
fn delay_query_validation_remains_strict_before_any_admission_or_group_url_override() {
    let request = |query: &str| {
        axum::http::Request::builder()
            .uri(format!("/delay?{query}"))
            .body(axum::body::Body::empty())
            .unwrap()
    };
    for group in [false, true] {
        for invalid in [
            "timeout=100",
            "url=http://127.0.0.1/&timeout=bad",
            "url=ftp://127.0.0.1/&timeout=100",
            "url=http://127.0.0.1/&timeout=100&expected=invalid",
            "url=http://user:password@127.0.0.1/&timeout=100",
        ] {
            assert!(Query::parse(&request(invalid), group).is_err());
        }
        for timeout in ["0", "-1", "30000"] {
            assert_eq!(
                Query::parse(
                    &request(&format!("url=http://127.0.0.1/&timeout={timeout}")),
                    group
                )
                .unwrap()
                .timeout,
                timeout.parse::<i64>().unwrap()
            );
        }
    }
    assert!(Query::parse(&request("url=http://127.0.0.1/&timeout=32768"), false).is_err());
    assert!(Query::parse(&request("url=http://127.0.0.1/&timeout=2147483648"), true).is_err());
}

#[test]
fn histories_and_extra_urls_have_per_node_and_global_limits() {
    let state = state_without_runtime();
    for _ in 0..20 {
        state.record("DIRECT", "http://fixture.test/", Some(1), true);
    }
    let mut view = json!({});
    state.overlay_proxy("DIRECT", &mut view);
    assert_eq!(view["history"].as_array().unwrap().len(), 10);
    for node in 0..100 {
        for url in 0..5 {
            state.record(
                &format!("fixture{node}"),
                &format!("http://fixture.test/{url}"),
                Some(2),
                true,
            );
        }
    }
    let store = state.histories.lock().unwrap();
    assert!(store.extra_lru.len() <= MAX_EXTRA_URLS);
    assert!(store
        .nodes
        .values()
        .all(|node| node.extra.len() <= 4 && node.history.len() <= 10));
    assert_eq!(
        store
            .nodes
            .values()
            .map(|node| node.extra.len())
            .sum::<usize>(),
        store.extra_lru.len()
    );
}

fn state_without_runtime() -> HealthState {
    let snapshot =
        Arc::new(RuntimeSnapshot::from_config(&parse_config_str("{}").unwrap()).unwrap());
    HealthState::with_tls(
        snapshot,
        TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap(),
    )
}

#[tokio::test]
async fn malformed_and_oversized_head_responses_fail_closed() {
    for response in [
        b"not HTTP\r\n\r\n".to_vec(),
        format!("HTTP/1.1 204 OK\r\nX: {}\r\n\r\n", "a".repeat(8192)).into_bytes(),
    ] {
        let (mut client, mut peer) = tokio::io::duplex(16384);
        let task = tokio::spawn(async move {
            let mut req = [0; 1024];
            let _ = peer.read(&mut req).await.unwrap();
            peer.write_all(&response).await.unwrap();
        });
        let url = HealthUrl::parse("http://fixture.test/").unwrap();
        assert!(exchange_head(&mut client, &url).await.is_err());
        task.await.unwrap();
    }
}

#[tokio::test]
async fn https_over_a_tunnel_verifies_certificates_and_negotiates_only_http1() {
    let material = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert = material.cert.der().clone();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(material.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        // First call is untrusted and must fail during the TLS handshake.
        assert!(acceptor.accept(socket).await.is_err());
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(socket).await.unwrap();
        assert_eq!(
            stream.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
        let mut bytes = [0; 4096];
        let count = stream.read(&mut bytes).await.unwrap();
        assert!(bytes[..count].starts_with(b"HEAD /tls HTTP/1.1\r\n"));
        tokio::time::sleep(Duration::from_millis(5)).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
    });
    let mut state = state();
    let url = HealthUrl::parse(&format!("https://{address}/tls")).unwrap();
    let expected = Expected::parse("204").unwrap();
    assert_eq!(
        state
            .probe(
                "DIRECT",
                &url,
                &expected,
                Instant::now() + Duration::from_secs(2)
            )
            .await,
        ProbeResult::Failure
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    state.tls = TlsClient::from_roots(roots).unwrap();
    assert!(
        matches!(state.probe("DIRECT", &url, &expected, Instant::now()+Duration::from_secs(2)).await, ProbeResult::Success(delay) if delay > 0)
    );
    backend.await.unwrap();
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn cancelling_an_incomplete_probe_drops_the_underlying_tunnel() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = state();
    let url = HealthUrl::parse(&format!("http://{address}/")).unwrap();
    let expected = Expected::parse("").unwrap();
    let mut probe = Box::pin(state.probe(
        "DIRECT",
        &url,
        &expected,
        Instant::now() + Duration::from_secs(2),
    ));
    let mut accepted = tokio::select! {
        accepted = listener.accept() => accepted.unwrap().0,
        _ = &mut probe => panic!("probe completed without a response"),
    };
    let mut bytes = [0; 4096];
    let count = tokio::select! {
        read = accepted.read(&mut bytes) => read.unwrap(),
        _ = &mut probe => panic!("probe completed without a response"),
    };
    assert!(bytes[..count].starts_with(b"HEAD / HTTP/1.1\r\n"));
    drop(probe);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), accepted.read(&mut bytes))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    state.snapshot.shutdown_resolver().await;
}

#[tokio::test]
async fn controller_and_automatic_probes_share_snapshot_budget() {
    let config = parse_config_str("runtime: {health-check-concurrency: 2}").unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_resolver().unwrap();
    let controller = HealthState::with_tls(
        snapshot.clone(),
        TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap(),
    );
    assert!(Arc::ptr_eq(
        &controller.budget,
        &snapshot.health_probe_budget()
    ));
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(controller.budget.clone().acquire_owned().await.unwrap());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = HealthProbeUrl::parse(&format!("http://{}/health", listener.local_addr().unwrap()))
        .unwrap();
    let probe = HealthProbe::new(snapshot, false).unwrap();
    assert_eq!(
        probe
            .check("DIRECT", &url, Instant::now() + Duration::from_millis(20))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    drop(held);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = [0; 1024];
        let mut length = 0;
        while !head[..length].ends_with(b"\r\n\r\n") {
            let read = stream.read(&mut head[length..]).await.unwrap();
            assert!(read > 0);
            length += read;
        }
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
    });
    probe
        .check("DIRECT", &url, Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    server.await.unwrap();
    assert_eq!(controller.budget.available_permits(), 2);
}

#[tokio::test]
async fn old_controller_and_new_automatic_probe_share_capacity_after_generation_resize() {
    let initial = parse_config_str(
        "runtime: {health-check-concurrency: 2}\nprofile: {store-selected: false}",
    )
    .unwrap();
    let generations = mihomo_core::RuntimeGenerations::from_config(&initial).unwrap();
    let old = generations.pin().unwrap();
    old.snapshot().initialize_resolver().unwrap();
    let controller = Arc::new(HealthState::with_tls(
        old.snapshot().clone(),
        TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let controller_job = {
        let controller = controller.clone();
        tokio::spawn(async move {
            let url = HealthUrl::parse(&format!("http://{address}/old")).unwrap();
            controller
                .queued_probe(
                    "DIRECT",
                    &url,
                    &Expected::parse("204").unwrap(),
                    Instant::now() + Duration::from_secs(5),
                )
                .await
                .1
        })
    };
    let (mut old_socket, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut head = [0; 1024];
    let mut used = 0;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !head[..used].ends_with(b"\r\n\r\n") {
            let read = old_socket.read(&mut head[used..]).await.unwrap();
            assert!(read > 0);
            used += read;
        }
    })
    .await
    .unwrap();
    let mut changed = initial.clone();
    changed.runtime.health_check_concurrency = 1;
    let candidate = generations.compile_candidate(&changed).unwrap();
    candidate.snapshot().initialize_resolver().unwrap();
    drop(generations.try_commit(&old, candidate.clone()).unwrap());
    let new_controller =
        HealthState::with_tls(candidate.snapshot().clone(), controller.tls.clone());
    assert!(Arc::ptr_eq(&controller.budget, &new_controller.budget));
    assert!(Arc::ptr_eq(
        &controller.budget,
        &new_controller.cached().budget
    ));
    assert_eq!(controller.budget.limit(), 1);
    assert_eq!(controller.budget.in_use(), 1);
    let probe = HealthProbe::new(candidate.snapshot().clone(), false).unwrap();
    let url = HealthProbeUrl::parse(&format!("http://{address}/new")).unwrap();
    assert_eq!(
        probe
            .check("DIRECT", &url, Instant::now() + Duration::from_millis(20))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(!controller_job.is_finished());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    old_socket
        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), controller_job)
            .await
            .unwrap()
            .unwrap(),
        ProbeResult::Success(_)
    ));
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 1024];
        let mut used = 0;
        while !bytes[..used].ends_with(b"\r\n\r\n") {
            let read = socket.read(&mut bytes[used..]).await.unwrap();
            assert!(read > 0);
            used += read;
        }
        socket
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
    });
    probe
        .check("DIRECT", &url, Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), backend)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(controller.budget.available_permits(), 1);
    old.snapshot().shutdown_resolver().await;
    candidate.snapshot().shutdown_resolver().await;
}
