use super::*;
use crate::reload_diagnostics::tests::Capture;

#[tokio::test]
async fn accepted_retired_capacity_rejection_emits_once_preserves_flows_and_recovers() {
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let _entered = tracing::dispatcher::set_default(&dispatch);
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(target.ip()), target.port());
        let mut tunnel = fixture
            .generations
            .pin()
            .unwrap()
            .snapshot()
            .connect_tcp(&flow)
            .await
            .unwrap();
        let (mut socket, _) = origin.accept().await.unwrap();
        let mut pins = Vec::new();
        for index in 0..RETIRED_LIMIT {
            pins.push(fixture.generations.pin().unwrap().snapshot().clone());
            let mut candidate = config(if index % 2 == 0 { "direct" } else { "global" });
            candidate.authentication = vec![format!("fixture:private-sentinel-{index}")];
            fixture.handle.reload(candidate).unwrap().await.unwrap();
        }
        let before = fixture.generations.pin().unwrap();
        assert_eq!(
            fixture.handle.reload(config("rule")).unwrap().await,
            Err(ReloadError::RetainedLimit)
        );
        let rejected_events = capture.events();
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &before));
        tunnel.write_all(b"old-flow").await.unwrap();
        let mut bytes = [0; 8];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"old-flow");
        dns_alive(&pins[0]).await;
        let released = pins.remove(1);
        let weak = Arc::downgrade(&released);
        drop(released);
        while weak.upgrade().is_some() {
            sleep(Duration::from_millis(10)).await;
        }
        fixture
            .handle
            .reload(config("rule"))
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            fixture.generations.pin().unwrap().snapshot().mode(),
            RoutingMode::Rule
        );
        socket.write_all(b"survived").await.unwrap();
        tunnel.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"survived");
        tunnel.shutdown().await.unwrap();
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        socket.shutdown().await.unwrap();
        drop(tunnel);
        drop(pins);
        drop(before);
        fixture.finish().await;
        assert_eq!(rejected_events.len(), 1);
        assert!(rejected_events[0].contains("retired runtime generation capacity exceeded"));
        assert!(rejected_events[0].contains("stage=\"policy\""));
        assert!(!rejected_events[0].contains("private-sentinel"));
        assert_eq!(capture.events().len(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn accepted_patch_rejection_emits_once_preserves_control_and_releases_admission() {
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let _entered = tracing::dispatcher::set_default(&dispatch);
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let before = fixture.generations.pin().unwrap();
        let control = before.snapshot().control_state();
        assert_eq!(
            fixture
                .handle
                .patch_request(mihomo_api::ConfigPatchRequest {
                    mode: Some(RoutingMode::Global),
                    log_level: Some(mihomo_config::LogLevel::Debug),
                })
                .unwrap()
                .await,
            Err(ReloadError::NotImplemented)
        );
        let rejected_events = capture.events();
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &before));
        assert_eq!(before.snapshot().control_state(), control);
        old_provider_alive(before.snapshot()).await;
        fixture
            .handle
            .patch_request(mihomo_api::ConfigPatchRequest {
                mode: Some(RoutingMode::Direct),
                log_level: None,
            })
            .unwrap()
            .await
            .unwrap();
        assert_eq!(before.snapshot().mode(), RoutingMode::Direct);
        fixture.finish().await;
        assert_eq!(rejected_events.len(), 1);
        assert!(rejected_events[0].contains("runtime configuration patch is not implemented"));
        assert!(rejected_events[0].contains("stage=\"policy\""));
        assert_eq!(capture.events().len(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn file_http_payload_and_http_path_failures_emit_once_and_preserve_the_old_generation() {
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let _entered = tracing::dispatcher::set_default(&dispatch);
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        let missing = fixture.directory.0.join("private-sentinel.yaml");
        let requests = [
            Input::File,
            Input::Http(mihomo_api::ConfigReloadRequest {
                payload: "dns: {enable: [private-sentinel]}".into(),
                ..Default::default()
            }),
            Input::Http(mihomo_api::ConfigReloadRequest {
                path: missing.to_string_lossy().into_owned(),
                ..Default::default()
            }),
        ];
        for (index, input) in requests.into_iter().enumerate() {
            let error = fixture.handle.submit(input).unwrap().await.unwrap_err();
            assert_eq!(
                error,
                if index == 2 {
                    ReloadError::InvalidPath
                } else {
                    ReloadError::InvalidConfig
                }
            );
            assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
            let events = capture.events();
            assert_eq!(events.len(), index + 1);
            let event = events.last().unwrap();
            assert!(event.contains(if index == 1 {
                "stage=\"config-parse\""
            } else {
                "stage=\"config-read\""
            }));
            assert!(event.contains(if index == 1 {
                "field=\"dns.enable\""
            } else {
                "io_kind=NotFound"
            }));
            assert!(!event.contains("private-sentinel"));
            assert!(!event.contains(&fixture.directory.0.to_string_lossy().to_string()));
        }
        old_provider_alive(old.snapshot()).await;
        dns_alive(old.snapshot()).await;
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropped_receipts_still_report_owned_resource_and_policy_failures_once() {
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let _entered = tracing::dispatcher::set_default(&dispatch);
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        let missing = parse_config_str(&yaml("direct", "rule-providers: {p: {type: file, behavior: domain, format: text, path: private-sentinel.txt}}" )).unwrap();
        drop(fixture.handle.reload(missing).unwrap());
        while capture.events().is_empty() { tokio::task::yield_now().await; }
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        let mut binding = config("direct");
        binding.general.mixed_port = Some(17890);
        assert_eq!(admit_when_idle(&fixture.handle, binding).await.await, Err(ReloadError::RequiresRestart));
        let events = capture.events();
        assert_eq!(events.len(), 2);
        assert!(events[0].contains("stage=\"provider\""));
        assert!(events[0].contains("io_kind=NotFound"));
        assert!(!events[0].contains("private-sentinel"));
        assert!(events[1].contains("runtime changes require restart"));
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        fixture.finish().await;
    }).await.unwrap();
}

#[tokio::test]
async fn owned_preparation_cancellation_does_not_report_an_error() {
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let _entered = tracing::dispatcher::set_default(&dispatch);
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receipt = fixture
            .handle
            .reload(downloaded(origin.local_addr().unwrap()))
            .unwrap();
        let mut socket = request_socket(&origin).await;
        let exit = fixture.shutdown().await;
        assert_eq!(receipt.await, Err(ReloadError::Stopped));
        peer_closed(&mut socket).await;
        assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
        assert!(capture.events().is_empty());
        exit.finish().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dns_compile_failures_from_typed_file_and_http_sources_report_field_and_code_once() {
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let _entered = tracing::dispatcher::set_default(&dispatch);
    timeout(WAIT, async {
        let mut fixture = Fixture::new().await;
        let old = fixture.generations.pin().unwrap();
        let mut document: serde_yaml::Value = serde_yaml::from_str(&yaml("rule", INLINE)).unwrap();
        document["dns"]["fake-ip-filter-mode"] = "rule".into();
        document["dns"]["fake-ip-filter"] = serde_yaml::Value::Sequence(vec![
            "DOMAIN-REGEX,^私密-private-dns-sentinel$,real-ip".into(),
        ]);
        let payload = serde_yaml::to_string(&document).unwrap();
        for index in 0..3 {
            let receipt = match index {
                0 => fixture.handle.reload(parse_config_str(&payload).unwrap()),
                1 => {
                    fs::write(fixture.directory.0.join("config.yaml"), &payload).unwrap();
                    fixture.handle.reload_from_file()
                }
                _ => fixture
                    .handle
                    .http_request(mihomo_api::ConfigReloadRequest {
                        payload: payload.clone(),
                        ..Default::default()
                    }),
            }
            .unwrap();
            assert_eq!(receipt.await, Err(ReloadError::InvalidConfig));
            assert!(Arc::ptr_eq(&fixture.generations.pin().unwrap(), &old));
            let events = capture.events();
            assert_eq!(events.len(), index + 1);
            let event = events.last().unwrap();
            assert!(event.contains("stage=\"compile\""), "{event}");
            assert!(event.contains("field=\"dns.fake-ip-filter\""), "{event}");
            assert!(event.contains("code=\"unsupported-regex\""), "{event}");
            assert!(!event.contains("private-dns-sentinel") && !event.contains("私密"));
            dns_alive(old.snapshot()).await;
            old_provider_alive(old.snapshot()).await;
        }
        fixture
            .handle
            .reload(config("direct"))
            .unwrap()
            .await
            .unwrap();
        assert_eq!(capture.events().len(), 3);
        fixture.finish().await;
    })
    .await
    .unwrap();
}
