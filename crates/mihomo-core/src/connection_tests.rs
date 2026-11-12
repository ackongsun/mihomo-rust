use super::*;
use mihomo_common::Destination;
use mihomo_config::parse_config_str;
use mihomo_transport::ProxyStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct DnsPeer {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl DnsPeer {
    async fn start(answer: std::net::Ipv4Addr) -> Self {
        use hickory_resolver::proto::op::Message;
        use hickory_resolver::proto::rr::{RData, Record, RecordType};
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let observed = queries.clone();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 2048];
            for _ in 0..8 {
                let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
                let request = Message::from_vec(&bytes[..length]).unwrap();
                assert_eq!(
                    request.queries[0].name().to_ascii(),
                    "direct-metadata.synthetic.test."
                );
                assert_eq!(request.queries[0].query_type(), RecordType::A);
                observed.fetch_add(1, Ordering::Relaxed);
                let mut response = Message::response(request.id, request.op_code);
                response.queries = request.queries.clone();
                response.metadata.recursion_available = true;
                response.add_answer(Record::from_rdata(
                    request.queries[0].name().clone(),
                    60,
                    RData::A(answer.into()),
                ));
                socket
                    .send_to(&response.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
            panic!("metadata DNS fixture query budget exhausted");
        });
        Self {
            address,
            queries,
            task,
        }
    }
}
impl Drop for DnsPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn tracked_localhost_uses_hosts_dns_mode_for_the_actual_direct_socket() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        // Prepare only synthetic explicit DNS state. The builtin localhost
        // path must not send a query to this unused loopback endpoint.
        let config = parse_config_str("dns: {enable: true, ipv6: false, nameserver: ['127.0.0.1:9'], use-hosts: true, use-system-hosts: false}\nrules: ['MATCH,DIRECT']").unwrap();
        let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
        snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
        let flow = FlowMetadata::new(Network::Tcp, Destination::Domain("localhost".into()), target.port());
        let TrackedTcp::Stream(mut stream, guard) = snapshot.connect_tcp_tracked(
            &flow, tokio::time::Instant::now() + Duration::from_secs(1), ConnectionContext::new("HTTP", None),
        ).await.unwrap() else { panic!("expected localhost stream") };
        stream.write_all(b"localhost-owner").await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 15];
        accepted.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"localhost-owner");
        let view = snapshot.connections().snapshot();
        let metadata = &view.connections[0].metadata;
        assert_eq!(metadata.host, "localhost");
        assert_eq!(metadata.destination_ip, Some(target.ip()));
        assert_eq!(metadata.remote_destination, target.ip().to_string());
        assert_eq!(metadata.dns_mode, "hosts");
        assert_eq!(stream.peer_addr().unwrap(), target);
        drop(stream);
        drop(guard);
        snapshot.shutdown_resolver().await;
    }).await.expect("tracked localhost metadata deadline");
}

#[tokio::test]
async fn tracked_udp_metadata_uses_final_direct_resolution_and_builtin_hosts() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let main = DnsPeer::start(std::net::Ipv4Addr::new(127, 0, 0, 2)).await;
        let direct = DnsPeer::start(std::net::Ipv4Addr::LOCALHOST).await;
        let config = parse_config_str(&format!(
            "dns: {{enable: true, ipv6: false, nameserver: ['{}'], direct-nameserver: ['{}'], use-hosts: true, use-system-hosts: false}}\nrules: ['IP-CIDR,127.0.0.2/32,DIRECT', 'MATCH,DIRECT']", main.address, direct.address,
        )).unwrap();
        let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
        snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
        let flow = FlowMetadata::new(Network::Udp, Destination::Domain("direct-metadata.synthetic.test".into()), 5001).with_source_addr("127.0.0.1:23001".parse().unwrap());
        let plan = snapshot.udp_route_tracked(&flow, ConnectionContext::new("Socks5", None)).await.unwrap();
        assert_eq!(plan.route, crate::UdpRoute::Direct("127.0.0.1:5001".parse().unwrap()));
        let guard = plan.register().unwrap();
        let view = snapshot.connections().snapshot();
        assert_eq!(view.connections[0].metadata.destination_ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(view.connections[0].rule_payload, "127.0.0.2/32");
        assert!(view.connections[0].metadata.remote_destination.is_empty());
        assert_eq!(main.queries.load(Ordering::Relaxed), 1);
        assert_eq!(direct.queries.load(Ordering::Relaxed), 1);
        drop(guard);
        let localhost = FlowMetadata::new(Network::Udp, Destination::Domain("localhost".into()), 5002).with_source_addr("127.0.0.1:23002".parse().unwrap());
        let guard = snapshot.udp_route_tracked(&localhost, ConnectionContext::new("Tun", None)).await.unwrap().register().unwrap();
        assert_eq!(snapshot.connections().snapshot().connections[0].metadata.dns_mode, "hosts");
        assert_eq!(main.queries.load(Ordering::Relaxed), 1);
        assert_eq!(direct.queries.load(Ordering::Relaxed), 1);
        drop(guard);
        snapshot.shutdown_resolver().await;
    }).await.expect("UDP direct metadata deadline");
}

#[tokio::test]
async fn direct_metadata_uses_the_actual_socket_when_a_separate_resolver_overrides_rule_ip() {
    tokio::time::timeout(Duration::from_secs(3), async {
        for alias in [false, true] {
            let main = DnsPeer::start(std::net::Ipv4Addr::new(127, 0, 0, 2)).await;
            let direct = DnsPeer::start(std::net::Ipv4Addr::LOCALHOST).await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let route = if alias { "direct-alias" } else { "DIRECT" };
            let nodes = if alias { "proxies: [{name: direct-alias, type: direct}]\n" } else { "" };
            let config = parse_config_str(&format!(
                "{nodes}dns: {{enable: true, ipv6: false, nameserver: ['{}'], direct-nameserver: ['{}'], use-hosts: false, use-system-hosts: false}}\nrules: ['IP-CIDR,127.0.0.2/32,{route}', 'MATCH,REJECT']",
                main.address, direct.address,
            )).unwrap();
            let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
            snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
            let flow = FlowMetadata::new(Network::Tcp, Destination::Domain("direct-metadata.synthetic.test".into()), target.port());
            let TrackedTcp::Stream(mut stream, guard) = snapshot.connect_tcp_tracked(
                &flow, tokio::time::Instant::now() + Duration::from_secs(1), ConnectionContext::new("Socks5", None),
            ).await.unwrap() else { panic!("expected direct stream") };
            stream.write_all(b"actual-direct").await.unwrap();
            let (mut accepted, _) = listener.accept().await.unwrap();
            let mut payload = [0; 13];
            accepted.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"actual-direct");
            let view = snapshot.connections().snapshot();
            assert_eq!(view.connections[0].rule, "IPCIDR");
            assert_eq!(view.connections[0].rule_payload, "127.0.0.2/32");
            assert_eq!(view.connections[0].chains, [route]);
            assert_eq!(view.connections[0].metadata.destination_ip, Some(target.ip()));
            assert_eq!(view.connections[0].metadata.remote_destination, target.ip().to_string());
            assert_eq!(stream.peer_addr().unwrap(), target);
            assert_eq!(main.queries.load(Ordering::Relaxed), 1);
            assert_eq!(direct.queries.load(Ordering::Relaxed), 1);
            drop(stream); drop(guard);
            snapshot.shutdown_resolver().await;
        }
    }).await.expect("direct metadata override deadline");
}

fn info() -> ConnectionInfo {
    let flow = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip("127.0.0.1".parse().unwrap()),
        8080,
    )
    .with_source_addr("127.0.0.1:23001".parse().unwrap())
    .with_process_name("synthetic-client");
    ConnectionInfo {
        id: String::new(),
        metadata: ConnectionMetadata::from_flow(
            &flow,
            ConnectionContext::new("Socks5", Some("127.0.0.1:1080".parse().unwrap())),
            None,
            "normal",
        ),
        upload: 0,
        download: 0,
        start: SystemTime::UNIX_EPOCH,
        chains: vec!["DIRECT".into()],
        provider_chains: vec![],
        rule: "Match".into(),
        rule_payload: String::new(),
    }
}

#[test]
fn traffic_totals_and_memory_cache_do_not_acquire_the_entry_lock() {
    let registry = Arc::new(ConnectionRegistry::new());
    let guard = registry.register(info()).unwrap();
    guard.record_upload(17);
    guard.record_download(23);
    let entries = registry.state.lock().unwrap();
    let owned = registry.clone();
    let (sent, received) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        owned.set_memory_usage(3 * 1024 * 1024);
        sent.send((owned.traffic_totals(), owned.memory_usage()))
            .unwrap();
    });
    let observed = received.recv_timeout(Duration::from_secs(1));
    drop(entries);
    reader.join().unwrap();
    assert_eq!(observed.unwrap(), ((17, 23), 3 * 1024 * 1024));
}

#[test]
fn traffic_totals_survive_owners_without_copying_or_resetting_snapshots() {
    let registry = Arc::new(ConnectionRegistry::new());
    let guard = registry.register(info()).unwrap();
    guard.record_upload(7);
    guard.record_download(11);
    assert!(registry.snapshot_limited(1).is_err());
    for _ in 0..8 {
        assert_eq!(registry.traffic_totals(), (7, 11));
    }
    drop(guard);
    assert!(registry.snapshot().connections.is_empty());
    assert_eq!(registry.traffic_totals(), (7, 11));
    let later = registry.register(info()).unwrap();
    later.record_upload(2);
    later.record_download(3);
    assert_eq!(registry.traffic_totals(), (9, 14));
}

#[test]
fn memory_cache_updates_public_snapshots_without_observation_storage() {
    let registry = ConnectionRegistry::new();
    let retained = registry.budget.used.load(Ordering::Acquire);
    assert_eq!(registry.memory_usage(), 0);
    assert_eq!(registry.snapshot().memory, 0);
    for bytes in [1024, 17 * 1024 * 1024, u64::MAX] {
        registry.set_memory_usage(bytes);
        assert_eq!(registry.memory_usage(), bytes);
        assert_eq!(registry.snapshot().memory, bytes);
        assert_eq!(registry.traffic_totals(), (0, 0));
        assert_eq!(registry.budget.used.load(Ordering::Acquire), retained);
    }
}

#[tokio::test]
async fn close_is_sticky_repeatable_and_only_the_last_guard_removes_the_entry() {
    let registry = Arc::new(ConnectionRegistry::new());
    let guard = registry.register(info()).unwrap();
    let clone = guard.clone();
    let id = registry.snapshot().connections[0].id.clone();
    let parsed = uuid::Uuid::parse_str(&id).unwrap();
    assert_eq!(parsed.get_version_num(), 4);
    assert_ne!(
        registry.snapshot().connections[0].start,
        SystemTime::UNIX_EPOCH
    );
    assert!(!registry.close("not-a-uuid"));
    for variant in [
        id.to_ascii_uppercase(),
        parsed.simple().to_string(),
        parsed.urn().to_string(),
        format!("{{{id}}}"),
    ] {
        if variant != id {
            assert!(!registry.close(&variant));
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(10), guard.cancelled())
            .await
            .is_err()
    );
    assert!(registry.close(&id));
    assert!(registry.close(&id));
    tokio::time::timeout(Duration::from_secs(1), guard.cancelled())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), guard.cancelled())
        .await
        .unwrap();
    drop(guard);
    assert_eq!(registry.snapshot().connections.len(), 1);
    registry.close_all();
    tokio::time::timeout(Duration::from_secs(1), clone.cancelled())
        .await
        .unwrap();
    drop(clone);
    assert!(registry.snapshot().connections.is_empty());
    assert!(!registry.close(&id));
    // Closing all affects current owners, never later connections.
    let next = registry.register(info()).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), next.cancelled())
            .await
            .is_err()
    );
}

#[test]
fn registry_rejects_entry_count_bytes_snapshot_copy_and_entropy_failures() {
    let registry = Arc::new(ConnectionRegistry::new());
    let mut guards = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        match registry.register(info()) {
            Ok(guard) => guards.push(guard),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                break;
            }
        }
    }
    assert!(!guards.is_empty());
    assert!(guards.len() <= MAX_CONNECTIONS);
    assert!(registry.register(info()).is_err());
    assert!(registry.snapshot_limited(1).is_err());
    assert_eq!(
        registry
            .snapshot_limited(MAX_RETAINED_BYTES)
            .unwrap()
            .connections
            .len(),
        guards.len()
    );
    drop(guards);
    assert!(registry.snapshot().connections.is_empty());
    let mut huge = info();
    huge.metadata.inbound_name = "private-sentinel".repeat(MAX_RETAINED_BYTES / 8);
    let error = registry.register(huge).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(!error.to_string().contains("private-sentinel"));
    let error = registry
        .register_with_random(info(), |_| {
            Err(io::Error::other("synthetic entropy failure"))
        })
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(registry.snapshot().connections.is_empty());
    assert!(
        registry.register(info()).is_ok(),
        "failed registration must return all reservations"
    );
}

#[test]
fn udp_cancellation_tokens_release_owners_without_returning_still_retained_storage() {
    let registry = Arc::new(ConnectionRegistry::new());
    let mut metadata = info();
    metadata.metadata.network = "udp";
    let source = "127.0.0.1:23001".parse().unwrap();
    let guard = registry.register_udp(metadata, source).unwrap();
    let token = guard.cancellation();
    let token_clone = token.clone();
    registry.close_all();
    assert!(token.is_cancelled());
    drop(guard);
    assert!(registry.snapshot().connections.is_empty());
    assert!(registry.budget.used.load(Ordering::Acquire) > BASE_BYTES);
    assert!(registry
        .snapshot_limited(128)
        .unwrap()
        .connections
        .is_empty());
    drop(token);
    assert!(registry.budget.used.load(Ordering::Acquire) > BASE_BYTES);
    drop(token_clone);
    assert_eq!(registry.budget.used.load(Ordering::Acquire), BASE_BYTES);
}

#[test]
fn metadata_preserves_all_go_keys_and_unknown_values_without_omission() {
    let metadata = serde_yaml::to_value(info().metadata).unwrap();
    let fields = metadata.as_mapping().unwrap();
    let expected = [
        "network",
        "type",
        "sourceIP",
        "destinationIP",
        "sourceGeoIP",
        "destinationGeoIP",
        "sourceIPASN",
        "destinationIPASN",
        "sourcePort",
        "destinationPort",
        "inboundIP",
        "inboundPort",
        "inboundName",
        "inboundUser",
        "rematchName",
        "host",
        "dnsMode",
        "uid",
        "process",
        "processPath",
        "specialProxy",
        "specialRules",
        "remoteDestination",
        "dscp",
        "sniffHost",
    ];
    assert_eq!(fields.len(), expected.len());
    for key in expected {
        assert!(
            fields.contains_key(serde_yaml::Value::from(key)),
            "missing {key}"
        );
    }
    assert_eq!(metadata["sourceIP"], "127.0.0.1");
    assert_eq!(metadata["sourcePort"], "23001");
    assert_eq!(metadata["inboundPort"], "1080");
    assert_eq!(metadata["process"], "synthetic-client");
    assert!(metadata["sourceGeoIP"].is_null());
    assert!(metadata["destinationGeoIP"].is_null());
    assert_eq!(metadata["processPath"], "");
    let flow = FlowMetadata::new(
        Network::Tcp,
        Destination::Domain("unresolved.test".into()),
        443,
    );
    let metadata = serde_yaml::to_value(ConnectionMetadata::from_flow(
        &flow,
        ConnectionContext::new("HTTP", None),
        None,
        "normal",
    ))
    .unwrap();
    assert_eq!(metadata["sourceIP"], "");
    assert_eq!(metadata["destinationIP"], "");
    assert_eq!(metadata["inboundIP"], "");
    assert_eq!(metadata["sourcePort"], "0");
    assert_eq!(metadata["host"], "unresolved.test");
}

#[test]
fn snapshot_copy_limit_excludes_index_watch_and_retired_meter_storage() {
    let registry = Arc::new(ConnectionRegistry::new());
    let guards = (0..256)
        .map(|_| registry.register(info()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        registry
            .snapshot_limited(512 * 1024)
            .unwrap()
            .connections
            .len(),
        256
    );
    assert!(registry.snapshot_limited(1024).is_err());
    drop(guards);
    let guard = registry.register(info()).unwrap();
    let endpoint = "127.0.0.1:1".parse().unwrap();
    let (local, _remote) = tokio::io::duplex(8);
    let meter = guard.meter(TunnelStream::new(
        ProxyStream::with_codec(local, endpoint, endpoint),
        Vec::new(),
    ));
    drop(guard);
    assert!(registry.budget.used.load(Ordering::Acquire) > BASE_BYTES);
    assert!(registry
        .snapshot_limited(128)
        .unwrap()
        .connections
        .is_empty());
    drop(meter);
    assert_eq!(registry.budget.used.load(Ordering::Acquire), BASE_BYTES);
}

struct PartialIo {
    writes: Arc<AtomicUsize>,
    reads: bool,
}
impl AsyncRead for PartialIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.reads {
            self.reads = true;
            output.put_slice(b"tail");
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
    }
}
impl AsyncWrite for PartialIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = bytes.len().min(2);
        self.writes.fetch_add(count, Ordering::Relaxed);
        Poll::Ready(Ok(count))
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let count = buffers
            .iter()
            .map(|buffer| buffer.len())
            .sum::<usize>()
            .min(3);
        self.writes.fetch_add(count, Ordering::Relaxed);
        Poll::Ready(Ok(count))
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn live_meter_counts_prefix_partial_vectored_and_success_before_errors_without_double_counting(
) {
    let registry = Arc::new(ConnectionRegistry::new());
    let guard = registry.register(info()).unwrap();
    let endpoint = "127.0.0.1:1".parse().unwrap();
    let writes = Arc::new(AtomicUsize::new(0));
    let callbacks = Arc::new(AtomicUsize::new(0));
    let observed = callbacks.clone();
    let stream = TunnelStream::new(
        ProxyStream::with_codec(
            PartialIo {
                writes: writes.clone(),
                reads: false,
            },
            endpoint,
            endpoint,
        ),
        b"prefix".to_vec(),
    )
    .with_error_callback(move |_| {
        observed.fetch_add(1, Ordering::Relaxed);
    });
    let mut metered = guard.meter(stream);
    assert_eq!(metered.local_addr().unwrap(), endpoint);
    assert_eq!(metered.peer_addr().unwrap(), endpoint);
    let mut bytes = [0; 6];
    metered.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"prefix");
    assert_eq!(metered.read(&mut bytes).await.unwrap(), 4);
    assert!(metered.read(&mut bytes).await.is_err());
    metered.write_all(b"hello").await.unwrap();
    assert!(metered.is_write_vectored());
    assert_eq!(
        metered
            .write_vectored(&[io::IoSlice::new(b"12"), io::IoSlice::new(b"345")])
            .await
            .unwrap(),
        3
    );
    metered.shutdown().await.unwrap();
    let snapshot = registry.snapshot();
    assert_eq!((snapshot.upload_total, snapshot.download_total), (8, 10));
    assert_eq!(
        (
            snapshot.connections[0].upload,
            snapshot.connections[0].download
        ),
        (8, 10)
    );
    assert_eq!(writes.load(Ordering::Relaxed), 8);
    let id = snapshot.connections[0].id.clone();
    assert!(registry.close(&id));
    drop(metered);
    drop(guard);
    assert_eq!(
        callbacks.load(Ordering::Relaxed),
        1,
        "API close/drop is not a node I/O failure"
    );
    let closed = registry.snapshot();
    assert!(closed.connections.is_empty());
    assert_eq!((closed.upload_total, closed.download_total), (8, 10));
    assert_eq!(closed.memory, 0);
}

// These literal-only routing tests model the resolver prepared at startup.
// Native system DNS discovery is unrelated to their one-second dial budget.
fn initialize_literal_resolver(snapshot: &RuntimeSnapshot) {
    snapshot
        .resolver
        .set(Ok(mihomo_transport::AddressResolver::from_nameserver(
            "127.0.0.1:9".parse().unwrap(),
        )
        .unwrap()))
        .unwrap();
}

#[tokio::test]
async fn tracked_connection_captures_the_actual_nested_route_and_rule_once() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let config = parse_config_str(&format!(
            "proxy-groups: [{{name: outer, type: select, proxies: [inner]}}, {{name: inner, type: select, proxies: [DIRECT]}}]\nrules: ['DST-PORT,{},outer', 'MATCH,REJECT']", target.port()
        )).unwrap();
        let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
        initialize_literal_resolver(&snapshot);
        let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(target.ip()), target.port()).with_process_name("trusted-process");
        for (mode, expected) in [
            (crate::RoutingMode::Rule, vec!["DIRECT", "inner", "outer"]),
            (crate::RoutingMode::Global, vec!["DIRECT", "inner", "outer", "GLOBAL"]),
            (crate::RoutingMode::Direct, vec!["DIRECT"]),
        ] {
            snapshot.set_mode(mode);
            snapshot.try_select_group("GLOBAL", "outer").unwrap();
            let TrackedTcp::Stream(stream, guard) = snapshot.connect_tcp_tracked(&flow, tokio::time::Instant::now() + Duration::from_secs(1), ConnectionContext::new("Tun", None)).await.unwrap() else { panic!("expected stream") };
            let view = snapshot.connections().snapshot();
            let info = &view.connections[0];
            assert_eq!(info.chains, expected);
            assert_eq!(info.provider_chains, vec![String::new(); expected.len()]);
            assert_eq!(info.metadata.process, "trusted-process");
            assert_eq!(info.metadata.remote_destination, target.ip().to_string());
            if mode == crate::RoutingMode::Rule {
                assert_eq!(info.rule, "DstPort");
                assert_eq!(info.rule_payload, target.port().to_string());
            } else { assert!(info.rule.is_empty() && info.rule_payload.is_empty()); }
            drop(stream); drop(guard);
        }
    }).await.unwrap();
}

#[tokio::test]
async fn tracked_dial_registers_only_established_or_virtual_drop_and_keeps_untracked_calls_out() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let config = parse_config_str("rules: ['MATCH,DIRECT']").unwrap();
        let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
        initialize_literal_resolver(&snapshot);
        let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(target.ip()), target.port());
        let deadline = || tokio::time::Instant::now() + Duration::from_secs(1);
        let untracked = snapshot
            .connect_tcp_with_deadline(&flow, deadline())
            .await
            .unwrap();
        assert!(snapshot.connections().snapshot().connections.is_empty());
        drop(untracked);
        let TrackedTcp::Stream(stream, guard) = snapshot
            .connect_tcp_tracked(&flow, deadline(), ConnectionContext::new("HTTP", None))
            .await
            .unwrap()
        else {
            panic!("expected stream")
        };
        let view = snapshot.connections().snapshot();
        assert_eq!(view.connections.len(), 1);
        assert_eq!(view.connections[0].chains, ["DIRECT"]);
        assert_eq!(view.connections[0].rule, "Match");
        assert_eq!(
            view.connections[0].metadata.destination_port,
            target.port().to_string()
        );
        drop(stream);
        drop(guard);
        drop(listener);
        assert!(snapshot
            .connect_tcp_tracked(&flow, deadline(), ConnectionContext::new("HTTP", None))
            .await
            .is_err());
        assert!(snapshot.connections().snapshot().connections.is_empty());
        for (target, registered) in [("REJECT", false), ("REJECT-DROP", true)] {
            let config = parse_config_str(&format!("rules: ['MATCH,{target}']")).unwrap();
            let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
            let result = snapshot
                .connect_tcp_tracked(&flow, deadline(), ConnectionContext::new("Socks5", None))
                .await;
            if registered {
                let TrackedTcp::Drop(guard) = result.unwrap() else {
                    panic!("expected virtual drop")
                };
                assert_eq!(
                    snapshot.connections().snapshot().connections[0].chains,
                    ["REJECT-DROP"]
                );
                snapshot.connections().close_all();
                guard.cancelled().await;
                drop(guard);
            } else {
                assert!(result.is_err());
            }
            assert!(snapshot.connections().snapshot().connections.is_empty());
        }
    })
    .await
    .unwrap();
}
