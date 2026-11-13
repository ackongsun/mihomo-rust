use super::*;
use mihomo_config::parse_config_str;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn shared_snapshot(yaml: &str, connections: Arc<ConnectionRegistry>) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config_with_connections(&parse_config_str(yaml).unwrap(), connections)
        .unwrap()
}

fn literal_resolver(snapshot: &RuntimeSnapshot) {
    snapshot
        .resolver
        .set(Ok(AddressResolver::from_nameserver(
            "127.0.0.1:9".parse().unwrap(),
        )
        .unwrap()))
        .unwrap();
}

fn flow(target: SocketAddr) -> FlowMetadata {
    FlowMetadata::new(Network::Tcp, Destination::Ip(target.ip()), target.port())
}

async fn connected_pair(
    snapshot: &RuntimeSnapshot,
    listener: &TcpListener,
) -> (MeteredTunnel, ConnectionGuard, TcpStream) {
    let TrackedTcp::Stream(stream, guard) = snapshot
        .connect_tcp_tracked(
            &flow(listener.local_addr().unwrap()),
            tokio::time::Instant::now() + Duration::from_secs(1),
            ConnectionContext::new("Socks5", None),
        )
        .await
        .unwrap()
    else {
        panic!("expected an established tracked TCP stream")
    };
    let (accepted, _) = listener.accept().await.unwrap();
    (stream, guard, accepted)
}

async fn exchange(
    stream: &mut MeteredTunnel,
    accepted: &mut TcpStream,
    upload: &[u8],
    download: &[u8],
) {
    stream.write_all(upload).await.unwrap();
    let mut received = vec![0; upload.len()];
    accepted.read_exact(&mut received).await.unwrap();
    assert_eq!(received, upload);
    accepted.write_all(download).await.unwrap();
    let mut received = vec![0; download.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, download);
}

#[tokio::test]
async fn replacement_generation_keeps_old_stream_visible_and_can_cancel_its_owner() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let connections = Arc::new(ConnectionRegistry::new());
        let old = shared_snapshot(
            "proxy-groups: [{name: old-choice, type: select, proxies: [DIRECT]}]\nrules: ['MATCH,old-choice']",
            connections.clone(),
        );
        literal_resolver(&old);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut stream, guard, mut accepted) = connected_pair(&old, &listener).await;
        exchange(&mut stream, &mut accepted, b"old-upload", b"old-reply").await;
        let before = old.connections().snapshot();
        let id = before.connections[0].id.clone();
        assert_eq!(before.connections[0].chains, ["DIRECT", "old-choice"]);

        let replacement = shared_snapshot("rules: ['MATCH,REJECT']", connections);
        old.shutdown_resolver().await;
        drop(old);
        let after = replacement.connections().snapshot();
        assert_eq!(after.connections.len(), 1);
        assert_eq!(after.connections[0].id, id);
        assert_eq!(after.connections[0].chains, ["DIRECT", "old-choice"]);
        assert_eq!((after.upload_total, after.download_total), (10, 9));

        let owner = tokio::spawn(async move {
            guard.cancelled().await;
            drop(stream);
            drop(guard);
        });
        assert!(replacement.connections().close(&id));
        owner.await.unwrap();
        assert_eq!(accepted.read(&mut [0; 1]).await.unwrap(), 0);
        let closed = replacement.connections().snapshot();
        assert!(closed.connections.is_empty());
        assert_eq!((closed.upload_total, closed.download_total), (10, 9));
    })
    .await
    .expect("cross-generation close deadline");
}

#[tokio::test]
async fn application_byte_totals_survive_completed_streams_and_new_generations() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let config = parse_config_str("rules: ['MATCH,DIRECT']").unwrap();
        let old = RuntimeSnapshot::from_config(&config).unwrap();
        literal_resolver(&old);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut stream, guard, mut accepted) = connected_pair(&old, &listener).await;
        exchange(&mut stream, &mut accepted, b"before", b"first-response").await;
        drop(stream);
        drop(guard);
        drop(accepted);
        assert!(old.connections().snapshot().connections.is_empty());
        assert_eq!(old.connections().traffic_totals(), (6, 14));

        let replacement =
            RuntimeSnapshot::from_config_with_connections(&config, old.connections().clone())
                .unwrap();
        literal_resolver(&replacement);
        let independent = RuntimeSnapshot::from_config(&config).unwrap();
        assert_eq!(independent.connections().traffic_totals(), (0, 0));
        let (mut stream, guard, mut accepted) = connected_pair(&replacement, &listener).await;
        exchange(&mut stream, &mut accepted, b"after", b"second-response").await;
        assert_eq!(replacement.connections().traffic_totals(), (11, 29));
        assert_eq!(old.connections().traffic_totals(), (11, 29));
        let active = replacement.connections().snapshot();
        assert_eq!(active.connections.len(), 1);
        assert_eq!(
            (active.connections[0].upload, active.connections[0].download),
            (5, 15)
        );
        drop(stream);
        drop(guard);
        assert_eq!(replacement.connections().traffic_totals(), (11, 29));
        old.shutdown_resolver().await;
        replacement.shutdown_resolver().await;
    })
    .await
    .expect("cross-generation application accounting deadline");
}

#[test]
fn sharing_connections_keeps_rules_modes_and_manual_choices_generation_local() {
    let connections = Arc::new(ConnectionRegistry::new());
    let old = shared_snapshot(
        "proxy-groups: [{name: choice, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,choice']",
        connections.clone(),
    );
    let replacement = shared_snapshot(
        "proxy-groups: [{name: choice, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,REJECT']",
        connections,
    );
    let target = flow("127.0.0.1:12345".parse().unwrap());
    assert_eq!(
        old.resolve_route(&target, None, None).unwrap(),
        Some("choice")
    );
    assert_eq!(
        replacement.resolve_route(&target, None, None).unwrap(),
        Some("REJECT")
    );
    old.try_select_group("choice", "REJECT").unwrap();
    assert_eq!(old.proxy_info("choice").unwrap().now, Some("REJECT"));
    assert_eq!(
        replacement.proxy_info("choice").unwrap().now,
        Some("DIRECT")
    );
    replacement.set_mode(RoutingMode::Direct);
    assert_eq!(old.mode(), RoutingMode::Rule);
    assert_eq!(
        replacement.resolve_route(&target, None, None).unwrap(),
        Some("DIRECT")
    );
    old.connections().set_memory_usage(4096);
    assert_eq!(replacement.connections().memory_usage(), 4096);
}

#[tokio::test]
async fn failed_generation_compilation_leaves_active_stream_and_registry_unchanged() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let old =
            RuntimeSnapshot::from_config(&parse_config_str("rules: ['MATCH,DIRECT']").unwrap())
                .unwrap();
        literal_resolver(&old);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut stream, guard, mut accepted) = connected_pair(&old, &listener).await;
        exchange(&mut stream, &mut accepted, b"first", b"reply").await;
        old.connections().set_memory_usage(8192);
        let before = old.connections().snapshot();
        let rejected = parse_config_str("rules: ['MATCH,undefined-reload-target']").unwrap();
        assert!(matches!(
            RuntimeSnapshot::from_config_with_connections(&rejected, old.connections().clone()),
            Err(CoreError::UnknownRuleTarget(_))
        ));
        let after = old.connections().snapshot();
        assert_eq!(after.connections.len(), 1);
        assert_eq!(after.connections[0].id, before.connections[0].id);
        assert_eq!(
            (after.upload_total, after.download_total, after.memory),
            (5, 5, 8192)
        );
        assert!(!guard.is_cancelled());
        exchange(&mut stream, &mut accepted, b"still-alive", b"second").await;
        assert_eq!(old.connections().traffic_totals(), (16, 11));
        drop(stream);
        drop(guard);
        assert!(old.connections().snapshot().connections.is_empty());
        old.shutdown_resolver().await;
    })
    .await
    .expect("failed generation preservation deadline");
}
