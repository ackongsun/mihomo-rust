use super::*;

#[path = "tcp_sniff_http2_tests.rs"]
mod http2_tests;
use mihomo_common::Network;
use mihomo_config::parse_config_str;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};

fn snapshot(extra: &str) -> RuntimeSnapshot {
    let yaml = if extra.is_empty() {
        "sniffer: {enable: true, override-destination: false, sniff: {HTTP: {ports: [443]}, TLS: {ports: [443]}}}".to_owned()
    } else {
        extra.to_owned()
    };
    RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap()
}

fn flow() -> FlowMetadata {
    FlowMetadata::new(
        Network::Tcp,
        Destination::Ip("192.0.2.1".parse().unwrap()),
        443,
    )
    .with_source_addr("192.0.2.2:1234".parse().unwrap())
    .with_inbound_port(7890)
}

struct Unread(Arc<AtomicUsize>);
impl AsyncRead for Unread {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        panic!("ineligible or terminal sniff must not read the stream");
    }
}

struct ReadFailure(io::ErrorKind);
impl AsyncRead for ReadFailure {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::from(self.0)))
    }
}

#[tokio::test]
async fn read_errors_leave_the_original_route_and_replay_prefix_available() {
    let snapshot = snapshot("");
    for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::Interrupted] {
        for prefix in [b"".as_slice(), b"GET / HTTP/1.1\r\nHost: incomplete"] {
            let mut flow = flow();
            let original = flow.clone();
            assert_eq!(
                inspect(&mut ReadFailure(kind), prefix, &snapshot, &mut flow)
                    .await
                    .unwrap()
                    .unwrap(),
                prefix
            );
            assert_eq!(flow, original);
        }
    }
}

#[tokio::test]
async fn disabled_wrong_port_and_explicit_domain_do_not_read_or_copy_a_prefix() {
    let disabled = RuntimeSnapshot::from_config(&parse_config_str("").unwrap()).unwrap();
    let enabled = snapshot("");
    let mut wrong_port = flow();
    wrong_port.destination_port = 22;
    let mut domain = flow();
    domain.destination = Destination::Domain("explicit.test".into());
    for (snapshot, mut flow) in [
        (&disabled, flow()),
        (&enabled, wrong_port),
        (&enabled, domain),
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let original = flow.clone();
        assert!(inspect(
            &mut Unread(calls.clone()),
            b"already buffered",
            snapshot,
            &mut flow
        )
        .await
        .unwrap()
        .is_none());
        assert_eq!(flow, original);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn complete_preread_is_routed_without_another_read_and_keeps_the_dial_ip() {
    let snapshot = snapshot("");
    let mut flow = flow();
    let original = flow.clone();
    let bytes = b"GET / HTTP/1.1\r\nHost: inspect.test\r\n\r\nbody";
    let calls = Arc::new(AtomicUsize::new(0));
    let captured = inspect(&mut Unread(calls.clone()), bytes, &snapshot, &mut flow)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(captured, bytes);
    assert_eq!(flow.sniff_host.as_deref(), Some("inspect.test"));
    assert_eq!(flow.destination, original.destination);
    assert_eq!(flow.source_ip, original.source_ip);
    assert_eq!(flow.source_port, original.source_port);
    assert_eq!(flow.inbound_port, original.inbound_port);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn protocol_override_replaces_only_the_destination_and_clears_old_dns_mapping() {
    let snapshot = snapshot("sniffer: {enable: true, override-destination: false, force-domain: ['old.test'], sniff: {HTTP: {ports: [443], override-destination: true}}}");
    let mut flow = flow();
    flow.dns_host = Some("old.test".into());
    let bytes = b"GET / HTTP/1.1\r\nHost: new.test\r\n\r\n";
    let calls = Arc::new(AtomicUsize::new(0));
    assert_eq!(
        inspect(&mut Unread(calls), bytes, &snapshot, &mut flow)
            .await
            .unwrap()
            .unwrap(),
        bytes
    );
    assert_eq!(flow.destination, Destination::Domain("new.test".into()));
    assert_eq!(flow.sniff_host.as_deref(), Some("new.test"));
    assert_eq!(flow.dns_host, None);
    assert_eq!(flow.destination_port, 443);
}

#[tokio::test]
async fn skipped_host_and_non_protocol_prefix_keep_every_original_byte_and_flow() {
    let snapshot = snapshot(
        "sniffer: {enable: true, skip-domain: ['inspect.test'], sniff: {HTTP: {ports: [443]}}}",
    );
    for bytes in [
        b"GET / HTTP/1.1\r\nHost: inspect.test\r\n\r\ntail".as_slice(),
        &[0, 255, 1, 7],
    ] {
        let mut flow = flow();
        let original = flow.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let captured = inspect(&mut Unread(calls), bytes, &snapshot, &mut flow)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(captured, bytes);
        assert_eq!(flow, original);
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_server_first_client_waits_only_for_the_initial_deadline() {
    let snapshot = snapshot("");
    let (_client, mut accepted) = tokio::io::duplex(64);
    let mut flow = flow();
    let original = flow.clone();
    let start = tokio::time::Instant::now();
    assert!(inspect(&mut accepted, &[], &snapshot, &mut flow)
        .await
        .unwrap()
        .unwrap()
        .is_empty());
    assert_eq!(tokio::time::Instant::now() - start, FIRST_BYTE_TIMEOUT);
    assert_eq!(flow, original);
}

#[tokio::test(start_paused = true)]
async fn fragmented_detection_has_one_deadline_after_first_data_without_refresh() {
    let snapshot = snapshot("");
    let (mut client, mut accepted) = tokio::io::duplex(128);
    let writer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(900)).await;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: inspect.test")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        client.write_all(b"\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.write_all(b"\r\ntail").await.unwrap();
    });
    let mut flow = flow();
    let original = flow.clone();
    let start = tokio::time::Instant::now();
    let captured = inspect(&mut accepted, &[], &snapshot, &mut flow)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tokio::time::Instant::now() - start,
        Duration::from_millis(1900)
    );
    assert_eq!(captured, b"GET / HTTP/1.1\r\nHost: inspect.test\r\n");
    assert_eq!(flow, original);
    let mut remaining = Vec::new();
    accepted.read_to_end(&mut remaining).await.unwrap();
    assert_eq!(remaining, b"\r\ntail");
    writer.await.unwrap();
}

#[tokio::test]
async fn fragmented_header_and_coalesced_payload_survive_eof_exactly_once() {
    let snapshot = snapshot("");
    let bytes = b"GET / HTTP/1.1\r\nHost: inspect.test\r\n\r\npayload";
    for split in 0..bytes.len() {
        let (mut client, mut accepted) = tokio::io::duplex(8);
        let suffix = bytes[split..].to_vec();
        let writer = tokio::spawn(async move {
            client.write_all(&suffix).await.unwrap();
        });
        let mut flow = flow();
        let mut captured = inspect(&mut accepted, &bytes[..split], &snapshot, &mut flow)
            .await
            .unwrap()
            .unwrap();
        accepted.read_to_end(&mut captured).await.unwrap();
        assert_eq!(captured, bytes, "split={split}");
        assert_eq!(
            flow.sniff_host.as_deref(),
            Some("inspect.test"),
            "split={split}"
        );
        writer.await.unwrap();
    }
}

#[tokio::test]
async fn incomplete_eof_falls_back_and_oversized_existing_input_is_not_copied() {
    let snapshot = snapshot("");
    let mut flow = flow();
    let (client, mut accepted) = tokio::io::duplex(8);
    drop(client);
    let bytes = b"GET / HTTP/1.1\r\nHost:";
    assert_eq!(
        inspect(&mut accepted, bytes, &snapshot, &mut flow)
            .await
            .unwrap()
            .unwrap(),
        bytes
    );
    assert_eq!(flow.sniff_host, None);
    let calls = Arc::new(AtomicUsize::new(0));
    assert!(inspect(
        &mut Unread(calls),
        &vec![0; MAX_PREFIX + 1],
        &snapshot,
        &mut flow
    )
    .await
    .unwrap()
    .is_none());
}

#[tokio::test]
async fn dropping_the_owner_cancels_pending_inspection_and_releases_its_stream() {
    let snapshot = snapshot("");
    let (mut client, mut accepted) = tokio::io::duplex(8);
    let (started, receipt) = tokio::sync::oneshot::channel();
    let owner = tokio::spawn(async move {
        let mut flow = flow();
        started.send(()).unwrap();
        inspect(&mut accepted, &[], &snapshot, &mut flow).await
    });
    receipt.await.unwrap();
    owner.abort();
    assert!(owner.await.unwrap_err().is_cancelled());
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
}
