//! HTTP/2 shares the HTTP policy, collector budgets and byte ownership.
use super::*;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let length = payload.len();
    let mut bytes = vec![
        (length >> 16) as u8,
        (length >> 8) as u8,
        length as u8,
        kind,
        flags,
        0,
        0,
        0,
        u8::from(matches!(kind, 0 | 1 | 9)),
    ];
    bytes.extend_from_slice(payload);
    bytes
}

fn request(host: &str) -> Vec<u8> {
    assert!(host.len() < 127);
    let mut bytes = PREFACE.to_vec();
    bytes.extend(frame(4, 0, &[]));
    let mut block = vec![0x82, 0x86, 0x84, 0x01, host.len() as u8];
    block.extend_from_slice(host.as_bytes());
    bytes.extend(frame(1, 4, &block));
    bytes
}

#[tokio::test]
async fn h2_complete_preread_uses_http_policy_without_another_read() {
    let bytes = request("Inspect.Test.:8080");
    for override_destination in [false, true] {
        let snapshot = snapshot(&format!("sniffer: {{enable: true, override-destination: {override_destination}, sniff: {{HTTP: {{ports: [443]}}}}}}"));
        let mut flow = flow();
        let original = flow.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let captured = inspect(&mut Unread(calls.clone()), &bytes, &snapshot, &mut flow)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(captured, bytes);
        assert_eq!(flow.sniff_host.as_deref(), Some("inspect.test"));
        assert_eq!(
            flow.destination,
            if override_destination {
                Destination::Domain("inspect.test".into())
            } else {
                original.destination
            }
        );
        assert_eq!(flow.destination_port, original.destination_port);
        assert_eq!(flow.source_ip, original.source_ip);
        assert_eq!(flow.source_port, original.source_port);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    let snapshot = snapshot(
        "sniffer: {enable: true, skip-domain: ['inspect.test'], sniff: {HTTP: {ports: [443]}}}",
    );
    let mut flow = flow();
    let original = flow.clone();
    assert_eq!(
        inspect(
            &mut Unread(Arc::new(AtomicUsize::new(0))),
            &bytes,
            &snapshot,
            &mut flow
        )
        .await
        .unwrap()
        .unwrap(),
        bytes
    );
    assert_eq!(flow, original);
}

#[tokio::test]
async fn h2_every_initial_split_preserves_frame_bytes_and_coalesced_payload_at_eof() {
    let snapshot = snapshot("");
    let mut bytes = request("inspect.test");
    bytes.extend(frame(0, 1, b"binary\x00payload\xff"));
    let head_len = request("inspect.test").len();
    for split in 0..=head_len {
        let (mut client, mut accepted) = tokio::io::duplex(8);
        let suffix = bytes[split..].to_vec();
        let writer = tokio::spawn(async move {
            client.write_all(&suffix).await.unwrap();
            client.shutdown().await.unwrap();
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

#[tokio::test(start_paused = true)]
async fn h2_slow_preface_does_not_refresh_the_detection_deadline() {
    let snapshot = snapshot("");
    let bytes = request("too-late.test");
    let rest = bytes[PREFACE.len()..].to_vec();
    let (mut client, mut accepted) = tokio::io::duplex(256);
    let writer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(900)).await;
        client.write_all(&PREFACE[..3]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        client.write_all(&PREFACE[3..]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.write_all(&rest).await.unwrap();
    });
    let mut flow = flow();
    let original = flow.clone();
    let start = tokio::time::Instant::now();
    let mut captured = inspect(&mut accepted, &[], &snapshot, &mut flow)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tokio::time::Instant::now() - start,
        Duration::from_millis(1900)
    );
    assert_eq!(captured, PREFACE);
    assert_eq!(flow, original);
    accepted.read_to_end(&mut captured).await.unwrap();
    assert_eq!(captured, bytes);
    writer.await.unwrap();
}

#[tokio::test]
async fn h2_malformed_frames_and_incomplete_eof_fall_back_with_exact_bytes() {
    let snapshot = snapshot("");
    let complete = request("incomplete.test");
    let mut invalid_stream = complete.clone();
    // The SETTINGS frame occupies nine bytes after the connection preface.
    invalid_stream[PREFACE.len() + 9 + 8] = 0;
    let mut invalid_hpack = PREFACE.to_vec();
    invalid_hpack.extend(frame(4, 0, &[]));
    invalid_hpack.extend(frame(1, 4, &[0x80]));
    for bytes in [
        PREFACE[..3].to_vec(),
        complete[..complete.len() - 1].to_vec(),
        invalid_stream,
        invalid_hpack,
    ] {
        let (mut client, mut accepted) = tokio::io::duplex(8);
        let sent = bytes.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&sent).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut flow = flow();
        let original = flow.clone();
        let mut captured = inspect(&mut accepted, &[], &snapshot, &mut flow)
            .await
            .unwrap()
            .unwrap();
        accepted.read_to_end(&mut captured).await.unwrap();
        assert_eq!(captured, bytes);
        assert_eq!(flow, original);
        writer.await.unwrap();
    }
}

#[tokio::test]
async fn h2_wire_budget_leaves_unread_tail_available_to_the_relay() {
    let snapshot = snapshot("");
    let mut prefix = PREFACE.to_vec();
    prefix.extend(frame(4, 0, &[]));
    for _ in 0..3 {
        prefix.extend(frame(0xee, 0, &vec![0; 16_384]));
    }
    let remaining = MAX_PREFIX - prefix.len() - 9;
    prefix.extend(frame(0xee, 0, &vec![0; remaining]));
    assert_eq!(prefix.len(), MAX_PREFIX);
    let (mut client, mut accepted) = tokio::io::duplex(16);
    client.write_all(b"relay-tail").await.unwrap();
    client.shutdown().await.unwrap();
    let mut flow = flow();
    let original = flow.clone();
    let mut captured = inspect(&mut accepted, &prefix, &snapshot, &mut flow)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(captured, prefix);
    assert_eq!(flow, original);
    accepted.read_to_end(&mut captured).await.unwrap();
    prefix.extend_from_slice(b"relay-tail");
    assert_eq!(captured, prefix);
}
