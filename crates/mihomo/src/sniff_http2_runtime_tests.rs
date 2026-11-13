//! Prior-knowledge H2 follows the same authenticated tunnel/stream owners.
use super::*;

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

fn payload(body_length: usize) -> (Vec<u8>, usize) {
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    bytes.extend(frame(4, 0, &[]));
    // Literal without indexing, static name index 1 (:authority).
    bytes.extend(frame(
        1,
        4,
        &[
            0x82, 0x86, 0x84, 0x01, 9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't',
        ],
    ));
    let header_length = bytes.len();
    let body: Vec<_> = (0..body_length).map(|index| (index % 251) as u8).collect();
    let chunks: Vec<_> = body.chunks(16_384).collect();
    for (index, part) in chunks.iter().enumerate() {
        bytes.extend(frame(0, u8::from(index + 1 == chunks.len()), part));
    }
    (bytes, header_length)
}

#[tokio::test]
async fn h2_socks4_socks5_and_connect_route_http_authority_and_replay_both_halves() {
    for protocol in [4, 5, 1] {
        let generations = RuntimeGenerations::from_config(&config(protocol != 4)).unwrap();
        let state = generations.pin().unwrap().snapshot().clone();
        state.initialize_dns(std::path::Path::new(".")).unwrap();
        state.initialize_resolver().unwrap();
        let origin = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
        let target = origin.local_addr().unwrap();
        let (mut client, accepted) = incoming().await;
        let task = tokio::spawn(handle_connection(
            accepted,
            ListenerKind::Mixed,
            generations,
            Arc::new(Budget::new(1)),
            Arc::from([]),
            Arc::from([]),
        ));
        let (payload, _) = payload(70_001);
        // Both the H2 preface and HPACK authority accompany the proxy handshake.
        open(&mut client, protocol, target, &payload[..128]).await;
        bounded(client.write_all(&payload[128..])).await.unwrap();
        bounded(client.shutdown()).await.unwrap();
        let (mut peer, _) = bounded(origin.accept()).await.unwrap();
        let mut received = Vec::new();
        bounded(peer.read_to_end(&mut received)).await.unwrap();
        assert_eq!(received, payload, "protocol={protocol}");
        // MATCH rejects: the actual accepted origin proves DOMAIN selected DIRECT.
        let view = state.connections().snapshot();
        assert_eq!(view.connections.len(), 1);
        let record = &view.connections[0];
        assert_eq!(record.metadata.sniff_host, "localhost");
        assert_eq!(record.metadata.host, "");
        assert_eq!(record.metadata.destination_ip, Some(target.ip()));
        assert_eq!(
            record.metadata.inbound_user,
            if protocol == 4 { "" } else { "user" }
        );
        assert_eq!(record.upload, payload.len() as u64);
        bounded(peer.write_all(&received)).await.unwrap();
        bounded(peer.write_all(b"h2-tail-after-fin")).await.unwrap();
        bounded(peer.shutdown()).await.unwrap();
        let mut response = Vec::new();
        bounded(client.read_to_end(&mut response)).await.unwrap();
        received.extend_from_slice(b"h2-tail-after-fin");
        assert_eq!(response, received);
        bounded(task).await.unwrap().unwrap();
        let final_view = state.connections().snapshot();
        assert!(final_view.connections.is_empty());
        assert_eq!(final_view.upload_total, payload.len() as u64);
        assert_eq!(final_view.download_total, response.len() as u64);
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn h2_transparent_and_tun_stream_adapters_share_authority_routing_and_replay() {
    // `serve_stream` tests the shared TUN stream adapter, not TUN IP packets.
    for tun in [false, true] {
        let state = Arc::new(RuntimeSnapshot::from_config(&config(false)).unwrap());
        state.initialize_dns(std::path::Path::new(".")).unwrap();
        state.initialize_resolver().unwrap();
        let origin = bounded(TcpListener::bind("127.0.0.1:0")).await.unwrap();
        let target = origin.local_addr().unwrap();
        let (mut client, accepted) = incoming().await;
        let source = client.local_addr().unwrap();
        let task_state = state.clone();
        let task = tokio::spawn(async move {
            if tun {
                crate::transparent_tcp::serve_stream(accepted, source, target, None, task_state)
                    .await
            } else {
                crate::transparent_tcp::serve_tcp(accepted, target, 7893, "TProxy", task_state)
                    .await
            }
        });
        let (payload, header_length) = payload(4097);
        for fragment in payload[..header_length].chunks(3) {
            bounded(client.write_all(fragment)).await.unwrap();
            tokio::task::yield_now().await;
        }
        bounded(client.write_all(&payload[header_length..]))
            .await
            .unwrap();
        bounded(client.shutdown()).await.unwrap();
        let (mut peer, _) = bounded(origin.accept()).await.unwrap();
        let mut received = Vec::new();
        bounded(peer.read_to_end(&mut received)).await.unwrap();
        assert_eq!(received, payload);
        let view = state.connections().snapshot();
        assert_eq!(view.connections.len(), 1);
        let record = &view.connections[0];
        assert_eq!(record.metadata.sniff_host, "localhost");
        assert_eq!(
            record.metadata.inbound_type,
            if tun { "Tun" } else { "TProxy" }
        );
        assert_eq!(record.upload, payload.len() as u64);
        bounded(peer.write_all(b"h2-adapter-tail")).await.unwrap();
        bounded(peer.shutdown()).await.unwrap();
        let mut response = Vec::new();
        bounded(client.read_to_end(&mut response)).await.unwrap();
        assert_eq!(response, b"h2-adapter-tail");
        bounded(task).await.unwrap().unwrap();
        assert!(state.connections().snapshot().connections.is_empty());
        state.shutdown_resolver().await;
    }
}
