use super::*;
use hickory_resolver::proto::op::{Edns, Query};
use hickory_resolver::proto::rr::{DNSClass, Name, RecordType};
use mihomo_config::{Dns, Profile};
use std::path::Path;
use tokio::net::UdpSocket;

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(3), future)
        .await
        .expect("DNS wire fixture deadline")
}

fn query_message() -> Message {
    let mut message = Message::query();
    message.metadata.id = 0x5678;
    message.metadata.recursion_desired = true;
    message.metadata.checking_disabled = true;
    message.add_query(Query::query(
        Name::from_ascii("dns.test.").unwrap(),
        RecordType::A,
    ));
    message
}
fn query() -> Vec<u8> {
    query_message().to_vec().unwrap()
}
fn runtime() -> Arc<DnsRuntime> {
    let options = Dns {
        enable: true,
        enhanced_mode: Some("fake-ip".into()),
        use_hosts: false,
        use_system_hosts: false,
        nameserver: vec!["127.0.0.1:9".into()],
        ..Dns::default()
    };
    DnsRuntime::from_config(&options, &Profile::default(), Path::new(".")).unwrap()
}

#[test]
fn truncated_wire_ends_at_the_last_complete_record_without_stale_tail_bytes() {
    use hickory_resolver::proto::rr::{rdata::TXT, RData, Record};
    for size in [5, 37, 220] {
        for edns in [false, true] {
            let request = query_message();
            let mut response = empty_answer(&request);
            if edns {
                response.edns = Some(Edns::new());
            }
            for _ in 0..100 {
                response.add_answer(Record::from_rdata(
                    request.queries[0].name().clone(),
                    30,
                    RData::TXT(TXT::new(vec!["x".repeat(size)])),
                ));
            }
            for limit in [512, 1232, 4096, u16::MAX] {
                let wire = encode(&response, limit).unwrap();
                assert!(wire.len() <= usize::from(limit));
                let mut decoder = BinDecoder::new(&wire);
                let decoded = Message::read(&mut decoder).unwrap();
                assert!(
                    decoder.is_empty(),
                    "stale tail: size={size}, EDNS={edns}, limit={limit}"
                );
                assert_eq!(decoded.truncation, decoded.answers.len() < 100);
                if limit == u16::MAX {
                    assert_eq!(decoded.answers, response.answers);
                }
            }
        }
    }
}

#[tokio::test]
async fn udp_answer_without_listener_preserves_fakeip_errors_and_ignore_policy() {
    let runtime = runtime();
    let request = query();
    let reply = answer_udp(&runtime, &request).await.unwrap().unwrap();
    let reply = Message::from_vec(&reply).unwrap();
    assert_eq!(reply.id, 0x5678);
    assert_eq!(reply.answers.len(), 1);
    assert!(reply.recursion_desired);
    assert!(reply.checking_disabled);
    let generation = runtime.pool().unwrap().generation();
    assert!(answer_udp(&runtime, b"short").await.unwrap().is_none());
    assert!(answer_udp(&runtime, &reply.to_vec().unwrap())
        .await
        .unwrap()
        .is_none());
    let mut malformed = request[..12].to_vec();
    malformed[4..6].copy_from_slice(&2u16.to_be_bytes());
    let reply =
        Message::from_vec(&answer_udp(&runtime, &malformed).await.unwrap().unwrap()).unwrap();
    assert_eq!(reply.id, 0x5678);
    assert_eq!(reply.response_code, ResponseCode::FormErr);
    let mut non_in = query_message();
    non_in.queries[0].set_query_class(DNSClass::CH);
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    non_in.edns = Some(edns);
    let reply = Message::from_vec(
        &answer_udp(&runtime, &non_in.to_vec().unwrap())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reply.response_code, ResponseCode::NotImp);
    assert_eq!(reply.queries, non_in.queries);
    assert!(reply.edns.is_some());
    assert_eq!(runtime.pool().unwrap().generation(), generation);
    assert_eq!(
        answer_udp(&runtime, &vec![0; WIRE_LIMIT + 1])
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    runtime.shutdown().await;
}

#[tokio::test]
async fn shutdown_runtime_maps_udp_failure_to_servfail() {
    let runtime = runtime();
    runtime.shutdown().await;
    let response =
        Message::from_vec(&answer_udp(&runtime, &query()).await.unwrap().unwrap()).unwrap();
    assert_eq!(response.id, 0x5678);
    assert_eq!(response.response_code, ResponseCode::ServFail);
    assert!(!response.authoritative);
    assert!(!response.recursion_available);
    assert!(response.answers.is_empty());
}

#[tokio::test]
async fn generic_stream_handles_split_and_coalesced_frames_and_half_close() {
    let runtime = runtime();
    let expected = answer_udp(&runtime, &query()).await.unwrap().unwrap();
    let budget = Arc::new(Semaphore::new(1));
    let (client, socket) = tokio::io::duplex(1);
    let owner = tokio::spawn(serve_tcp(socket, runtime.clone(), budget.clone()));
    let request = query();
    let mut frames = Vec::new();
    frames.extend_from_slice(&(request.len() as u16).to_be_bytes());
    frames.extend_from_slice(&request);
    frames.extend_from_within(..);
    let (mut reader, mut writer) = tokio::io::split(client);
    let sender = tokio::spawn(async move {
        for byte in frames {
            writer.write_all(&[byte]).await.unwrap();
        }
        writer.shutdown().await.unwrap();
    });
    for _ in 0..2 {
        let length = bounded(reader.read_u16()).await.unwrap();
        let mut response = vec![0; usize::from(length)];
        bounded(reader.read_exact(&mut response)).await.unwrap();
        assert_eq!(response, expected);
    }
    bounded(sender).await.unwrap();
    assert_eq!(bounded(reader.read(&mut [0])).await.unwrap(), 0);
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(budget.available_permits(), 1);
    runtime.shutdown().await;
}

#[tokio::test]
async fn generic_stream_rejects_partial_frame_eof_and_exhausted_query_budget() {
    for bytes in [vec![0], vec![0, 4, 0]] {
        let runtime = runtime();
        let (mut client, socket) = tokio::io::duplex(8);
        client.write_all(&bytes).await.unwrap();
        client.shutdown().await.unwrap();
        let error = bounded(serve_tcp(
            socket,
            runtime.clone(),
            Arc::new(Semaphore::new(1)),
        ))
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        runtime.shutdown().await;
    }
    let runtime = runtime();
    let budget = Arc::new(Semaphore::new(1));
    let permit = budget.clone().acquire_owned().await.unwrap();
    let (mut client, socket) = tokio::io::duplex(128);
    client.write_u16(query().len() as u16).await.unwrap();
    client.write_all(&query()).await.unwrap();
    let error = bounded(serve_tcp(socket, runtime.clone(), budget.clone()))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    drop(permit);
    assert_eq!(budget.available_permits(), 1);
    runtime.shutdown().await;
}

#[tokio::test]
async fn generic_stream_frame_and_send_deadlines_are_bounded_and_cancel_closes_peer() {
    let runtime = runtime();
    let budget = Arc::new(Semaphore::new(1));
    tokio::time::pause();
    let (mut client, socket) = tokio::io::duplex(128);
    client.write_all(&[0]).await.unwrap();
    let owner = tokio::spawn(serve_tcp(socket, runtime.clone(), budget.clone()));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(15)).await;
    assert_eq!(
        owner.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    let (mut client, socket) = tokio::io::duplex(1);
    let owner = tokio::spawn(serve_tcp(socket, runtime.clone(), budget.clone()));
    client.write_u16(query().len() as u16).await.unwrap();
    client.write_all(&query()).await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    assert_eq!(
        owner.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(budget.available_permits(), 1);
    let (mut client, socket) = tokio::io::duplex(1);
    let owner = tokio::spawn(serve_tcp(socket, runtime.clone(), budget.clone()));
    tokio::task::yield_now().await;
    owner.abort();
    assert!(owner.await.unwrap_err().is_cancelled());
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    runtime.shutdown().await;
}

#[tokio::test]
async fn udp_edns_limits_truncate_to_complete_records_without_listener() {
    use hickory_resolver::proto::rr::{rdata::TXT, RData, Record};
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let options = Dns {
        enable: true,
        use_hosts: false,
        use_system_hosts: false,
        nameserver: vec![upstream.local_addr().unwrap().to_string()],
        ..Dns::default()
    };
    let runtime = DnsRuntime::from_config(&options, &Profile::default(), Path::new(".")).unwrap();
    let origin = tokio::spawn(async move {
        let mut buffer = vec![0; WIRE_LIMIT];
        for _ in 0..3 {
            let (length, peer) = bounded(upstream.recv_from(&mut buffer)).await.unwrap();
            let request = Message::from_vec(&buffer[..length]).unwrap();
            let mut reply = Message::response(request.id, request.op_code);
            reply.queries = request.queries.clone();
            for _ in 0..20 {
                reply.add_answer(Record::from_rdata(
                    request.queries[0].name().clone(),
                    30,
                    RData::TXT(TXT::new(vec!["x".repeat(100)])),
                ));
            }
            upstream
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    for limit in [512, 1232, 4096] {
        let mut request = query_message();
        if limit != 512 {
            let mut edns = Edns::new();
            edns.set_max_payload(limit);
            request.edns = Some(edns);
        }
        let bytes = bounded(answer_udp(&runtime, &request.to_vec().unwrap()))
            .await
            .unwrap()
            .unwrap();
        assert!(bytes.len() <= usize::from(limit));
        let mut decoder = BinDecoder::new(&bytes);
        let reply = Message::read(&mut decoder).unwrap();
        assert!(decoder.is_empty());
        assert_eq!(reply.id, request.id);
        assert_eq!(reply.truncation, reply.answers.len() < 20);
        if limit == 4096 {
            assert_eq!(reply.answers.len(), 20);
        } else {
            assert!(reply.truncation);
        }
    }
    bounded(origin).await.unwrap();
    runtime.shutdown().await;
}

#[tokio::test]
async fn generic_stream_cancellation_during_upstream_query_releases_shared_work() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let options = Dns {
        enable: true,
        use_hosts: false,
        use_system_hosts: false,
        nameserver: vec![upstream.local_addr().unwrap().to_string()],
        ..Dns::default()
    };
    let runtime = DnsRuntime::from_config(&options, &Profile::default(), Path::new(".")).unwrap();
    let budget = Arc::new(Semaphore::new(1));
    let (mut client, socket) = tokio::io::duplex(128);
    let owner = tokio::spawn(serve_tcp(socket, runtime.clone(), budget.clone()));
    client.write_u16(query().len() as u16).await.unwrap();
    client.write_all(&query()).await.unwrap();
    let (length, _) = bounded(upstream.recv_from(&mut [0; 512])).await.unwrap();
    assert!(length > 12);
    assert_eq!(budget.available_permits(), 0);
    owner.abort();
    assert!(owner.await.unwrap_err().is_cancelled());
    assert_eq!(budget.available_permits(), 1);
    assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
    // The resolver owns its separately bounded, five-second attempt. Runtime
    // shutdown cancels that work, independently of this inbound's permit.
    bounded(runtime.shutdown()).await;
}

#[tokio::test]
async fn prepared_udp_owns_validation_and_message_after_input_is_released() {
    let runtime = runtime();
    let mut input = query();
    let prepared = prepare_udp(&input).unwrap();
    input.fill(0);
    drop(input);
    let response = prepared.answer(&runtime).await.unwrap().unwrap();
    let response = Message::from_vec(&response).unwrap();
    assert_eq!(response.id, 0x5678);
    assert_eq!(response.answers.len(), 1);
    assert!(prepare_udp(b"short")
        .unwrap()
        .answer(&runtime)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        prepare_udp(&vec![0; WIRE_LIMIT + 1]).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    runtime.shutdown().await;
}
