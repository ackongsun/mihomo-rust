use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use etherparse::PacketBuilder;
use mihomo_budget::Budget;
use smoltcp::socket::tcp::State;
use smoltcp::wire::{TcpPacket, UdpPacket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::packet::{Fragments, Packets, MAX_PACKET};
use crate::tests::{options, udp, Device};
use crate::{stack, TcpConnection, TcpListener, UdpReceiver, UdpSender};

struct Harness {
    input: mpsc::Sender<Vec<u8>>,
    output: mpsc::Receiver<Vec<u8>>,
    listener: TcpListener,
    receiver: UdpReceiver,
    sender: UdpSender,
    stop: oneshot::Sender<()>,
    running: tokio::task::JoinHandle<io::Result<()>>,
    shared: Arc<Mutex<crate::stream::Shared>>,
}
impl Harness {
    fn new(mtu: usize, budget: Arc<Budget>) -> Self {
        let (driver, listener, receiver, sender) = stack(options(mtu), budget).unwrap();
        let shared = driver.shared.clone();
        let (input, input_rx) = mpsc::channel(128);
        let (output, output_rx) = mpsc::channel(256);
        let (stop, stopped) = oneshot::channel();
        let running = tokio::spawn(driver.run(
            Device {
                input: Mutex::new(input_rx),
                output,
            },
            async {
                let _ = stopped.await;
            },
        ));
        Self {
            input,
            output: output_rx,
            listener,
            receiver,
            sender,
            stop,
            running,
            shared,
        }
    }
    async fn packet(&mut self) -> Vec<u8> {
        bounded(self.output.recv()).await.expect("driver output")
    }
    async fn finish(self) {
        self.stop.send(()).unwrap();
        bounded(self.running).await.unwrap().unwrap();
    }
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(2), future)
        .await
        .expect("bounded TUN operation")
}

fn endpoints(v6: bool) -> (SocketAddr, SocketAddr) {
    if v6 {
        (
            "[fd00::2]:41000".parse().unwrap(),
            "[2001:db8::8]:443".parse().unwrap(),
        )
    } else {
        (
            "192.0.2.2:41000".parse().unwrap(),
            "198.18.0.8:443".parse().unwrap(),
        )
    }
}

const SYN: u8 = 1;
const FIN: u8 = 2;
const RST: u8 = 4;
fn tcp(
    source: SocketAddr,
    destination: SocketAddr,
    seq: u32,
    ack: Option<u32>,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut builder = match (source.ip(), destination.ip()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => PacketBuilder::ipv4(a.octets(), b.octets(), 64).tcp(
            source.port(),
            destination.port(),
            seq,
            16384,
        ),
        (IpAddr::V6(a), IpAddr::V6(b)) => PacketBuilder::ipv6(a.octets(), b.octets(), 64).tcp(
            source.port(),
            destination.port(),
            seq,
            16384,
        ),
        _ => unreachable!(),
    };
    if flags & SYN != 0 {
        builder = builder.syn();
    }
    if flags & FIN != 0 {
        builder = builder.fin();
    }
    if flags & RST != 0 {
        builder = builder.rst();
    }
    if let Some(ack) = ack {
        builder = builder.ack(ack);
    }
    let mut packet = Vec::new();
    builder.write(&mut packet, payload).unwrap();
    packet
}

fn transport(bytes: &[u8]) -> TcpPacket<&[u8]> {
    TcpPacket::new_checked(&bytes[if bytes[0] >> 4 == 4 { 20 } else { 40 }..]).unwrap()
}

async fn handshake(
    harness: &mut Harness,
    v6: bool,
) -> (TcpConnection, SocketAddr, SocketAddr, u32) {
    let (source, destination) = endpoints(v6);
    harness
        .input
        .send(tcp(source, destination, 1000, None, SYN, &[]))
        .await
        .unwrap();
    let synack = harness.packet().await;
    let packet = transport(&synack);
    assert!(packet.syn() && packet.ack());
    assert_eq!(packet.ack_number().0 as u32, 1001);
    let server_seq = (packet.seq_number().0 as u32).wrapping_add(1);
    harness
        .input
        .send(tcp(source, destination, 1001, Some(server_seq), 0, &[]))
        .await
        .unwrap();
    let connection = bounded(harness.listener.accept()).await.unwrap();
    {
        let shared = connection.stream.shared.lock().unwrap();
        let entry = shared.entries.get(&connection.stream.key).unwrap();
        assert_eq!(
            shared
                .sockets
                .get::<smoltcp::socket::tcp::Socket>(entry.handle)
                .state(),
            State::Established
        );
    }
    (connection, source, destination, server_seq)
}

#[tokio::test]
async fn tcp_streams_preserve_both_families_data_and_client_half_close() {
    for v6 in [false, true] {
        let budget = Arc::new(Budget::new(1));
        let mut harness = Harness::new(1500, budget.clone());
        let (mut connection, source, destination, server_seq) = handshake(&mut harness, v6).await;
        assert_eq!(connection.source, source);
        assert_eq!(connection.destination, destination);
        assert_eq!(budget.available_permits(), 0);
        let aborted = connection.stream.aborted();
        harness
            .input
            .send(tcp(
                source,
                destination,
                1001,
                Some(server_seq),
                FIN,
                b"client-tail",
            ))
            .await
            .unwrap();
        let mut tail = Vec::new();
        bounded(connection.stream.read_to_end(&mut tail))
            .await
            .unwrap();
        assert_eq!(tail, b"client-tail");
        assert!(tokio::time::timeout(Duration::from_millis(1), aborted)
            .await
            .is_err());
        bounded(connection.stream.write_all(b"server-tail"))
            .await
            .unwrap();
        bounded(connection.stream.shutdown()).await.unwrap();
        let mut received = Vec::new();
        let mut fin = false;
        while !fin {
            let bytes = harness.packet().await;
            let packet = transport(&bytes);
            received.extend_from_slice(packet.payload());
            fin = packet.fin();
            let ack = (packet.seq_number().0 as u32)
                .wrapping_add(packet.payload().len() as u32)
                .wrapping_add(u32::from(packet.fin()));
            harness
                .input
                .send(tcp(source, destination, 1013, Some(ack), 0, &[]))
                .await
                .unwrap();
        }
        assert_eq!(received, b"server-tail");
        drop(connection);
        harness.finish().await;
        assert_eq!(budget.available_permits(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn healthy_idle_keepalive_acks_preserve_streams_and_write_half_close() {
    for v6 in [false, true] {
        let budget = Arc::new(Budget::new(1));
        let mut harness = Harness::new(1500, budget.clone());
        let (mut connection, source, destination, server_seq) = handshake(&mut harness, v6).await;
        for _ in 0..4 {
            tokio::time::advance(Duration::from_secs(61)).await;
            let probe = harness.packet().await;
            let packet = transport(&probe);
            assert!(!packet.rst() && !packet.fin() && !packet.syn());
            assert_eq!(packet.seq_number().0 as u32, server_seq.wrapping_sub(1));
            harness
                .input
                .send(tcp(source, destination, 1001, Some(server_seq), 0, &[]))
                .await
                .unwrap();
            tokio::task::yield_now().await;
            assert!(
                tokio::time::timeout(Duration::from_millis(1), connection.stream.aborted())
                    .await
                    .is_err()
            );
            assert_eq!(budget.available_permits(), 0);
        }
        bounded(connection.stream.shutdown()).await.unwrap();
        let fin = harness.packet().await;
        assert!(transport(&fin).fin());
        harness
            .input
            .send(tcp(
                source,
                destination,
                1001,
                Some(server_seq.wrapping_add(1)),
                0,
                &[],
            ))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(31)).await;
        harness
            .input
            .send(tcp(
                source,
                destination,
                1001,
                Some(server_seq.wrapping_add(1)),
                FIN,
                b"late-tail",
            ))
            .await
            .unwrap();
        let mut tail = Vec::new();
        bounded(connection.stream.read_to_end(&mut tail))
            .await
            .unwrap();
        assert_eq!(tail, b"late-tail");
        assert!(
            tokio::time::timeout(Duration::from_millis(1), connection.stream.aborted())
                .await
                .is_err()
        );
        harness.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn silent_clients_expire_and_cancel_owners_even_with_unread_client_data() {
    for v6 in [false, true] {
        for unread in [false, true] {
            let budget = Arc::new(Budget::new(1));
            let mut harness = Harness::new(1500, budget.clone());
            let (connection, source, destination, server_seq) = handshake(&mut harness, v6).await;
            if unread {
                harness
                    .input
                    .send(tcp(
                        source,
                        destination,
                        1001,
                        Some(server_seq),
                        0,
                        b"unread",
                    ))
                    .await
                    .unwrap();
                let acknowledgement = harness.packet().await;
                assert_eq!(transport(&acknowledgement).ack_number().0 as u32, 1007);
            }
            let owner = tokio::spawn(async move {
                connection.stream.aborted().await;
                drop(connection);
            });
            tokio::time::advance(Duration::from_secs(61)).await;
            let probe = harness.packet().await;
            assert!(!transport(&probe).rst());
            assert_eq!(budget.available_permits(), 0);
            // The LAN peer vanished without FIN/RST and never ACKs the probe.
            tokio::time::advance(Duration::from_secs(60)).await;
            let reset = harness.packet().await;
            assert!(transport(&reset).rst());
            bounded(owner).await.unwrap();
            bounded(async {
                while budget.available_permits() != 1
                    || !harness.shared.lock().unwrap().entries.is_empty()
                {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            // The same tuple can be admitted again after its old owner exits.
            let (connection, _, _, _) = handshake(&mut harness, v6).await;
            assert_eq!(budget.available_permits(), 0);
            drop(connection);
            harness.finish().await;
            assert_eq!(budget.available_permits(), 1);
        }
    }
}

#[tokio::test]
async fn reset_cancels_owned_work_but_invalid_reset_and_fin_do_not() {
    for v6 in [false, true] {
        let budget = Arc::new(Budget::new(1));
        let mut harness = Harness::new(1500, budget.clone());
        let (connection, source, destination, server_seq) = handshake(&mut harness, v6).await;
        harness
            .input
            .send(tcp(
                source,
                destination,
                1000000,
                Some(server_seq),
                RST,
                &[],
            ))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(5), connection.stream.aborted())
                .await
                .is_err()
        );
        harness
            .input
            .send(tcp(source, destination, 1001, Some(server_seq), RST, &[]))
            .await
            .unwrap();
        bounded(connection.stream.aborted()).await;
        drop(connection);
        harness.finish().await;
        assert_eq!(budget.available_permits(), 1);
    }
}

#[tokio::test]
async fn syn_retransmission_does_not_allocate_or_accept_a_duplicate_flow() {
    let budget = Arc::new(Budget::new(1));
    let mut harness = Harness::new(1500, budget.clone());
    let (source, destination) = endpoints(false);
    let syn = tcp(source, destination, 1000, None, SYN, &[]);
    harness.input.send(syn.clone()).await.unwrap();
    let synack = harness.packet().await;
    let server_seq = (transport(&synack).seq_number().0 as u32).wrapping_add(1);
    harness.input.send(syn).await.unwrap();
    harness
        .input
        .send(tcp(
            "192.0.2.2:41001".parse().unwrap(),
            destination,
            1000,
            None,
            SYN,
            &[],
        ))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(5), harness.listener.accept())
            .await
            .is_err()
    );
    assert_eq!(harness.shared.lock().unwrap().entries.len(), 1);
    assert_eq!(budget.available_permits(), 0);
    harness
        .input
        .send(tcp(source, destination, 1001, Some(server_seq), 0, &[]))
        .await
        .unwrap();
    let connection = bounded(harness.listener.accept()).await.unwrap();
    let aborted = connection.stream.aborted();
    drop(connection);
    bounded(aborted).await;
    harness.finish().await;
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn incomplete_syn_expires_and_driver_cancellation_wakes_streams_and_releases_permits() {
    let budget = Arc::new(Budget::new(2));
    let mut harness = Harness::new(1500, budget.clone());
    let (source, destination) = endpoints(false);
    harness
        .input
        .send(tcp(source, destination, 1000, None, SYN, &[]))
        .await
        .unwrap();
    let initial = harness.packet().await;
    let synack = transport(&initial);
    assert!(synack.syn() && synack.ack() && !synack.rst());
    assert_eq!(synack.src_port(), destination.port());
    assert_eq!(synack.dst_port(), source.port());
    assert_eq!(synack.ack_number().0 as u32, 1001);
    let server_initial_seq = synack.seq_number().0 as u32;
    assert_eq!(budget.available_permits(), 1);
    tokio::time::advance(Duration::from_secs(11)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(budget.available_permits(), 2);
    // The expired old SYN owns a legitimate RST. Consume and identify this
    // exact old-flow response before starting the independent IPv6 handshake.
    let expired = harness.packet().await;
    assert_eq!(expired[0] >> 4, 4);
    let ip = smoltcp::wire::Ipv4Packet::new_checked(&expired[..]).unwrap();
    assert_eq!(IpAddr::from(ip.src_addr()), destination.ip());
    assert_eq!(IpAddr::from(ip.dst_addr()), source.ip());
    assert!(ip.verify_checksum());
    let reset = transport(&expired);
    assert_eq!(reset.src_port(), destination.port());
    assert_eq!(reset.dst_port(), source.port());
    assert!(reset.rst() && reset.ack() && !reset.syn() && !reset.fin());
    // At t+11s the retransmission timer is due. smoltcp dispatch rewinds
    // remote_last_seq to the unacknowledged local ISN before emitting RST.
    assert_eq!(reset.seq_number().0 as u32, server_initial_seq);
    assert_eq!(reset.ack_number().0 as u32, 1001);
    assert!(reset.payload().is_empty());
    assert!(reset.verify_checksum(&destination.ip().into(), &source.ip().into()));
    let (mut second, _, _, _) = handshake(&mut harness, true).await;
    let aborted = second.stream.aborted();
    harness.running.abort();
    assert!(harness.running.await.unwrap_err().is_cancelled());
    bounded(aborted).await;
    let mut byte = [0];
    assert!(second.stream.read(&mut byte).await.is_err());
    assert_eq!(budget.available_permits(), 2);
}

#[tokio::test]
async fn fragmented_initial_syn_is_admitted_only_after_complete_checked_reassembly() {
    for v6 in [false, true] {
        let budget = Arc::new(Budget::new(1));
        let mut harness = Harness::new(1500, budget.clone());
        let (source, destination) = endpoints(v6);
        let packet = tcp(source, destination, 1000, None, SYN, &[]);
        let mut fragments =
            Fragments::new(packet.clone(), packet.len(), if v6 { 56 } else { 28 }, 2);
        let mut buffer = vec![0; MAX_PACKET];
        let mut pieces = Vec::new();
        while let Some((length, _)) = fragments.next(&mut buffer) {
            pieces.push(buffer[..length].to_vec());
        }
        pieces.reverse();
        let final_piece = pieces.pop().unwrap();
        for piece in pieces {
            harness.input.send(piece).await.unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(5), harness.listener.accept())
                .await
                .is_err()
        );
        assert_eq!(budget.available_permits(), 1);
        harness.input.send(final_piece).await.unwrap();
        let packet = harness.packet().await;
        let synack = transport(&packet);
        assert!(synack.syn());
        assert!(
            tokio::time::timeout(Duration::from_millis(5), harness.listener.accept())
                .await
                .is_err()
        );
        harness
            .input
            .send(tcp(
                source,
                destination,
                1001,
                Some((synack.seq_number().0 as u32).wrapping_add(1)),
                0,
                &[],
            ))
            .await
            .unwrap();
        let connection = bounded(harness.listener.accept()).await.unwrap();
        assert_eq!(budget.available_permits(), 0);
        drop(connection);
        harness.finish().await;
        assert_eq!(budget.available_permits(), 1);
    }
}

#[tokio::test]
async fn large_udp_replies_fragment_and_round_trip_without_losing_original_alias_or_empty_packets()
{
    for v6 in [false, true] {
        for length in [0, 4097, if v6 { 65527 } else { 65507 }] {
            let mut harness = Harness::new(1280, Arc::new(Budget::new(1)));
            let (client, original) = endpoints(v6);
            let payload: Vec<_> = (0..length).map(|index| (index % 251) as u8).collect();
            let expected = payload.clone();
            let mut sender = harness.sender.clone();
            let sending =
                tokio::spawn(async move { sender.send(original, client, &payload).await });
            let mut decoder = Packets::new();
            let mut decoded = vec![0; MAX_PACKET];
            loop {
                let bytes = harness.packet().await;
                assert!(bytes.len() <= 1280);
                if let Some(metadata) =
                    decoder.process(&bytes, &mut decoded, tokio::time::Instant::now())
                {
                    assert_eq!(metadata.source, original.ip());
                    assert_eq!(metadata.destination, client.ip());
                    let udp =
                        UdpPacket::new_checked(&decoded[metadata.header..metadata.length]).unwrap();
                    assert_eq!(udp.src_port(), original.port());
                    assert_eq!(udp.dst_port(), client.port());
                    assert_eq!(udp.payload(), expected);
                    break;
                }
            }
            bounded(sending).await.unwrap().unwrap();
            harness.finish().await;
        }
    }
}

#[tokio::test]
async fn udp_burst_retains_both_budgeted_datagrams_before_receiver_runs_in_both_families() {
    for v6 in [false, true] {
        let mut harness = Harness::new(1500, Arc::new(Budget::new(0)));
        let (source, destination) = endpoints(v6);
        let second_source = SocketAddr::new(source.ip(), source.port() + 1);
        let third_source = SocketAddr::new(source.ip(), source.port() + 2);
        for (client, payload) in [
            (source, b"first\0burst".as_slice()),
            (second_source, b"second\xffburst".as_slice()),
            (third_source, b"over-budget".as_slice()),
        ] {
            harness
                .input
                .send(udp(client, destination, payload))
                .await
                .unwrap();
        }

        // Receiving this reply proves the driver processed all three preceding
        // datagrams while the application had not consumed any UDP payload.
        let mut echo = Vec::new();
        match (source.ip(), destination.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => PacketBuilder::ipv4(a.octets(), b.octets(), 64)
                .icmpv4_echo_request(73, 11)
                .write(&mut echo, b"udp-burst-barrier")
                .unwrap(),
            (IpAddr::V6(a), IpAddr::V6(b)) => PacketBuilder::ipv6(a.octets(), b.octets(), 64)
                .icmpv6_echo_request(73, 11)
                .write(&mut echo, b"udp-burst-barrier")
                .unwrap(),
            _ => unreachable!(),
        }
        harness.input.send(echo).await.unwrap();
        let reply = harness.packet().await;
        let mut normalized = vec![0; MAX_PACKET];
        let metadata = Packets::new()
            .process(&reply, &mut normalized, tokio::time::Instant::now())
            .unwrap();
        assert_eq!(metadata.source, destination.ip());
        assert_eq!(metadata.destination, source.ip());
        let transport = &normalized[metadata.header..metadata.length];
        assert_eq!(transport[0], if v6 { 129 } else { 0 });
        assert_eq!(&transport[4..8], &[0, 73, 0, 11]);
        assert_eq!(&transport[8..], b"udp-burst-barrier");
        if let (IpAddr::V6(destination), IpAddr::V6(source)) = (destination.ip(), source.ip()) {
            assert!(smoltcp::wire::Icmpv6Packet::new_checked(transport)
                .unwrap()
                .verify_checksum(&destination, &source));
        } else {
            assert!(smoltcp::wire::Icmpv4Packet::new_checked(transport)
                .unwrap()
                .verify_checksum());
        }

        let first = bounded(harness.receiver.recv()).await.unwrap();
        let second = bounded(harness.receiver.recv()).await.unwrap();
        assert_eq!(first.source, source);
        assert_eq!(first.destination, destination);
        assert_eq!(first.payload.as_ref(), b"first\0burst");
        assert_eq!(second.source, second_source);
        assert_eq!(second.destination, destination);
        assert_eq!(second.payload.as_ref(), b"second\xffburst");
        assert!(
            tokio::time::timeout(Duration::from_millis(5), harness.receiver.recv())
                .await
                .is_err()
        );
        drop((first, second));
        harness
            .input
            .send(udp(third_source, destination, b"after-release"))
            .await
            .unwrap();
        let recovered = bounded(harness.receiver.recv()).await.unwrap();
        assert_eq!(recovered.source, third_source);
        assert_eq!(recovered.destination, destination);
        assert_eq!(recovered.payload.as_ref(), b"after-release");
        drop(recovered);
        harness.finish().await;
    }
}

#[tokio::test]
async fn held_udp_payloads_apply_a_finite_budget_without_ending_receiver_on_drop() {
    let mut harness = Harness::new(1500, Arc::new(Budget::new(1)));
    let (source, destination) = endpoints(false);
    harness
        .input
        .send(udp(source, destination, b"first"))
        .await
        .unwrap();
    let first = bounded(harness.receiver.recv()).await.unwrap();
    harness
        .input
        .send(udp(source, destination, b"second"))
        .await
        .unwrap();
    let second = bounded(harness.receiver.recv()).await.unwrap();
    harness
        .input
        .send(udp(source, destination, b"must-drop"))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(5), harness.receiver.recv())
            .await
            .is_err()
    );
    drop(first);
    harness
        .input
        .send(udp(source, destination, b"after-release"))
        .await
        .unwrap();
    assert_eq!(
        bounded(harness.receiver.recv())
            .await
            .unwrap()
            .payload
            .as_ref(),
        b"after-release"
    );
    drop(second);
    harness.finish().await;
}

#[tokio::test]
async fn disabled_family_and_wire_mapped_addresses_are_rejected_before_syn_admission() {
    let mut configured = options(1500);
    configured
        .addresses
        .retain(|address| address.addr().is_ipv4());
    let budget = Arc::new(Budget::new(1));
    let (driver, mut listener, _, mut outgoing) = stack(configured, budget.clone()).unwrap();
    let (input, input_rx) = mpsc::channel(4);
    let (output, _output_rx) = mpsc::channel(8);
    let (stop, stopped) = oneshot::channel();
    let running = tokio::spawn(driver.run(
        Device {
            input: Mutex::new(input_rx),
            output,
        },
        async {
            let _ = stopped.await;
        },
    ));
    let (source, destination) = endpoints(true);
    input
        .send(tcp(source, destination, 1, None, SYN, &[]))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(5), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(budget.available_permits(), 1);
    assert!(outgoing.send(destination, source, b"denied").await.is_err());
    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
    for source in ["[::ffff:192.0.2.1]:41000", "[::]:41000", "[ff02::1]:41000"] {
        let mut harness = Harness::new(1500, budget.clone());
        harness
            .input
            .send(tcp(source.parse().unwrap(), destination, 1, None, SYN, &[]))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(5), harness.listener.accept())
                .await
                .is_err()
        );
        assert_eq!(budget.available_permits(), 1);
        harness.finish().await;
    }
}

#[tokio::test]
async fn accept_queue_one_does_not_prevent_two_parallel_syn_handshakes() {
    let budget = Arc::new(Budget::new(2));
    let mut harness = Harness::new(1500, budget.clone());
    let (first, destination) = endpoints(false);
    let second = SocketAddr::new(first.ip(), first.port() + 1);
    harness
        .input
        .send(tcp(first, destination, 1000, None, SYN, &[]))
        .await
        .unwrap();
    harness
        .input
        .send(tcp(second, destination, 2000, None, SYN, &[]))
        .await
        .unwrap();
    let mut replies = Vec::new();
    for _ in 0..2 {
        let bytes = harness.packet().await;
        let packet = transport(&bytes);
        assert!(packet.syn() && packet.ack());
        replies.push((
            packet.dst_port(),
            (packet.seq_number().0 as u32).wrapping_add(1),
        ));
    }
    assert_eq!(budget.available_permits(), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), harness.listener.accept())
            .await
            .is_err()
    );
    for (port, server_seq) in replies {
        let source = if port == first.port() { first } else { second };
        let client_seq = if port == first.port() { 1001 } else { 2001 };
        harness
            .input
            .send(tcp(
                source,
                destination,
                client_seq,
                Some(server_seq),
                0,
                &[],
            ))
            .await
            .unwrap();
    }
    let a = bounded(harness.listener.accept()).await.unwrap();
    let b = bounded(harness.listener.accept()).await.unwrap();
    assert_ne!(a.source, b.source);
    assert_eq!(a.destination, destination);
    assert_eq!(b.destination, destination);
    drop((a, b));
    harness.finish().await;
    assert_eq!(budget.available_permits(), 2);
}

#[tokio::test]
async fn fake_icmp_echo_uses_the_original_destination_for_both_families_without_a_tcp_permit() {
    for v6 in [false, true] {
        let mut harness = Harness::new(1500, Arc::new(Budget::new(0)));
        let (source, destination) = endpoints(v6);
        let mut bytes = Vec::new();
        match (source.ip(), destination.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => PacketBuilder::ipv4(a.octets(), b.octets(), 64)
                .icmpv4_echo_request(42, 7)
                .write(&mut bytes, b"echo-payload")
                .unwrap(),
            (IpAddr::V6(a), IpAddr::V6(b)) => PacketBuilder::ipv6(a.octets(), b.octets(), 64)
                .icmpv6_echo_request(42, 7)
                .write(&mut bytes, b"echo-payload")
                .unwrap(),
            _ => unreachable!(),
        }
        harness.input.send(bytes).await.unwrap();
        let reply = harness.packet().await;
        let mut normalized = vec![0; MAX_PACKET];
        let metadata = Packets::new()
            .process(&reply, &mut normalized, tokio::time::Instant::now())
            .unwrap();
        assert_eq!(metadata.source, destination.ip());
        assert_eq!(metadata.destination, source.ip());
        let transport = &normalized[metadata.header..metadata.length];
        assert_eq!(transport[0], if v6 { 129 } else { 0 });
        assert_eq!(&transport[4..8], &[0, 42, 0, 7]);
        assert_eq!(&transport[8..], b"echo-payload");
        if v6 {
            let packet = smoltcp::wire::Icmpv6Packet::new_checked(transport).unwrap();
            let (std::net::IpAddr::V6(destination), std::net::IpAddr::V6(source)) =
                (destination.ip(), source.ip())
            else {
                unreachable!()
            };
            assert!(packet.verify_checksum(&destination, &source));
        } else {
            assert!(smoltcp::wire::Icmpv4Packet::new_checked(transport)
                .unwrap()
                .verify_checksum());
        }
        harness.finish().await;
    }
}

#[tokio::test]
async fn tcp_write_backpressure_is_bounded_by_the_sixteen_kib_socket_window() {
    let mut harness = Harness::new(1500, Arc::new(Budget::new(1)));
    let (mut connection, source, destination, server_seq) = handshake(&mut harness, false).await;
    let bytes = vec![0xa5; 32769];
    let first = bounded(connection.stream.write(&bytes)).await.unwrap();
    assert_eq!(first, 16384);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), connection.stream.write(&bytes))
            .await
            .is_err()
    );
    let mut received = Vec::new();
    while received.len() < first {
        let packet = harness.packet().await;
        let packet = transport(&packet);
        assert!(!packet.rst());
        received.extend_from_slice(packet.payload());
        let acknowledged =
            (packet.seq_number().0 as u32).wrapping_add(packet.payload().len() as u32);
        harness
            .input
            .send(tcp(source, destination, 1001, Some(acknowledged), 0, &[]))
            .await
            .unwrap();
    }
    assert_eq!(received, bytes[..first]);
    assert!(bounded(connection.stream.write(b"reused")).await.unwrap() > 0);
    assert_eq!(
        server_seq.wrapping_add(first as u32),
        server_seq.wrapping_add(received.len() as u32)
    );
    drop(connection);
    harness.finish().await;
}

struct ControlledDevice {
    device: Device,
    mode: Arc<std::sync::atomic::AtomicU8>,
    polls: Arc<std::sync::atomic::AtomicUsize>,
}
impl crate::PacketIo for ControlledDevice {
    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bytes: &mut [u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.device.poll_recv(cx, bytes)
    }
    fn poll_send(
        &self,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::sync::atomic::Ordering;
        self.polls.fetch_add(1, Ordering::Relaxed);
        match self.mode.load(Ordering::Relaxed) {
            0 => self.device.poll_send(cx, bytes),
            1 => std::task::Poll::Pending,
            2 => std::task::Poll::Ready(Ok(bytes.len() - 1)),
            _ => std::task::Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

#[tokio::test]
async fn stalled_device_does_not_spin_and_shutdown_releases_pending_udp_and_tcp_owners() {
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
    let budget = Arc::new(Budget::new(1));
    let (driver, listener, receiver, sender) = stack(options(1280), budget.clone()).unwrap();
    let shared = driver.shared.clone();
    let (input, input_rx) = mpsc::channel(128);
    let (output, output_rx) = mpsc::channel(256);
    let mode = Arc::new(AtomicU8::new(0));
    let polls = Arc::new(AtomicUsize::new(0));
    let (stop, stopped) = oneshot::channel();
    let running = tokio::spawn(driver.run(
        ControlledDevice {
            device: Device {
                input: Mutex::new(input_rx),
                output,
            },
            mode: mode.clone(),
            polls: polls.clone(),
        },
        async {
            let _ = stopped.await;
        },
    ));
    let mut harness = Harness {
        input,
        output: output_rx,
        listener,
        receiver,
        sender,
        shared,
        stop,
        running,
    };
    let (connection, source, destination, _) = handshake(&mut harness, false).await;
    let aborted = connection.stream.aborted();
    mode.store(1, Ordering::Relaxed);
    let mut sender = harness.sender.clone();
    let mut sending =
        tokio::spawn(async move { sender.send(destination, source, &vec![1; 65507]).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut sending)
            .await
            .is_err()
    );
    let before = polls.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        polls.load(Ordering::Relaxed),
        before,
        "unwritable TUN output must wait for readiness"
    );
    harness.finish().await;
    bounded(aborted).await;
    assert!(bounded(sending).await.unwrap().is_err());
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn partial_packet_send_is_a_driver_failure_and_does_not_send_a_second_tail_packet() {
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
    let (driver, _listener, _receiver, mut sender) =
        stack(options(1500), Arc::new(Budget::new(1))).unwrap();
    let (_input, input_rx) = mpsc::channel(1);
    let (output, _output_rx) = mpsc::channel(1);
    let polls = Arc::new(AtomicUsize::new(0));
    let running = tokio::spawn(driver.run(
        ControlledDevice {
            device: Device {
                input: Mutex::new(input_rx),
                output,
            },
            mode: Arc::new(AtomicU8::new(2)),
            polls: polls.clone(),
        },
        std::future::pending(),
    ));
    let (client, original) = endpoints(false);
    let sending = tokio::spawn(async move { sender.send(original, client, b"one-packet").await });
    assert_eq!(
        bounded(running).await.unwrap().unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
    assert!(bounded(sending).await.unwrap().is_err());
    assert_eq!(polls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn stale_stream_owner_cannot_abort_a_reused_tuple_or_socket_handle() {
    let mut harness = Harness::new(1500, Arc::new(Budget::new(1)));
    let (old, source, destination, server_seq) = handshake(&mut harness, false).await;
    harness
        .input
        .send(tcp(source, destination, 1001, Some(server_seq), RST, &[]))
        .await
        .unwrap();
    bounded(old.stream.aborted()).await;
    let (new, _, _, _) = handshake(&mut harness, false).await;
    drop(old);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), new.stream.aborted())
            .await
            .is_err()
    );
    drop(new);
    harness.finish().await;
}

#[tokio::test]
async fn malformed_syn_flags_and_checksums_never_consume_a_connection_permit() {
    let budget = Arc::new(Budget::new(1));
    let mut harness = Harness::new(1500, budget.clone());
    let (source, destination) = endpoints(false);
    for flags in [SYN | FIN, SYN | RST] {
        harness
            .input
            .send(tcp(source, destination, 1, None, flags, &[]))
            .await
            .unwrap();
    }
    let mut checksum = tcp(source, destination, 1, None, SYN, &[]);
    *checksum.last_mut().unwrap() ^= 1;
    harness.input.send(checksum).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(5), harness.listener.accept())
            .await
            .is_err()
    );
    assert_eq!(budget.available_permits(), 1);
    assert!(harness.shared.lock().unwrap().entries.is_empty());
    harness.finish().await;
}

#[tokio::test]
async fn resized_tcp_budget_keeps_established_stream_and_changes_only_syn_admission() {
    let budget = Arc::new(Budget::new(2));
    let other_inbound = budget.clone().try_acquire_owned().unwrap();
    let mut harness = Harness::new(1500, budget.clone());
    let (mut connection, source, destination, server_seq) = handshake(&mut harness, false).await;
    budget.set_limit(1);
    assert_eq!(budget.in_use(), 2);
    assert_eq!(budget.available_permits(), 0);
    harness
        .input
        .send(tcp(
            source,
            destination,
            1001,
            Some(server_seq),
            0,
            b"retained",
        ))
        .await
        .unwrap();
    let mut payload = [0; 8];
    bounded(connection.stream.read_exact(&mut payload))
        .await
        .unwrap();
    assert_eq!(&payload, b"retained");

    let next = SocketAddr::new(source.ip(), source.port() + 1);
    harness
        .input
        .send(tcp(next, destination, 2000, None, SYN, &[]))
        .await
        .unwrap();
    harness
        .input
        .send(udp(source, destination, b"barrier"))
        .await
        .unwrap();
    assert_eq!(
        bounded(harness.receiver.recv())
            .await
            .unwrap()
            .payload
            .as_ref(),
        b"barrier"
    );
    assert_eq!(harness.shared.lock().unwrap().entries.len(), 1);
    // Returning one global permit only settles the shrink debt; the
    // existing TUN stream still occupies the complete new limit.
    drop(other_inbound);
    assert_eq!(budget.in_use(), 1);
    harness
        .input
        .send(tcp(next, destination, 2000, None, SYN, &[]))
        .await
        .unwrap();
    harness
        .input
        .send(udp(source, destination, b"settled"))
        .await
        .unwrap();
    assert_eq!(
        bounded(harness.receiver.recv())
            .await
            .unwrap()
            .payload
            .as_ref(),
        b"settled"
    );
    assert_eq!(harness.shared.lock().unwrap().entries.len(), 1);
    budget.set_limit(2);
    harness
        .input
        .send(tcp(next, destination, 2000, None, SYN, &[]))
        .await
        .unwrap();
    harness
        .input
        .send(udp(source, destination, b"expanded"))
        .await
        .unwrap();
    assert_eq!(
        bounded(harness.receiver.recv())
            .await
            .unwrap()
            .payload
            .as_ref(),
        b"expanded"
    );
    assert_eq!(harness.shared.lock().unwrap().entries.len(), 2);
    assert_eq!(budget.in_use(), 2);
    drop(connection);
    harness.finish().await;
    assert_eq!(budget.available_permits(), 2);
}
