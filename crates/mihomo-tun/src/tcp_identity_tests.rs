use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use etherparse::{PacketBuilder, TcpOptionElement};
use mihomo_budget::Budget;
use smoltcp::wire::{Ipv4Packet, Ipv6Packet, TcpPacket};
use tokio::sync::{mpsc, oneshot};

use crate::tests::{options, udp, Device};
use crate::{stack, TcpListener, UdpReceiver};

struct Harness {
    input: mpsc::Sender<Vec<u8>>,
    output: mpsc::Receiver<Vec<u8>>,
    listener: TcpListener,
    udp: UdpReceiver,
    stop: oneshot::Sender<()>,
    running: tokio::task::JoinHandle<io::Result<()>>,
}

impl Harness {
    fn new(budget: Arc<Budget>) -> Self {
        let (driver, listener, udp, _sender) = stack(options(1500), budget).unwrap();
        let (input, input_rx) = mpsc::channel(8);
        let (output, output_rx) = mpsc::channel(8);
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
            udp,
            stop,
            running,
        }
    }

    async fn barrier(&mut self, source: SocketAddr, destination: SocketAddr) {
        self.input
            .send(udp(source, destination, b"identity-barrier"))
            .await
            .unwrap();
        let packet = bounded(self.udp.recv()).await.unwrap();
        assert_eq!(packet.source, source);
        assert_eq!(packet.destination, destination);
        assert_eq!(packet.payload.as_ref(), b"identity-barrier");
    }

    async fn synack(&mut self, source: SocketAddr, destination: SocketAddr, ack: u32) -> u32 {
        let bytes = bounded(self.output.recv()).await.expect("SYN-ACK output");
        let payload = if source.is_ipv4() {
            let ip = Ipv4Packet::new_checked(bytes.as_slice()).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(usize::from(ip.total_len()), bytes.len());
            assert_eq!(IpAddr::from(ip.src_addr()), destination.ip());
            assert_eq!(IpAddr::from(ip.dst_addr()), source.ip());
            &bytes[usize::from(ip.header_len())..]
        } else {
            let ip = Ipv6Packet::new_checked(bytes.as_slice()).unwrap();
            assert_eq!(usize::from(ip.payload_len()) + 40, bytes.len());
            assert_eq!(IpAddr::from(ip.src_addr()), destination.ip());
            assert_eq!(IpAddr::from(ip.dst_addr()), source.ip());
            &bytes[40..]
        };
        let packet = TcpPacket::new_checked(payload).unwrap();
        assert!(packet.verify_checksum(&destination.ip().into(), &source.ip().into()));
        assert_eq!(packet.src_port(), destination.port());
        assert_eq!(packet.dst_port(), source.port());
        assert!(packet.syn() && packet.ack() && !packet.rst() && !packet.fin());
        assert_eq!(packet.ack_number().0 as u32, ack);
        assert!(packet.payload().is_empty());
        (packet.seq_number().0 as u32).wrapping_add(1)
    }

    async fn finish(self) {
        self.stop.send(()).unwrap();
        bounded(self.running).await.unwrap().unwrap();
    }
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(2), future)
        .await
        .expect("bounded TCP identity operation")
}

fn endpoints(v6: bool) -> (SocketAddr, SocketAddr, SocketAddr) {
    if v6 {
        (
            "[fd00::2]:41000".parse().unwrap(),
            "[fd00::3]:42000".parse().unwrap(),
            "[2001:db8::8]:443".parse().unwrap(),
        )
    } else {
        (
            "192.0.2.2:41000".parse().unwrap(),
            "192.0.2.3:42000".parse().unwrap(),
            "198.18.0.8:443".parse().unwrap(),
        )
    }
}

fn tcp(
    source: SocketAddr,
    destination: SocketAddr,
    seq: u32,
    ack: Option<u32>,
    syn: bool,
    rst: bool,
    mss: Option<u16>,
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
    if syn {
        builder = builder.syn();
    }
    if rst {
        builder = builder.rst();
    }
    if let Some(ack) = ack {
        builder = builder.ack(ack);
    }
    if let Some(mss) = mss {
        builder = builder
            .options(&[TcpOptionElement::MaximumSegmentSize(mss)])
            .unwrap();
    }
    let mut bytes = Vec::new();
    builder.write(&mut bytes, &[]).unwrap();
    bytes
}

async fn assert_next_connection_identity(
    harness: &mut Harness,
    source: SocketAddr,
    target: SocketAddr,
    budget: &Budget,
) {
    harness
        .input
        .send(tcp(source, target, 2000, None, true, false, None))
        .await
        .unwrap();
    let server_seq = harness.synack(source, target, 2001).await;
    harness
        .input
        .send(tcp(
            source,
            target,
            2001,
            Some(server_seq),
            false,
            false,
            None,
        ))
        .await
        .unwrap();
    let connection = bounded(harness.listener.accept()).await.unwrap();
    assert_eq!(connection.source, source);
    assert_eq!(connection.destination, target);
    let shared = connection.stream.shared.lock().unwrap();
    let entry = shared.entries.get(&connection.stream.key).unwrap();
    let socket = shared
        .sockets
        .get::<smoltcp::socket::tcp::Socket>(entry.handle);
    assert_eq!(socket.remote_endpoint().unwrap(), source.into());
    assert_eq!(socket.local_endpoint().unwrap(), target.into());
    assert_eq!(budget.available_permits(), 1);
    drop(shared);
    drop(connection);
}

async fn reset_half_open_identity(v6: bool) {
    let (first, second, target) = endpoints(v6);
    let budget = Arc::new(Budget::new(2));
    let mut harness = Harness::new(budget.clone());
    harness
        .input
        .send(tcp(first, target, 1000, None, true, false, None))
        .await
        .unwrap();
    let server_seq = harness.synack(first, target, 1001).await;
    harness
        .input
        .send(tcp(
            first,
            target,
            1001,
            Some(server_seq),
            false,
            true,
            None,
        ))
        .await
        .unwrap();
    harness.barrier(first, target).await;
    assert!(harness.output.try_recv().is_err());
    assert_next_connection_identity(&mut harness, second, target, &budget).await;
    harness.finish().await;
    assert_eq!(budget.available_permits(), 2);
}

async fn rejected_zero_mss_identity(v6: bool) {
    let (first, second, target) = endpoints(v6);
    let budget = Arc::new(Budget::new(2));
    let mut harness = Harness::new(budget.clone());
    harness
        .input
        .send(tcp(first, target, 1000, None, true, false, Some(0)))
        .await
        .unwrap();
    harness.barrier(first, target).await;
    assert!(harness.output.try_recv().is_err());
    assert_next_connection_identity(&mut harness, second, target, &budget).await;
    harness.finish().await;
    assert_eq!(budget.available_permits(), 2);
}

#[tokio::test]
async fn ipv4_reset_half_open_cannot_accept_another_sources_connection() {
    reset_half_open_identity(false).await;
}

#[tokio::test]
async fn ipv6_reset_half_open_cannot_accept_another_sources_connection() {
    reset_half_open_identity(true).await;
}

#[tokio::test]
async fn ipv4_zero_mss_syn_cannot_lend_its_identity_to_another_source() {
    rejected_zero_mss_identity(false).await;
}

#[tokio::test]
async fn ipv6_zero_mss_syn_cannot_lend_its_identity_to_another_source() {
    rejected_zero_mss_identity(true).await;
}
