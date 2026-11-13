use super::*;
use mihomo_core::RuntimeSnapshot;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
use mihomo_config::parse_config_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Notify};

const WAIT: Duration = Duration::from_secs(3);

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("TUN runtime fixture deadline")
}

fn context(yaml: &str) -> Arc<InboundContext> {
    let config = parse_config_str(yaml).unwrap();
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    snapshot.initialize_dns(std::path::Path::new(".")).unwrap();
    snapshot.initialize_resolver().unwrap();
    Arc::new(InboundContext {
        snapshot: snapshot.into(),
        targets: config
            .tun
            .resolved_dns_hijack(&config.dns, config.general.ipv6)
            .unwrap()
            .into(),
        dns_work: Arc::new(Semaphore::new(1)),
        dns_clients: Arc::new(Semaphore::new(1)),
    })
}

fn query() -> Vec<u8> {
    let mut request = Message::query();
    request.metadata.id = 0x1234;
    request.add_query(Query::query(
        Name::from_ascii("tun.synthetic.test.").unwrap(),
        RecordType::A,
    ));
    request.to_vec().unwrap()
}

fn fake_context() -> Arc<InboundContext> {
    context("dns: {enable: true, enhanced-mode: fake-ip, use-hosts: false, use-system-hosts: false, nameserver: ['127.0.0.1:9']}\nrules: ['MATCH,REJECT']")
}

#[derive(Clone)]
struct RecordingSink(mpsc::Sender<(SocketAddr, SocketAddr, Vec<u8>)>);
impl ReplySink for RecordingSink {
    async fn send(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        self.0
            .send((source, destination, payload.to_vec()))
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

#[tokio::test]
async fn dns_udp_intercepts_before_fake_guard_and_routing_and_preserves_original_tuple() {
    let context = fake_context();
    let source = "192.0.2.7:32123".parse().unwrap();
    let original = "198.18.0.99:53".parse().unwrap();
    assert!(context.hijacks(original));
    let (sender, mut received) = mpsc::channel(1);
    let mut jobs = JoinSet::new();
    spawn_dns(
        source,
        original,
        query(),
        RecordingSink(sender),
        context.clone(),
        &mut jobs,
    );
    let (reply_source, reply_destination, bytes) = bounded(received.recv()).await.unwrap();
    assert_eq!(reply_source, original);
    assert_eq!(reply_destination, source);
    let response = Message::from_vec(&bytes).unwrap();
    assert_eq!(response.id, 0x1234);
    assert_eq!(response.answers.len(), 1);
    bounded(jobs.join_next()).await.unwrap().unwrap();
    assert_eq!(context.dns_work.available_permits(), 1);
    context.snapshot.pin().unwrap().shutdown_resolver().await;
}

#[tokio::test]
async fn dns_udp_work_exhaustion_and_missing_runtime_drop_without_fallback() {
    for context in [fake_context(), context("rules: ['MATCH,DIRECT']")] {
        let permit = context.dns_work.clone().acquire_owned().await.unwrap();
        let (sender, mut received) = mpsc::channel(1);
        let mut jobs = JoinSet::new();
        spawn_dns(
            "192.0.2.7:32123".parse().unwrap(),
            "198.18.0.99:53".parse().unwrap(),
            query(),
            RecordingSink(sender),
            context.clone(),
            &mut jobs,
        );
        assert!(jobs.is_empty());
        assert!(received.recv().await.is_none());
        drop(permit);
        if context
            .snapshot
            .pin()
            .unwrap()
            .dns_runtime()
            .unwrap()
            .is_none()
        {
            let (sender, mut received) = mpsc::channel(1);
            spawn_dns(
                "192.0.2.7:32123".parse().unwrap(),
                "198.18.0.99:53".parse().unwrap(),
                query(),
                RecordingSink(sender),
                context.clone(),
                &mut jobs,
            );
            assert!(jobs.is_empty());
            assert!(received.recv().await.is_none());
        }
        assert_eq!(context.dns_work.available_permits(), 1);
        context.snapshot.pin().unwrap().shutdown_resolver().await;
    }
}

struct BlockedSink {
    entered: Arc<Notify>,
    live: Arc<AtomicUsize>,
}
impl ReplySink for BlockedSink {
    async fn send(
        &mut self,
        _source: SocketAddr,
        _destination: SocketAddr,
        _payload: &[u8],
    ) -> io::Result<()> {
        self.entered.notify_one();
        std::future::pending().await
    }
}
impl Drop for BlockedSink {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn cancelling_blocked_dns_udp_send_releases_job_and_shared_work() {
    let context = fake_context();
    let entered = Arc::new(Notify::new());
    let live = Arc::new(AtomicUsize::new(1));
    let mut jobs = JoinSet::new();
    spawn_dns(
        "192.0.2.7:32123".parse().unwrap(),
        "198.18.0.99:53".parse().unwrap(),
        query(),
        BlockedSink {
            entered: entered.clone(),
            live: live.clone(),
        },
        context.clone(),
        &mut jobs,
    );
    bounded(entered.notified()).await;
    assert_eq!(context.dns_work.available_permits(), 0);
    bounded(jobs.shutdown()).await;
    assert_eq!(context.dns_work.available_permits(), 1);
    assert_eq!(live.load(Ordering::Relaxed), 0);
    context.snapshot.pin().unwrap().shutdown_resolver().await;
}

#[tokio::test]
async fn dns_tcp_uses_shared_client_budget_and_keeps_fin_for_the_framed_response() {
    let context = fake_context();
    let source = "192.0.2.7:32123".parse().unwrap();
    let destination = "198.18.0.99:53".parse().unwrap();
    let permit = context.dns_clients.clone().acquire_owned().await.unwrap();
    let (mut client, socket) = tokio::io::duplex(128);
    bounded(serve_connection(
        socket,
        source,
        destination,
        context.clone(),
        std::future::pending(),
    ))
    .await
    .unwrap();
    assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
    drop(permit);
    let (mut client, socket) = tokio::io::duplex(1);
    let owner = tokio::spawn(serve_connection(
        socket,
        source,
        destination,
        context.clone(),
        std::future::pending(),
    ));
    client.write_u16(query().len() as u16).await.unwrap();
    client.write_all(&query()).await.unwrap();
    client.shutdown().await.unwrap();
    let length = bounded(client.read_u16()).await.unwrap();
    let mut response = vec![0; usize::from(length)];
    bounded(client.read_exact(&mut response)).await.unwrap();
    assert_eq!(Message::from_vec(&response).unwrap().answers.len(), 1);
    assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(context.dns_clients.available_permits(), 1);
    assert_eq!(context.dns_work.available_permits(), 1);
    context.snapshot.pin().unwrap().shutdown_resolver().await;
}

#[tokio::test]
async fn data_tcp_preserves_source_rules_and_abort_cancels_upstream() {
    let context = context("rules: ['SRC-IP-CIDR,192.0.2.0/24,DIRECT', 'MATCH,REJECT']");
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    assert!(!context.hijacks(destination));
    let (mut client, socket) = tokio::io::duplex(1);
    let (abort, aborted) = oneshot::channel();
    let owner = tokio::spawn(serve_connection(
        socket,
        "192.0.2.7:32123".parse().unwrap(),
        destination,
        context.clone(),
        async {
            let _ = aborted.await;
        },
    ));
    let (mut upstream, _) = bounded(origin.accept()).await.unwrap();
    upstream.write_all(b"banner").await.unwrap();
    let mut banner = [0; 6];
    bounded(client.read_exact(&mut banner)).await.unwrap();
    assert_eq!(&banner, b"banner");
    abort.send(()).unwrap();
    bounded(owner).await.unwrap().unwrap();
    assert_eq!(bounded(client.read(&mut [0])).await.unwrap(), 0);
    assert_eq!(bounded(upstream.read(&mut [0])).await.unwrap(), 0);
    context.snapshot.pin().unwrap().shutdown_resolver().await;
}

struct Device {
    fail: bool,
}
impl mihomo_tun::PacketIo for Device {
    fn poll_recv(&self, _cx: &mut Context<'_>, _buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        if self.fail {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "synthetic device failure",
            )))
        } else {
            Poll::Pending
        }
    }
    fn poll_send(&self, _cx: &mut Context<'_>, _packet: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn runtime_supervisor_shutdown_and_driver_failure_join_all_subsystems() {
    for fail in [false, true] {
        let context = context("rules: ['MATCH,REJECT']");
        let tcp_budget = Arc::new(Semaphore::new(1));
        let udp_budget = Arc::new(Semaphore::new(1));
        let parts = mihomo_tun::stack(
            StackOptions {
                addresses: vec!["198.18.0.1/30".parse().unwrap()],
                mtu: 1500,
            },
            tcp_budget.clone(),
        )
        .unwrap();
        let result = bounded(serve_parts(
            parts,
            Device { fail },
            context.clone(),
            udp_budget.clone(),
            async move {
                if fail {
                    std::future::pending::<()>().await;
                }
            },
        ))
        .await;
        if fail {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        } else {
            result.unwrap();
        }
        assert_eq!(tcp_budget.available_permits(), 1);
        assert_eq!(udp_budget.available_permits(), 1);
        assert_eq!(context.dns_work.available_permits(), 1);
        assert_eq!(context.dns_clients.available_permits(), 1);
        assert!(!context.dns_work.is_closed());
        assert!(!context.dns_clients.is_closed());
        context.snapshot.pin().unwrap().shutdown_resolver().await;
    }
}

struct OwnedPayload {
    bytes: Vec<u8>,
    live: Arc<AtomicUsize>,
}
impl AsRef<[u8]> for OwnedPayload {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl Drop for OwnedPayload {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn dns_dispatch_recycles_ingress_owner_before_polling_query_or_packet_output() {
    let context = fake_context();
    let live = Arc::new(AtomicUsize::new(1));
    let payload = OwnedPayload {
        bytes: query(),
        live: live.clone(),
    };
    let (sender, mut received) = mpsc::channel(1);
    let mut jobs = JoinSet::new();
    spawn_dns(
        "192.0.2.7:32123".parse().unwrap(),
        "198.18.0.99:53".parse().unwrap(),
        payload,
        RecordingSink(sender),
        context.clone(),
        &mut jobs,
    );
    assert_eq!(live.load(Ordering::Relaxed), 0);
    assert_eq!(context.dns_work.available_permits(), 0);
    assert!(received.try_recv().is_err());
    let (_, _, bytes) = bounded(received.recv()).await.unwrap();
    assert_eq!(Message::from_vec(&bytes).unwrap().answers.len(), 1);
    bounded(jobs.join_next()).await.unwrap().unwrap();
    assert_eq!(context.dns_work.available_permits(), 1);
    context.snapshot.pin().unwrap().shutdown_resolver().await;
}

struct ChannelDevice {
    input: std::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    output: mpsc::Sender<Vec<u8>>,
}
impl mihomo_tun::PacketIo for ChannelDevice {
    fn poll_recv(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        match self.input.lock().unwrap().poll_recv(cx) {
            Poll::Ready(Some(packet)) if packet.len() <= buffer.len() => {
                buffer[..packet.len()].copy_from_slice(&packet);
                Poll::Ready(Ok(packet.len()))
            }
            Poll::Ready(Some(_)) => Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
            Poll::Ready(None) => Poll::Ready(Ok(0)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_send(&self, _cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        match self.output.try_send(packet.to_vec()) {
            Ok(()) => Poll::Ready(Ok(packet.len())),
            Err(_) => Poll::Ready(Err(io::ErrorKind::WouldBlock.into())),
        }
    }
}

fn udp_packet(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (std::net::IpAddr::V4(source_ip), std::net::IpAddr::V4(destination_ip)) =
        (source.ip(), destination.ip())
    else {
        panic!("IPv4 fixture");
    };
    let length = 28 + payload.len();
    let mut packet = vec![0; length];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source_ip.octets());
    packet[16..20].copy_from_slice(&destination_ip.octets());
    let mut sum: u32 = packet[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum();
    while sum > u32::from(u16::MAX) {
        sum = (sum >> 16) + (sum & u32::from(u16::MAX));
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet[20..22].copy_from_slice(&source.port().to_be_bytes());
    packet[22..24].copy_from_slice(&destination.port().to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    // A zero UDP checksum is valid for this IPv4-only synthetic fixture.
    packet[28..].copy_from_slice(payload);
    packet
}

fn decode_udp(packet: &[u8]) -> (SocketAddr, SocketAddr, &[u8]) {
    assert_eq!(packet[0] >> 4, 4);
    assert_eq!(packet[9], 17);
    let offset = usize::from(packet[0] & 0x0f) * 4;
    let source = SocketAddr::new(
        std::net::Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]).into(),
        u16::from_be_bytes([packet[offset], packet[offset + 1]]),
    );
    let destination = SocketAddr::new(
        std::net::Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]).into(),
        u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
    );
    let length = usize::from(u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]));
    (source, destination, &packet[offset + 8..offset + length])
}

fn packet_parts(
    tcp_budget: Arc<Semaphore>,
) -> (
    StackParts,
    ChannelDevice,
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
) {
    let parts = mihomo_tun::stack(
        StackOptions {
            addresses: vec!["198.18.0.1/30".parse().unwrap()],
            mtu: 1500,
        },
        tcp_budget,
    )
    .unwrap();
    let (input, input_receiver) = mpsc::channel(4);
    let (output, output_receiver) = mpsc::channel(4);
    (
        parts,
        ChannelDevice {
            input: std::sync::Mutex::new(input_receiver),
            output,
        },
        input,
        output_receiver,
    )
}

#[tokio::test]
async fn packet_driver_dns_hijack_uses_shared_wire_service_and_original_fake_reply_source() {
    let context = fake_context();
    let tcp_budget = Arc::new(Semaphore::new(1));
    let udp_budget = Arc::new(Semaphore::new(1));
    let (parts, device, input, mut output) = packet_parts(tcp_budget.clone());
    let (stop, stopped) = oneshot::channel();
    let running = tokio::spawn(serve_parts(
        parts,
        device,
        context.clone(),
        udp_budget.clone(),
        async {
            let _ = stopped.await;
        },
    ));
    let source = "192.0.2.7:32123".parse().unwrap();
    let original = "198.18.0.99:53".parse().unwrap();
    input
        .send(udp_packet(source, original, &query()))
        .await
        .unwrap();
    let reply = bounded(output.recv()).await.unwrap();
    let (reply_source, reply_destination, payload) = decode_udp(&reply);
    assert_eq!(reply_source, original);
    assert_eq!(reply_destination, source);
    let response = Message::from_vec(payload).unwrap();
    assert_eq!(response.id, 0x1234);
    assert_eq!(response.answers.len(), 1);
    stop.send(()).unwrap();
    bounded(running).await.unwrap().unwrap();
    assert_eq!(tcp_budget.available_permits(), 1);
    assert_eq!(udp_budget.available_permits(), 1);
    assert_eq!(context.dns_work.available_permits(), 1);
    context.snapshot.pin().unwrap().shutdown_resolver().await;
}

#[tokio::test]
async fn packet_driver_udp_reuses_flow_routing_and_cancels_live_channel_on_shutdown() {
    let context = context("rules: ['SRC-IP-CIDR,192.0.2.0/24,DIRECT', 'MATCH,REJECT']");
    let tcp_budget = Arc::new(Semaphore::new(1));
    let udp_budget = Arc::new(Semaphore::new(1));
    let origin = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let source = "192.0.2.7:32123".parse().unwrap();
    let (parts, device, input, mut output) = packet_parts(tcp_budget.clone());
    let (stop, stopped) = oneshot::channel();
    let running = tokio::spawn(serve_parts(
        parts,
        device,
        context.clone(),
        udp_budget.clone(),
        async {
            let _ = stopped.await;
        },
    ));
    input
        .send(udp_packet(source, destination, b"upload"))
        .await
        .unwrap();
    let mut body = [0; 16];
    let (length, peer) = bounded(origin.recv_from(&mut body)).await.unwrap();
    assert_eq!(&body[..length], b"upload");
    assert_eq!(udp_budget.available_permits(), 0);
    origin.send_to(b"download", peer).await.unwrap();
    let reply = bounded(output.recv()).await.unwrap();
    let (reply_source, reply_destination, payload) = decode_udp(&reply);
    assert_eq!(reply_source, destination);
    assert_eq!(reply_destination, source);
    assert_eq!(payload, b"download");
    stop.send(()).unwrap();
    bounded(running).await.unwrap().unwrap();
    assert_eq!(tcp_budget.available_permits(), 1);
    assert_eq!(udp_budget.available_permits(), 1);
    context.snapshot.pin().unwrap().shutdown_resolver().await;
}

fn dns_tcp_packet(
    source: SocketAddr,
    destination: SocketAddr,
    sequence: u32,
    acknowledgment: Option<u32>,
    syn: bool,
    fin: bool,
    payload: &[u8],
) -> Vec<u8> {
    use etherparse::PacketBuilder;
    let mut builder = match (source.ip(), destination.ip()) {
        (std::net::IpAddr::V4(source_ip), std::net::IpAddr::V4(destination_ip)) => {
            PacketBuilder::ipv4(source_ip.octets(), destination_ip.octets(), 64).tcp(
                source.port(),
                destination.port(),
                sequence,
                16384,
            )
        }
        (std::net::IpAddr::V6(source_ip), std::net::IpAddr::V6(destination_ip)) => {
            PacketBuilder::ipv6(source_ip.octets(), destination_ip.octets(), 64).tcp(
                source.port(),
                destination.port(),
                sequence,
                16384,
            )
        }
        _ => panic!("same-family DNS TCP fixture"),
    };
    if syn {
        builder = builder.syn();
    }
    if fin {
        builder = builder.fin();
    }
    if let Some(acknowledgment) = acknowledgment {
        builder = builder.ack(acknowledgment);
    }
    let mut packet = Vec::new();
    builder.write(&mut packet, payload).unwrap();
    packet
}

fn dns_tcp_reply(
    packet: &[u8],
    source: SocketAddr,
    destination: SocketAddr,
) -> etherparse::TcpSlice<'_> {
    use etherparse::{NetSlice, SlicedPacket, TransportSlice};
    let sliced = SlicedPacket::from_ip(packet).unwrap();
    let Some(TransportSlice::Tcp(tcp)) = sliced.transport else {
        panic!("DNS fixture must emit TCP");
    };
    match sliced.net.unwrap() {
        NetSlice::Ipv4(ip) => {
            let header = ip.header();
            assert_eq!(std::net::IpAddr::V4(header.source_addr()), source.ip());
            assert_eq!(
                std::net::IpAddr::V4(header.destination_addr()),
                destination.ip()
            );
            assert_eq!(usize::from(header.total_len()), packet.len());
            assert_eq!(
                header.header_checksum(),
                header.to_header().calc_header_checksum()
            );
            assert_eq!(
                tcp.checksum(),
                tcp.calc_checksum_ipv4(header.source(), header.destination())
                    .unwrap()
            );
        }
        NetSlice::Ipv6(ip) => {
            let header = ip.header();
            assert_eq!(std::net::IpAddr::V6(header.source_addr()), source.ip());
            assert_eq!(
                std::net::IpAddr::V6(header.destination_addr()),
                destination.ip()
            );
            assert_eq!(40 + usize::from(header.payload_length()), packet.len());
            assert_eq!(
                tcp.checksum(),
                tcp.calc_checksum_ipv6(header.source(), header.destination())
                    .unwrap()
            );
        }
        NetSlice::Arp(_) => panic!("DNS fixture cannot emit ARP"),
    }
    assert_eq!(tcp.source_port(), source.port());
    assert_eq!(tcp.destination_port(), destination.port());
    tcp
}

#[tokio::test]
async fn packet_driver_dns_tcp_client_fin_returns_complete_response_and_server_fin_without_reset() {
    for (source, destination) in [
        ("192.0.2.7:32123", "198.18.0.99:53"),
        ("[fd00::3]:32123", "[2001:db8::53]:53"),
    ] {
        let source: SocketAddr = source.parse().unwrap();
        let destination: SocketAddr = destination.parse().unwrap();
        let context = fake_context();
        let tcp_budget = Arc::new(Semaphore::new(1));
        let udp_budget = Arc::new(Semaphore::new(1));
        let parts = mihomo_tun::stack(
            StackOptions {
                addresses: vec![
                    "198.18.0.1/30".parse().unwrap(),
                    "fd00::1/126".parse().unwrap(),
                ],
                mtu: 1500,
            },
            tcp_budget.clone(),
        )
        .unwrap();
        let (input, input_receiver) = mpsc::channel(4);
        let (output_sender, mut output) = mpsc::channel(4);
        let device = ChannelDevice {
            input: std::sync::Mutex::new(input_receiver),
            output: output_sender,
        };
        let (stop, stopped) = oneshot::channel();
        let running = tokio::spawn(serve_parts(
            parts,
            device,
            context.clone(),
            udp_budget.clone(),
            async {
                let _ = stopped.await;
            },
        ));
        input
            .send(dns_tcp_packet(
                source,
                destination,
                1000,
                None,
                true,
                false,
                &[],
            ))
            .await
            .unwrap();
        let synack = bounded(output.recv()).await.unwrap();
        let tcp = dns_tcp_reply(&synack, destination, source);
        assert!(tcp.syn() && tcp.ack() && !tcp.fin() && !tcp.rst());
        assert_eq!(tcp.acknowledgment_number(), 1001);
        let mut server_next = tcp.sequence_number().wrapping_add(1);
        input
            .send(dns_tcp_packet(
                source,
                destination,
                1001,
                Some(server_next),
                false,
                false,
                &[],
            ))
            .await
            .unwrap();
        let request = query();
        let mut frame = Vec::new();
        frame.extend_from_slice(&(request.len() as u16).to_be_bytes());
        frame.extend_from_slice(&request);
        let client_next = 1001 + frame.len() as u32 + 1;
        input
            .send(dns_tcp_packet(
                source,
                destination,
                1001,
                Some(server_next),
                false,
                true,
                &frame,
            ))
            .await
            .unwrap();
        let mut response = Vec::new();
        let mut received_fin = false;
        for _ in 0..32 {
            let packet = bounded(output.recv()).await.unwrap();
            let tcp = dns_tcp_reply(&packet, destination, source);
            assert!(
                !tcp.rst(),
                "clean DNS client FIN must produce a server FIN, never a reset"
            );
            assert!(!tcp.syn());
            assert!(tcp.ack());
            assert_eq!(tcp.acknowledgment_number(), client_next);
            if !tcp.payload().is_empty() || tcp.fin() {
                assert_eq!(tcp.sequence_number(), server_next);
                response.extend_from_slice(tcp.payload());
                server_next = server_next
                    .wrapping_add(tcp.payload().len() as u32)
                    .wrapping_add(u32::from(tcp.fin()));
                input
                    .send(dns_tcp_packet(
                        source,
                        destination,
                        client_next,
                        Some(server_next),
                        false,
                        false,
                        &[],
                    ))
                    .await
                    .unwrap();
            }
            if tcp.fin() {
                received_fin = true;
                break;
            }
        }
        assert!(
            received_fin,
            "DNS service must orderly close its write side"
        );
        assert!(response.len() >= 2);
        let length = usize::from(u16::from_be_bytes([response[0], response[1]]));
        assert_eq!(response.len(), length + 2);
        let response = Message::from_vec(&response[2..]).unwrap();
        assert_eq!(response.id, 0x1234);
        assert_eq!(
            response.queries,
            Message::from_vec(&request).unwrap().queries
        );
        assert_eq!(response.answers.len(), 1);
        bounded(async {
            while tcp_budget.available_permits() != 1
                || context.dns_clients.available_permits() != 1
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert_eq!(context.dns_work.available_permits(), 1);
        stop.send(()).unwrap();
        bounded(running).await.unwrap().unwrap();
        assert_eq!(udp_budget.available_permits(), 1);
        context.snapshot.pin().unwrap().shutdown_resolver().await;
    }
}

#[tokio::test]
async fn tun_tcp_has_no_fabricated_inbound_port() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let context = context(&format!(
        "rules: ['IN-PORT,{},REJECT', 'IN-PORT,0,DIRECT', 'MATCH,REJECT']",
        destination.port()
    ));
    let (mut client, stream) = tokio::io::duplex(32);
    let owner = tokio::spawn(serve_connection(
        stream,
        "192.0.2.7:32123".parse().unwrap(),
        destination,
        context.clone(),
        std::future::pending(),
    ));
    let (mut upstream, _) = bounded(origin.accept()).await.unwrap();
    upstream.write_all(b"live").await.unwrap();
    let mut body = [0; 4];
    bounded(client.read_exact(&mut body)).await.unwrap();
    assert_eq!(&body, b"live");
    client.shutdown().await.unwrap();
    upstream.shutdown().await.unwrap();
    bounded(owner).await.unwrap().unwrap();
    context.snapshot.pin().unwrap().shutdown_resolver().await;
}

#[tokio::test]
async fn dynamic_tcp_plan_changes_new_flows_while_an_established_tunnel_survives() {
    bounded(async {
        let config =
            parse_config_str("profile: {store-selected: false}\nrules: ['MATCH,DIRECT']").unwrap();
        let generations = mihomo_core::RuntimeGenerations::from_config(&config).unwrap();
        let previous = generations.pin().unwrap();
        previous
            .snapshot()
            .initialize_dns(std::path::Path::new("."))
            .unwrap();
        let weak = Arc::downgrade(previous.snapshot());
        let context = Arc::new(InboundContext {
            snapshot: generations.clone().into(),
            targets: Arc::from([]),
            dns_work: Arc::new(Semaphore::new(1)),
            dns_clients: Arc::new(Semaphore::new(1)),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (mut client, socket) = tokio::io::duplex(64);
        let old_job = tokio::spawn(serve_connection(
            socket,
            "192.0.2.7:32123".parse().unwrap(),
            target,
            context.clone(),
            std::future::pending(),
        ));
        let (mut upstream, _) = listener.accept().await.unwrap();
        client.write_all(b"before").await.unwrap();
        let mut bytes = [0; 6];
        upstream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"before");
        let next =
            parse_config_str("profile: {store-selected: false}\nrules: ['MATCH,REJECT']").unwrap();
        let candidate = generations.compile_candidate(&next).unwrap();
        candidate
            .snapshot()
            .initialize_dns(std::path::Path::new("."))
            .unwrap();
        drop(generations.try_commit(&previous, candidate).unwrap());
        drop(previous);
        assert!(weak.upgrade().is_some());
        client.write_all(b"after!").await.unwrap();
        upstream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"after!");
        let (mut rejected, socket) = tokio::io::duplex(64);
        let new_job = tokio::spawn(serve_connection(
            socket,
            "192.0.2.7:32124".parse().unwrap(),
            target,
            context,
            std::future::pending(),
        ));
        assert_eq!(rejected.read(&mut [0; 1]).await.unwrap(), 0);
        new_job.await.unwrap().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        client.shutdown().await.unwrap();
        assert_eq!(upstream.read(&mut [0; 1]).await.unwrap(), 0);
        upstream.write_all(b"tail").await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut tail = Vec::new();
        client.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail");
        old_job.await.unwrap().unwrap();
        assert!(weak.upgrade().is_none());
        generations
            .pin()
            .unwrap()
            .snapshot()
            .shutdown_resolver()
            .await;
    })
    .await;
}

#[tokio::test]
async fn dynamic_tun_dns_uses_current_runtime_for_udp_and_each_frame_on_one_tcp_stream() {
    bounded(async {
        use hickory_resolver::proto::rr::{rdata::A, RData, Record};
        use std::net::Ipv4Addr;
        let mut addresses = Vec::new();
        let mut origins = JoinSet::new();
        for ip in [Ipv4Addr::new(192, 0, 2, 11), Ipv4Addr::new(192, 0, 2, 22)] {
            let origin = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            addresses.push(origin.local_addr().unwrap());
            origins.spawn(async move {
                for _ in 0..2 {
                    let mut bytes = [0; 2048];
                    let (length, peer) = origin.recv_from(&mut bytes).await.unwrap();
                    let query = Message::from_vec(&bytes[..length]).unwrap();
                    let mut reply = Message::response(query.id, query.op_code);
                    reply.queries = query.queries.clone();
                    reply.add_answer(Record::from_rdata(query.queries[0].name().clone(), 0, RData::A(A(ip))));
                    origin.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
                }
            });
        }
        let config = |address| parse_config_str(&format!("profile: {{store-selected: false}}\ndns: {{enable: true, enhanced-mode: redir-host, use-hosts: false, use-system-hosts: false, nameserver: ['{address}']}}\nrules: ['MATCH,REJECT']")).unwrap();
        let initial = config(addresses[0]);
        let generations = mihomo_core::RuntimeGenerations::from_config(&initial).unwrap();
        let previous = generations.pin().unwrap();
        previous.snapshot().initialize_dns_with_router(std::path::Path::new(".")).unwrap();
        let old_weak = Arc::downgrade(previous.snapshot());
        let context = Arc::new(InboundContext {
            snapshot: generations.clone().into(),
            targets: Arc::from([TunDnsHijack::Any(53)]),
            dns_work: Arc::new(Semaphore::new(2)),
            dns_clients: Arc::new(Semaphore::new(1)),
        });
        let source = "192.0.2.7:32123".parse().unwrap();
        let target = "198.18.0.99:53".parse().unwrap();
        let (mut client, socket) = tokio::io::duplex(2048);
        let tcp = tokio::spawn(serve_connection(socket, source, target, context.clone(), std::future::pending()));
        for (index, last) in [11_u8, 22].into_iter().enumerate() {
            if index == 1 {
                let candidate = generations.compile_candidate(&config(addresses[1])).unwrap();
                candidate.snapshot().initialize_dns_with_router_from(previous.snapshot(), std::path::Path::new(".")).unwrap();
                drop(generations.try_commit(&previous, candidate).unwrap());
            }
            let expected = Ipv4Addr::new(192, 0, 2, last);
            let (sink, mut replies) = mpsc::channel(1);
            let mut jobs = JoinSet::new();
            spawn_dns(source, target, query(), RecordingSink(sink), context.clone(), &mut jobs);
            let bytes = replies.recv().await.unwrap().2;
            let response = Message::from_vec(&bytes).unwrap();
            assert_eq!(&response.answers[0].data, &RData::A(A(expected)));
            jobs.join_next().await.unwrap().unwrap();
            client.write_u16(query().len() as u16).await.unwrap();
            client.write_all(&query()).await.unwrap();
            let length = client.read_u16().await.unwrap();
            let mut bytes = vec![0; usize::from(length)];
            client.read_exact(&mut bytes).await.unwrap();
            let response = Message::from_vec(&bytes).unwrap();
            assert_eq!(&response.answers[0].data, &RData::A(A(expected)));
        }
        previous.snapshot().shutdown_resolver().await;
        drop(previous);
        for _ in 0..1000 {
            if old_weak.upgrade().is_none() { break; }
            tokio::task::yield_now().await;
        }
        assert!(old_weak.upgrade().is_none(), "idle DNS TCP connection must release its old runtime");
        client.shutdown().await.unwrap();
        tcp.await.unwrap().unwrap();
        while let Some(result) = origins.join_next().await { result.unwrap(); }
        assert_eq!(context.dns_work.available_permits(), 2);
        assert_eq!(context.dns_clients.available_permits(), 1);
        generations.pin().unwrap().snapshot().shutdown_resolver().await;
    }).await;
}
