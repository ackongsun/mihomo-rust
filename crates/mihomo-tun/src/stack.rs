use std::collections::{HashMap, VecDeque};
use std::future::{pending, poll_fn, Future};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Deref;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::IpNet;
use mihomo_budget::Budget;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{CongestionControl, Socket, SocketBuffer, State};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, TcpPacket, UdpPacket, UdpRepr,
};
use tokio::sync::{mpsc, oneshot, watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::packet::{emit_header, unicast, Fragments, Metadata, Packets, MAX_PACKET};
use crate::stream::{Entry, FlowKey, Shared};
use crate::{PacketIo, TunStream};

const MAX_TCP: usize = 256;
const TCP_WINDOW: usize = 16 * 1024;
const FRAME_SLOTS: usize = 4;
const UDP_PAYLOADS: usize = 2;
const SYN_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct StackOptions {
    pub addresses: Vec<IpNet>,
    pub mtu: usize,
}

pub struct TcpConnection {
    pub stream: TunStream,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

pub struct TcpListener {
    receiver: mpsc::Receiver<TcpConnection>,
    notify: Arc<Notify>,
}
impl TcpListener {
    pub async fn accept(&mut self) -> io::Result<TcpConnection> {
        let connection = self.receiver.recv().await.ok_or_else(closed)?;
        self.notify.notify_one();
        Ok(connection)
    }
}
impl Drop for TcpListener {
    fn drop(&mut self) {
        self.notify.notify_one();
    }
}

/// An admitted UDP payload. Ownership includes its finite allocation slot.
/// Dropping it returns the slab to the driver for reuse.
pub struct DatagramPayload {
    buffer: Vec<u8>,
    length: usize,
    recycle: mpsc::Sender<Vec<u8>>,
    _permit: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for DatagramPayload {
    fn as_ref(&self) -> &[u8] {
        &self.buffer[..self.length]
    }
}
impl Deref for DatagramPayload {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}
impl Drop for DatagramPayload {
    fn drop(&mut self) {
        let _ = self.recycle.try_send(std::mem::take(&mut self.buffer));
    }
}

pub struct Datagram {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: DatagramPayload,
}

pub struct UdpReceiver {
    receiver: mpsc::Receiver<Datagram>,
}
impl UdpReceiver {
    pub async fn recv(&mut self) -> io::Result<Datagram> {
        self.receiver.recv().await.ok_or_else(closed)
    }
}

struct Completion {
    done: Option<oneshot::Sender<io::Result<()>>>,
    buffer: Option<Vec<u8>>,
    recycle: mpsc::Sender<Vec<u8>>,
    _permit: OwnedSemaphorePermit,
}
impl Completion {
    fn finish(mut self) {
        if let Some(done) = self.done.take() {
            let _ = done.send(Ok(()));
        }
    }
}
impl Drop for Completion {
    fn drop(&mut self) {
        if let Some(buffer) = self.buffer.take() {
            let _ = self.recycle.try_send(buffer);
        }
    }
}
struct Outgoing {
    packet: Vec<u8>,
    length: usize,
    completion: Completion,
}

#[derive(Clone)]
pub struct UdpSender {
    sender: mpsc::Sender<Outgoing>,
    budget: Arc<Semaphore>,
    recycled: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    recycle: mpsc::Sender<Vec<u8>>,
    ipv4: bool,
    ipv6: bool,
}
impl UdpSender {
    /// `source` is the original intercepted endpoint, including a fake-IP
    /// alias. The upstream's resolved or claimed address must not replace it.
    pub async fn send(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        let maximum = if source.is_ipv4() { 65507 } else { 65527 };
        if source.is_ipv4() != destination.is_ipv4()
            || (source.is_ipv4() && !self.ipv4)
            || (source.is_ipv6() && !self.ipv6)
            || !unicast(source.ip())
            || !unicast(destination.ip())
            || destination.port() == 0
            || payload.len() > maximum
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN UDP packet",
            ));
        }
        let permit = self
            .budget
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| closed())?;
        let mut packet = self
            .recycled
            .lock()
            .map_err(|_| io::Error::other("TUN recycle state poisoned"))?
            .try_recv()
            .unwrap_or_else(|_| vec![0; MAX_PACKET]);
        let header = emit_header(
            source.ip(),
            destination.ip(),
            IpProtocol::Udp,
            64,
            payload.len() + 8,
            &mut packet,
        )
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let length = header + 8 + payload.len();
        UdpRepr {
            src_port: source.port(),
            dst_port: destination.port(),
        }
        .emit(
            &mut UdpPacket::new_unchecked(&mut packet[header..length]),
            &source.ip().into(),
            &destination.ip().into(),
            payload.len(),
            |output| output.copy_from_slice(payload),
            &ChecksumCapabilities::default(),
        );
        let (done, completed) = oneshot::channel();
        self.sender
            .send(Outgoing {
                packet,
                length,
                completion: Completion {
                    done: Some(done),
                    buffer: None,
                    recycle: self.recycle.clone(),
                    _permit: permit,
                },
            })
            .await
            .map_err(|_| closed())?;
        completed.await.map_err(|_| closed())?
    }
}

pub struct Stack {
    options: StackOptions,
    pub(crate) shared: Arc<Mutex<Shared>>,
    notify: Arc<Notify>,
    tcp_budget: Arc<Budget>,
    tcp_sender: mpsc::Sender<TcpConnection>,
    udp_sender: mpsc::Sender<Datagram>,
    udp_budget: Arc<Semaphore>,
    payload_recycled: mpsc::Receiver<Vec<u8>>,
    payload_recycle: mpsc::Sender<Vec<u8>>,
    outgoing: mpsc::Receiver<Outgoing>,
    outgoing_budget: Arc<Semaphore>,
    seed: u64,
}

pub fn stack(
    options: StackOptions,
    tcp_budget: Arc<Budget>,
) -> io::Result<(Stack, TcpListener, UdpReceiver, UdpSender)> {
    if !(1280..=65535).contains(&options.mtu)
        || options.addresses.is_empty()
        || options.addresses.len() > 16
        || options
            .addresses
            .iter()
            .any(|address| !unicast(address.addr()))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN stack options",
        ));
    }
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("TUN random seed unavailable"))?;
    let notify = Arc::new(Notify::new());
    let shared = Arc::new(Mutex::new(Shared {
        sockets: SocketSet::new(Vec::new()),
        entries: HashMap::with_capacity(MAX_TCP),
        next_generation: 0,
        stopped: false,
        notify: notify.clone(),
    }));
    let (tcp_sender, receiver) = mpsc::channel(1);
    let tcp_listener = TcpListener {
        receiver,
        notify: notify.clone(),
    };
    let (udp_sender, receiver) = mpsc::channel(UDP_PAYLOADS);
    let udp_receiver = UdpReceiver { receiver };
    let (payload_recycle, payload_recycled) = mpsc::channel(UDP_PAYLOADS);
    let (sender, outgoing) = mpsc::channel(1);
    let outgoing_budget = Arc::new(Semaphore::new(1));
    let (recycle, recycled) = mpsc::channel(1);
    let udp_output = UdpSender {
        sender,
        budget: outgoing_budget.clone(),
        recycled: Arc::new(Mutex::new(recycled)),
        recycle,
        ipv4: options
            .addresses
            .iter()
            .any(|address| address.addr().is_ipv4()),
        ipv6: options
            .addresses
            .iter()
            .any(|address| address.addr().is_ipv6()),
    };
    Ok((
        Stack {
            options,
            shared,
            notify,
            tcp_budget,
            tcp_sender,
            udp_sender,
            udp_budget: Arc::new(Semaphore::new(UDP_PAYLOADS)),
            payload_recycled,
            payload_recycle,
            outgoing,
            outgoing_budget,
            seed: u64::from_ne_bytes(random),
        },
        tcp_listener,
        udp_receiver,
        udp_output,
    ))
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "TUN stack closed")
}

fn matches_flow(socket: &Socket<'_>, key: FlowKey) -> bool {
    socket.local_endpoint() == Some(key.destination.into())
        && socket.remote_endpoint() == Some(key.source.into())
}

struct Frame {
    bytes: Vec<u8>,
    length: usize,
    completion: Option<Completion>,
}
struct Buffers {
    free: Vec<Vec<u8>>,
    ready: VecDeque<Frame>,
}
impl Buffers {
    fn new() -> Self {
        Self {
            free: (0..FRAME_SLOTS).map(|_| vec![0; MAX_PACKET]).collect(),
            ready: VecDeque::with_capacity(FRAME_SLOTS),
        }
    }
}

struct PacketDevice<'a> {
    input: Option<&'a [u8]>,
    buffers: &'a mut Buffers,
    mtu: usize,
}
struct PacketRx<'a>(&'a [u8]);
struct PacketTx<'a> {
    bytes: Option<Vec<u8>>,
    output: &'a mut VecDeque<Frame>,
    free: &'a mut Vec<Vec<u8>>,
}
impl RxToken for PacketRx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
impl TxToken for PacketTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, length: usize, f: F) -> R {
        let mut bytes = self.bytes.take().expect("reserved transmit slot");
        let result = f(&mut bytes[..length]);
        self.output.push_back(Frame {
            bytes,
            length,
            completion: None,
        });
        result
    }
}
impl Drop for PacketTx<'_> {
    fn drop(&mut self) {
        if let Some(bytes) = self.bytes.take() {
            self.free.push(bytes);
        }
    }
}
impl Device for PacketDevice<'_> {
    type RxToken<'a>
        = PacketRx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = PacketTx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let input = self.input?;
        let bytes = self.buffers.free.pop()?;
        self.input = None;
        Some((
            PacketRx(input),
            PacketTx {
                bytes: Some(bytes),
                output: &mut self.buffers.ready,
                free: &mut self.buffers.free,
            },
        ))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PacketTx {
            bytes: Some(self.buffers.free.pop()?),
            output: &mut self.buffers.ready,
            free: &mut self.buffers.free,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = Some(FRAME_SLOTS);
        capabilities
    }
}

struct PendingUdp {
    fragments: Fragments,
    completion: Completion,
}
enum Event {
    Shutdown,
    Wake,
    Timer,
    Read(io::Result<usize>),
    Write(io::Result<usize>),
    Udp(Option<Outgoing>),
}

impl Stack {
    fn interface(&self, buffers: &mut Buffers) -> io::Result<Interface> {
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = self.seed;
        let mut device = PacketDevice {
            input: None,
            buffers,
            mtu: self.options.mtu,
        };
        let mut interface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
        let v4 = self
            .options
            .addresses
            .iter()
            .find_map(|network| match network.addr() {
                IpAddr::V4(ip) => Some(ip),
                _ => None,
            })
            .unwrap_or(Ipv4Addr::new(0, 0, 0, 1));
        let v6 = self
            .options
            .addresses
            .iter()
            .find_map(|network| match network.addr() {
                IpAddr::V6(ip) => Some(ip),
                _ => None,
            })
            .unwrap_or(Ipv6Addr::LOCALHOST);
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(v4), 0))
                .expect("two interface address slots");
            addresses
                .push(IpCidr::new(IpAddress::Ipv6(v6), 0))
                .expect("two interface address slots");
        });
        interface
            .routes_mut()
            .add_default_ipv4_route(v4)
            .map_err(|_| io::Error::other("TUN IPv4 route capacity"))?;
        interface
            .routes_mut()
            .add_default_ipv6_route(v6)
            .map_err(|_| io::Error::other("TUN IPv6 route capacity"))?;
        interface.set_any_ip(true);
        Ok(interface)
    }

    fn tcp(&self, metadata: Metadata, bytes: &[u8], now: Instant) -> io::Result<bool> {
        let packet = TcpPacket::new_checked(&bytes[metadata.header..metadata.length])
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let key = FlowKey {
            source: SocketAddr::new(metadata.source, packet.src_port()),
            destination: SocketAddr::new(metadata.destination, packet.dst_port()),
        };
        let mut shared = self
            .shared
            .lock()
            .map_err(|_| io::Error::other("TUN socket state poisoned"))?;
        if shared.entries.contains_key(&key) {
            return Ok(true);
        }
        if !packet.syn() || packet.ack() {
            return Ok(true);
        }
        if shared.entries.len() >= MAX_TCP {
            return Ok(false);
        }
        let Ok(permit) = self.tcp_budget.clone().try_acquire_owned() else {
            return Ok(false);
        };
        let mut socket = Socket::new(
            SocketBuffer::new(vec![0; TCP_WINDOW]),
            SocketBuffer::new(vec![0; TCP_WINDOW]),
        );
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        socket.set_congestion_control(CongestionControl::Cubic);
        // The LAN peer may disappear without FIN/RST while its upstream proxy
        // remains healthy. Valid keepalive ACKs preserve healthy idle tunnels.
        socket.set_keep_alive(Some(SmolDuration::from_secs(60)));
        socket.set_timeout(Some(SmolDuration::from_secs(120)));
        socket
            .listen(key.destination)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let handle = shared.sockets.add(socket);
        shared.next_generation = shared.next_generation.wrapping_add(1);
        let generation = shared.next_generation;
        let (abort, _) = watch::channel(false);
        shared.entries.insert(
            key,
            Entry {
                handle,
                generation,
                _permit: permit,
                created: now,
                closing: None,
                abandoned: false,
                published: false,
                abort,
            },
        );
        Ok(true)
    }

    fn publish(&self) -> io::Result<()> {
        let mut shared = self
            .shared
            .lock()
            .map_err(|_| io::Error::other("TUN socket state poisoned"))?;
        let pending: Vec<_> = shared
            .entries
            .iter()
            .filter_map(|(key, entry)| {
                (!entry.published && !entry.abandoned).then_some((*key, entry.handle))
            })
            .collect();
        for (key, handle) in pending {
            if self.tcp_sender.is_closed() {
                shared.sockets.get_mut::<Socket>(handle).abort();
                let entry = shared.entries.get_mut(&key).expect("unpublished entry");
                entry.abandoned = true;
                entry.closing.get_or_insert(Instant::now());
                entry.abort.send_replace(true);
                continue;
            }
            if !matches!(
                shared.sockets.get::<Socket>(handle).state(),
                State::Established | State::CloseWait
            ) {
                continue;
            }
            if !matches_flow(shared.sockets.get::<Socket>(handle), key) {
                shared.sockets.get_mut::<Socket>(handle).abort();
                let entry = shared.entries.get_mut(&key).expect("unpublished entry");
                entry.abandoned = true;
                entry.closing.get_or_insert(Instant::now());
                entry.abort.send_replace(true);
                continue;
            }
            let Ok(accept) = self.tcp_sender.try_reserve() else {
                break;
            };
            let entry = shared.entries.get_mut(&key).expect("unpublished entry");
            entry.published = true;
            let generation = entry.generation;
            let signal = entry.abort.subscribe();
            drop(shared);
            accept.send(TcpConnection {
                source: key.source,
                destination: key.destination,
                stream: TunStream {
                    shared: self.shared.clone(),
                    key,
                    generation,
                    shutdown: false,
                    abort: signal,
                },
            });
            shared = self
                .shared
                .lock()
                .map_err(|_| io::Error::other("TUN socket state poisoned"))?;
        }
        Ok(())
    }

    fn udp(&mut self, metadata: Metadata, bytes: &[u8]) {
        let Ok(permit) = self.udp_budget.clone().try_acquire_owned() else {
            return;
        };
        let Ok(packet) = UdpPacket::new_checked(&bytes[metadata.header..metadata.length]) else {
            return;
        };
        let mut buffer = self
            .payload_recycled
            .try_recv()
            .unwrap_or_else(|_| vec![0; 65536]);
        let payload = packet.payload();
        buffer[..payload.len()].copy_from_slice(payload);
        let datagram = Datagram {
            source: SocketAddr::new(metadata.source, packet.src_port()),
            destination: SocketAddr::new(metadata.destination, packet.dst_port()),
            payload: DatagramPayload {
                buffer,
                length: payload.len(),
                recycle: self.payload_recycle.clone(),
                _permit: permit,
            },
        };
        let _ = self.udp_sender.try_send(datagram);
    }

    fn deadlines(&self, now: Instant) -> io::Result<Instant> {
        let mut shared = self
            .shared
            .lock()
            .map_err(|_| io::Error::other("TUN socket state poisoned"))?;
        let mut earliest = now + Duration::from_secs(30);
        let handles: Vec<_> = shared
            .entries
            .iter()
            .map(|(key, entry)| (*key, entry.handle))
            .collect();
        for (key, handle) in handles {
            let state = shared.sockets.get::<Socket>(handle).state();
            let entry = shared.entries.get_mut(&key).expect("live entry");
            let deadline = if matches!(state, State::Listen | State::SynReceived) {
                entry.created + SYN_TIMEOUT
            } else if entry.abandoned {
                *entry.closing.get_or_insert(now) + CLOSE_TIMEOUT
            } else {
                continue;
            };
            if now >= deadline {
                entry.abandoned = true;
                entry.abort.send_replace(true);
                shared.sockets.get_mut::<Socket>(handle).abort();
            } else {
                earliest = earliest.min(deadline);
            }
        }
        Ok(earliest)
    }

    fn retire(&self, previous: &[(FlowKey, State)]) -> io::Result<()> {
        let mut shared = self
            .shared
            .lock()
            .map_err(|_| io::Error::other("TUN socket state poisoned"))?;
        for &(key, before) in previous {
            let Some(entry) = shared.entries.get(&key) else {
                continue;
            };
            let handle = entry.handle;
            let socket = shared.sockets.get::<Socket>(handle);
            // Only an egress timer can move a live socket to CLOSED here.
            // Orderly FIN/ACK transitions happen during ingress; normal
            // TIME-WAIT retirement must not cancel an already completed relay.
            let timed_out = socket.state() == State::Closed
                && !matches!(before, State::Closed | State::TimeWait);
            let finished = socket.state() == State::Closed
                && socket.remote_endpoint().is_none()
                && (entry.abandoned || timed_out || socket.recv_queue() == 0);
            if timed_out {
                let entry = shared.entries.get_mut(&key).expect("live TCP entry");
                entry.abandoned = true;
                entry.closing.get_or_insert(Instant::now());
                entry.abort.send_replace(true);
            }
            if finished {
                shared.entries.remove(&key);
                shared.sockets.remove(handle);
            }
        }
        Ok(())
    }

    pub async fn run(
        mut self,
        device: impl PacketIo,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let mut buffers = Buffers::new();
        let mut interface = self.interface(&mut buffers)?;
        let mut packets = Packets::new();
        let mut input = vec![0; MAX_PACKET];
        let mut normalized = vec![0; MAX_PACKET];
        let mut udp: Option<PendingUdp> = None;
        let mut identification = self.seed as u32;
        let mut tcp_states = Vec::with_capacity(MAX_TCP);
        let start = Instant::now();
        let mut outgoing_open = true;
        tokio::pin!(shutdown);
        loop {
            let now = Instant::now();
            packets.expire(now);
            let deadline = self.deadlines(now)?;
            let deadline = packets
                .next_expiration()
                .map_or(deadline, |expiry| expiry.min(deadline));
            while udp.is_some() && !buffers.free.is_empty() {
                let mut bytes = buffers.free.pop().expect("free packet slot");
                let pending = udp.as_mut().expect("pending UDP");
                let (length, last) = pending
                    .fragments
                    .next(&mut bytes)
                    .ok_or_else(|| io::Error::other("TUN fragmentation state invalid"))?;
                let completion = if last {
                    let mut pending = udp.take().expect("last UDP fragment");
                    pending.completion.buffer = Some(pending.fragments.packet);
                    Some(pending.completion)
                } else {
                    None
                };
                buffers.ready.push_back(Frame {
                    bytes,
                    length,
                    completion,
                });
            }
            let timestamp = SmolInstant::from_millis(
                now.duration_since(start).as_millis().min(i64::MAX as u128) as i64,
            );
            let stack_delay = {
                let mut shared = self
                    .shared
                    .lock()
                    .map_err(|_| io::Error::other("TUN socket state poisoned"))?;
                let mut packet_device = PacketDevice {
                    input: None,
                    buffers: &mut buffers,
                    mtu: self.options.mtu,
                };
                tcp_states.clear();
                tcp_states.extend(shared.entries.iter().map(|(key, entry)| {
                    (*key, shared.sockets.get::<Socket>(entry.handle).state())
                }));
                interface.poll_egress(timestamp, &mut packet_device, &mut shared.sockets);
                interface.poll_delay(timestamp, &shared.sockets)
            };
            self.retire(&tcp_states)?;
            self.publish()?;
            // A pending TCP transmit may report an immediate deadline while
            // the finite output ring is full. Wait for actual device readiness
            // rather than spinning the timer on an unwritable interface.
            let wake = if buffers.free.is_empty() {
                deadline
            } else {
                stack_delay
                    .map(|delay| now + Duration::from_millis(delay.total_millis()))
                    .unwrap_or(deadline)
                    .min(deadline)
            };
            let event = tokio::select! {
                _ = &mut shutdown => Event::Shutdown,
                result = async {
                    if let Some(frame) = buffers.ready.front() { poll_fn(|cx| device.poll_send(cx, &frame.bytes[..frame.length])).await }
                    else { pending().await }
                } => Event::Write(result),
                _ = self.notify.notified() => Event::Wake,
                _ = tokio::time::sleep_until(wake) => Event::Timer,
                packet = self.outgoing.recv(), if outgoing_open && udp.is_none() => Event::Udp(packet),
                result = poll_fn(|cx| device.poll_recv(cx, &mut input)), if !buffers.free.is_empty() => Event::Read(result),
            };
            match event {
                Event::Shutdown => return Ok(()),
                Event::Wake | Event::Timer => {}
                Event::Write(result) => {
                    let length = result?;
                    let frame = buffers.ready.pop_front().expect("pending output frame");
                    if length != frame.length {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "partial TUN packet write",
                        ));
                    }
                    if let Some(completion) = frame.completion {
                        completion.finish();
                    }
                    buffers.free.push(frame.bytes);
                }
                Event::Udp(Some(packet)) => {
                    identification = identification.wrapping_add(1);
                    udp = Some(PendingUdp {
                        fragments: Fragments::new(
                            packet.packet,
                            packet.length,
                            self.options.mtu,
                            identification,
                        ),
                        completion: packet.completion,
                    });
                }
                Event::Udp(None) => outgoing_open = false,
                Event::Read(result) => {
                    let length = result?;
                    if length == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TUN device closed",
                        ));
                    }
                    if length > input.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TUN receive length invalid",
                        ));
                    }
                    let now = Instant::now();
                    let family = input[0] >> 4;
                    if !self.options.addresses.iter().any(|address| {
                        (family == 4 && address.addr().is_ipv4())
                            || (family == 6 && address.addr().is_ipv6())
                    }) {
                        continue;
                    }
                    if let Some(metadata) = packets.process(&input[..length], &mut normalized, now)
                    {
                        if metadata.protocol == IpProtocol::Udp {
                            self.udp(metadata, &normalized);
                        } else {
                            if metadata.protocol == IpProtocol::Tcp
                                && !self.tcp(metadata, &normalized, now)?
                            {
                                continue;
                            }
                            let timestamp = SmolInstant::from_millis(
                                now.duration_since(start).as_millis().min(i64::MAX as u128) as i64,
                            );
                            let mut shared = self
                                .shared
                                .lock()
                                .map_err(|_| io::Error::other("TUN socket state poisoned"))?;
                            let tcp_entry = if metadata.protocol == IpProtocol::Tcp {
                                let packet = TcpPacket::new_checked(
                                    &normalized[metadata.header..metadata.length],
                                )
                                .expect("validated TCP packet");
                                let key = FlowKey {
                                    source: SocketAddr::new(metadata.source, packet.src_port()),
                                    destination: SocketAddr::new(
                                        metadata.destination,
                                        packet.dst_port(),
                                    ),
                                };
                                shared.entries.get(&key).map(|entry| {
                                    (
                                        key,
                                        entry.handle,
                                        packet.rst()
                                            && shared.sockets.get::<Socket>(entry.handle).state()
                                                != State::Closed,
                                    )
                                })
                            } else {
                                None
                            };
                            let mut packet_device = PacketDevice {
                                input: Some(&normalized[..metadata.length]),
                                buffers: &mut buffers,
                                mtu: self.options.mtu,
                            };
                            interface.poll_ingress_single(
                                timestamp,
                                &mut packet_device,
                                &mut shared.sockets,
                            );
                            if let Some((key, handle, reset)) = tcp_entry {
                                let socket = shared.sockets.get::<Socket>(handle);
                                // A rejected SYN or half-open RST can leave a
                                // listening socket. Its fixed FlowKey must not
                                // be reused for another source's handshake.
                                let invalid_identity = socket.state() == State::Listen
                                    || (socket.state() != State::Closed
                                        && !matches_flow(socket, key));
                                if invalid_identity {
                                    shared.sockets.get_mut::<Socket>(handle).abort();
                                    let entry = shared.entries.get_mut(&key).expect("TCP entry");
                                    entry.abandoned = true;
                                    entry.closing.get_or_insert(now);
                                    entry.abort.send_replace(true);
                                } else if reset
                                    && shared.sockets.get::<Socket>(handle).state() == State::Closed
                                {
                                    if let Some(entry) = shared.entries.get(&key) {
                                        entry.abort.send_replace(true);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.udp_budget.close();
        self.outgoing_budget.close();
        if let Ok(mut shared) = self.shared.lock() {
            shared.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn fragment_expiry_wakes_the_idle_driver_without_extending_on_duplicate_input() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll};

        struct CountReads {
            inner: crate::tests::Device,
            polls: Arc<AtomicUsize>,
        }
        impl PacketIo for CountReads {
            fn poll_recv(
                &self,
                cx: &mut Context<'_>,
                buffer: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                self.polls.fetch_add(1, Ordering::SeqCst);
                self.inner.poll_recv(cx, buffer)
            }
            fn poll_send(&self, cx: &mut Context<'_>, buffer: &[u8]) -> Poll<io::Result<usize>> {
                self.inner.poll_send(cx, buffer)
            }
        }

        for (source, destination) in [
            ("192.0.2.2:41000", "198.18.0.8:443"),
            ("[fd00::2]:41000", "[2001:db8::8]:443"),
        ] {
            let source = source.parse().unwrap();
            let destination = destination.parse().unwrap();
            let (driver, _tcp, mut incoming, _sender) =
                stack(crate::tests::options(1280), Arc::new(Budget::new(1))).unwrap();
            let (input, input_rx) = mpsc::channel(4);
            let (output, _output_rx) = mpsc::channel(4);
            let polls = Arc::new(AtomicUsize::new(0));
            let device = CountReads {
                inner: crate::tests::Device {
                    input: Mutex::new(input_rx),
                    output,
                },
                polls: polls.clone(),
            };
            let (stop, stopped) = oneshot::channel();
            let task = tokio::spawn(driver.run(device, async {
                let _ = stopped.await;
            }));
            let packet = crate::tests::udp(source, destination, &vec![7; 2000]);
            let length = packet.len();
            let mut fragments = Fragments::new(packet, length, 1280, 11);
            let mut first = vec![0; MAX_PACKET];
            let (length, last) = fragments.next(&mut first).unwrap();
            assert!(!last);
            first.truncate(length);
            input.send(first.clone()).await.unwrap();
            input
                .send(crate::tests::udp(source, destination, b"initial-barrier"))
                .await
                .unwrap();
            assert_eq!(
                incoming.recv().await.unwrap().payload.as_ref(),
                b"initial-barrier"
            );
            tokio::time::advance(Duration::from_secs(29)).await;
            input.send(first).await.unwrap();
            input
                .send(crate::tests::udp(source, destination, b"duplicate-barrier"))
                .await
                .unwrap();
            assert_eq!(
                incoming.recv().await.unwrap().payload.as_ref(),
                b"duplicate-barrier"
            );
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            let before = polls.load(Ordering::SeqCst);
            tokio::time::advance(Duration::from_secs(2)).await;
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert!(
                polls.load(Ordering::SeqCst) > before,
                "fragment expiry must wake the idle driver at the original 30-second deadline"
            );
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
        }
    }

    #[test]
    fn unused_transmit_tokens_return_their_frame_slot_without_depleting_the_pool() {
        let mut buffers = Buffers::new();
        for _ in 0..1024 {
            let mut device = PacketDevice {
                input: Some(b"packet"),
                buffers: &mut buffers,
                mtu: 1500,
            };
            let (receive, transmit) = device.receive(SmolInstant::from_millis(0)).unwrap();
            receive.consume(|bytes| assert_eq!(bytes, b"packet"));
            drop(transmit);
            assert_eq!(buffers.free.len(), FRAME_SLOTS);
            assert!(buffers.ready.is_empty());
        }
    }

    #[test]
    fn global_socket_limit_precedes_allocation_even_with_a_larger_external_budget() {
        let budget = Arc::new(Budget::new(MAX_TCP + 1));
        let (driver, _listener, _, _) = stack(crate::tests::options(1500), budget.clone()).unwrap();
        let mut packets = Packets::new();
        let mut decoded = vec![0; MAX_PACKET];
        for index in 0..MAX_TCP + 1 {
            let builder = etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [198, 18, 0, 8], 64)
                .tcp(41000 + index as u16, 443, 1, 16384)
                .syn();
            let mut packet = Vec::new();
            builder.write(&mut packet, &[]).unwrap();
            let metadata = packets
                .process(&packet, &mut decoded, Instant::now())
                .unwrap();
            assert_eq!(
                driver.tcp(metadata, &decoded, Instant::now()).unwrap(),
                index < MAX_TCP
            );
        }
        assert_eq!(driver.shared.lock().unwrap().entries.len(), MAX_TCP);
        assert_eq!(budget.available_permits(), 1);
        drop(driver);
        assert_eq!(budget.available_permits(), MAX_TCP + 1);
    }
}
