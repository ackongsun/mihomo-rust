//! Synthetic, bounded device fixture. This example uses only std and emits
//! fixed JSON evidence to stdout; it is not part of production proxy logging.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, &'static str>;
const PAYLOAD_LIMIT: usize = 70_001;
const DATAGRAM_LIMIT: usize = 8192;
const GREETING: &[u8] = b"tproxy-server-first\n";
const TAIL: &[u8] = b"tproxy-after-half-close\n";
const UNKNOWN: &[u8] = b"unknown-fake-never-origin";
const HELD: &[u8] = b"delayed-first-alias";
const RELEASE: &[u8] = b"release-second-alias";
const CLOSE_MARKER: &[u8] = b"redir-cancellation-marker";
const PROTOCOL_PREFIXES: [&[u8]; 2] = [
    b"GET http://127.0.0.1:1/raw HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n",
    b"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x01raw-prefix",
];

struct Options {
    mode: String,
    values: HashMap<String, String>,
}

impl Options {
    fn parse() -> Result<Self> {
        let mut arguments = std::env::args().skip(1);
        let mode = arguments.next().ok_or("missing probe mode")?;
        if mode != "origin" && mode != "client" {
            return Err("invalid probe mode");
        }
        let mut values = HashMap::new();
        while let Some(key) = arguments.next() {
            if !matches!(
                key.as_str(),
                "--bind-ip"
                    | "--tcp-port"
                    | "--udp-port"
                    | "--udp-port2"
                    | "--dns-port"
                    | "--max-requests"
                    | "--max-connections"
                    | "--duration-seconds"
                    | "--family"
                    | "--case"
                    | "--target-ip"
                    | "--dns-server"
                    | "--timeout-ms"
                    | "--alias-policy"
            ) {
                return Err("unsupported probe option");
            }
            let value = arguments.next().ok_or("missing probe option value")?;
            if values.insert(key, value).is_some() {
                return Err("duplicate probe option");
            }
        }
        Ok(Self { mode, values })
    }

    fn text(&self, key: &str) -> Result<&str> {
        self.values
            .get(key)
            .map(String::as_str)
            .ok_or("missing probe option")
    }

    fn number(&self, key: &str, low: u64, high: u64) -> Result<u64> {
        let number = self
            .text(key)?
            .parse::<u64>()
            .map_err(|_| "invalid numeric probe option")?;
        if !(low..=high).contains(&number) {
            return Err("probe option exceeds its bound");
        }
        Ok(number)
    }

    fn port(&self, key: &str) -> Result<u16> {
        Ok(self.number(key, 1, u16::MAX.into())? as u16)
    }
}

fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |value, byte| {
        (value ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
    })
}

fn evidence(event: &str, source: SocketAddr, bytes: &[u8]) {
    println!(
        "{{\"event\":\"{event}\",\"source\":\"{}\",\"source_port\":{},\"bytes\":{},\"hash\":\"{:016x}\",\"unknown\":{}}}",
        source.ip(),
        source.port(),
        bytes.len(),
        hash(bytes),
        bytes == UNKNOWN
    );
}

fn admit(count: &AtomicUsize, maximum: usize) -> bool {
    let mut value = count.load(Ordering::Relaxed);
    loop {
        if value >= maximum {
            return false;
        }
        match count.compare_exchange_weak(value, value + 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(current) => value = current,
        }
    }
}

fn origin(options: &Options) -> Result<()> {
    let bind: IpAddr = options
        .text("--bind-ip")?
        .parse()
        .map_err(|_| "invalid origin IP")?;
    let tcp = TcpListener::bind(SocketAddr::new(bind, options.port("--tcp-port")?))
        .map_err(|_| "cannot bind TCP origin")?;
    let udp = UdpSocket::bind(SocketAddr::new(bind, options.port("--udp-port")?))
        .map_err(|_| "cannot bind UDP origin")?;
    let udp2 = UdpSocket::bind(SocketAddr::new(bind, options.port("--udp-port2")?))
        .map_err(|_| "cannot bind second UDP origin")?;
    let dns_port = options.number("--dns-port", 0, 65535)? as u16;
    let dns = if dns_port == 0 {
        None
    } else {
        Some(
            UdpSocket::bind(SocketAddr::new(bind, dns_port))
                .map_err(|_| "cannot bind DNS origin")?,
        )
    };
    tcp.set_nonblocking(true)
        .map_err(|_| "cannot configure TCP origin")?;
    let maximum = options.number("--max-requests", 1, 1024)? as usize;
    let connections = options.number("--max-connections", 1, 8)? as usize;
    let deadline =
        Instant::now() + Duration::from_secs(options.number("--duration-seconds", 1, 600)?);
    let count = Arc::new(AtomicUsize::new(0));
    let mut jobs = Vec::new();
    for socket in [udp, udp2] {
        let count = count.clone();
        jobs.push(thread::spawn(move || {
            let result = udp_origin(socket, deadline, &count, maximum);
            if let Err(reason) = result {
                // These reasons are fixed fixture strings, never packet text.
                println!(
                    "{{\"status\":\"failed\",\"event\":\"udp-worker\",\"reason\":\"{reason}\"}}"
                );
            }
            result
        }));
    }
    if let Some(socket) = dns {
        let count = count.clone();
        jobs.push(thread::spawn(move || {
            dns_origin(socket, bind, deadline, &count, maximum)
        }));
    }
    println!(
        "{{\"event\":\"ready\",\"max_requests\":{maximum},\"max_tcp_workers\":{connections}}}"
    );
    let mut workers = Vec::new();
    while Instant::now() < deadline {
        let mut index = 0;
        while index < workers.len() {
            if thread::JoinHandle::is_finished(&workers[index]) {
                workers
                    .swap_remove(index)
                    .join()
                    .map_err(|_| "TCP origin worker panicked")??;
            } else {
                index += 1;
            }
        }
        match tcp.accept() {
            Ok((socket, _)) if workers.len() < connections && admit(&count, maximum) => {
                workers.push(thread::spawn(move || tcp_origin(socket)));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return Err("TCP origin receive failed"),
        }
    }
    for worker in workers {
        worker.join().map_err(|_| "TCP origin worker panicked")??;
    }
    for job in jobs {
        job.join().map_err(|_| "UDP origin worker panicked")??;
    }
    Ok(())
}

fn tcp_origin(mut socket: TcpStream) -> Result<()> {
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "cannot configure origin read")?;
    socket
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "cannot configure origin write")?;
    socket
        .write_all(GREETING)
        .map_err(|_| "origin greeting failed")?;
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut socket)
        .take(PAYLOAD_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "origin TCP body failed")?;
    if bytes.len() > PAYLOAD_LIMIT {
        return Err("origin TCP body exceeds its bound");
    }
    evidence(
        "tcp",
        socket
            .peer_addr()
            .map_err(|_| "origin TCP source missing")?,
        &bytes,
    );
    socket
        .write_all(&bytes)
        .map_err(|_| "origin TCP echo failed")?;
    socket
        .write_all(TAIL)
        .map_err(|_| "origin half-close tail failed")?;
    socket
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| "origin half-close failed")?;
    Ok(())
}

type AliasReplies = [(SocketAddr, &'static [u8]); 2];

#[derive(Default)]
struct AliasPair {
    peers: [Option<SocketAddr>; 2],
    started: Option<Instant>,
}

impl AliasPair {
    fn check_deadline(&self, now: Instant) -> Result<()> {
        if let Some(started) = self.started {
            let elapsed = now
                .checked_duration_since(started)
                .ok_or("alias origin time moved backwards")?;
            if elapsed > Duration::from_secs(5) {
                return Err("delayed origin deadline exceeded");
            }
        }
        Ok(())
    }

    fn push(
        &mut self,
        packet: &[u8],
        peer: SocketAddr,
        now: Instant,
    ) -> Result<Option<AliasReplies>> {
        self.check_deadline(now)?;
        let index = if packet == HELD {
            0
        } else if packet == RELEASE {
            1
        } else {
            return Err("unknown alias origin packet");
        };
        if self.peers[index].is_some() {
            return Err("duplicate alias origin packet");
        }
        self.started.get_or_insert(now);
        self.peers[index] = Some(peer);
        let [Some(held), Some(release)] = self.peers else {
            return Ok(None);
        };
        *self = Self::default();
        Ok(Some([(held, HELD), (release, RELEASE)]))
    }
}

fn udp_origin(
    socket: UdpSocket,
    deadline: Instant,
    count: &AtomicUsize,
    maximum: usize,
) -> Result<()> {
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|_| "cannot configure UDP origin")?;
    let mut bytes = [0; DATAGRAM_LIMIT + 1];
    let mut pair = AliasPair::default();
    while Instant::now() < deadline {
        pair.check_deadline(Instant::now())?;
        let (size, peer) = match socket.recv_from(&mut bytes) {
            Ok(packet) => packet,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return Err("UDP origin receive failed"),
        };
        if !admit(count, maximum) || size > DATAGRAM_LIMIT {
            return Err("origin packet budget exceeded");
        }
        let packet = &bytes[..size];
        evidence("udp", peer, packet);
        if packet == HELD || packet == RELEASE {
            if let Some(replies) = pair.push(packet, peer, Instant::now())? {
                for (destination, payload) in replies {
                    socket
                        .send_to(payload, destination)
                        .map_err(|_| "delayed origin reply failed")?;
                }
            }
            continue;
        }
        socket
            .send_to(packet, peer)
            .map_err(|_| "UDP origin reply failed")?;
    }
    Ok(())
}

fn question_end(bytes: &[u8]) -> Result<usize> {
    if bytes.len() < 12 || bytes[4..6] != [0, 1] {
        return Err("invalid fixture DNS question");
    }
    let mut at = 12;
    for _ in 0..128 {
        let length = usize::from(*bytes.get(at).ok_or("truncated DNS name")?);
        at += 1;
        if length == 0 {
            return (at + 4 <= bytes.len())
                .then_some(at + 4)
                .ok_or("truncated DNS question");
        }
        if length > 63 || at + length > bytes.len() {
            return Err("invalid fixture DNS label");
        }
        at += length;
    }
    Err("fixture DNS name exceeds its bound")
}

fn dns_origin(
    socket: UdpSocket,
    bind: IpAddr,
    deadline: Instant,
    count: &AtomicUsize,
    maximum: usize,
) -> Result<()> {
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|_| "cannot configure DNS origin")?;
    let mut bytes = [0; 4096];
    while Instant::now() < deadline {
        let (size, peer) = match socket.recv_from(&mut bytes) {
            Ok(packet) => packet,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return Err("DNS origin receive failed"),
        };
        if !admit(count, maximum) || size == bytes.len() {
            return Err("DNS origin packet budget exceeded");
        }
        let request = &bytes[..size];
        let end = question_end(request)?;
        let a = request[end - 4..end] == [0, 1, 0, 1];
        let mut response = request[..2].to_vec();
        response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(a), 0, 0, 0, 0]);
        response.extend_from_slice(&request[12..end]);
        if a {
            let IpAddr::V4(address) = bind else {
                return Err("DNS fixture requires IPv4 origin");
            };
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
            response.extend_from_slice(&address.octets());
        }
        evidence("dns", peer, request);
        socket
            .send_to(&response, peer)
            .map_err(|_| "DNS origin reply failed")?;
    }
    Ok(())
}

fn udp_client(ip: IpAddr, timeout: Duration) -> Result<UdpSocket> {
    let unspecified = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(unspecified).map_err(|_| "client UDP bind failed")?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|_| "client UDP timeout failed")?;
    Ok(socket)
}

fn send(socket: &UdpSocket, target: SocketAddr, payload: &[u8]) -> Result<()> {
    if socket
        .send_to(payload, target)
        .map_err(|_| "client UDP send failed")?
        != payload.len()
    {
        return Err("client UDP send was partial");
    }
    Ok(())
}

fn receive(socket: &UdpSocket, target: SocketAddr, expected: &[u8]) -> Result<()> {
    let mut bytes = [0; DATAGRAM_LIMIT + 1];
    let (size, source) = socket
        .recv_from(&mut bytes)
        .map_err(|_| "client UDP reply missing")?;
    if source != target || &bytes[..size] != expected {
        return Err("client UDP source or payload mismatch");
    }
    Ok(())
}

fn tcp_socket(target: SocketAddr, timeout: Duration) -> Result<TcpStream> {
    let socket =
        TcpStream::connect_timeout(&target, timeout).map_err(|_| "client TCP connect failed")?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|_| "client TCP read timeout failed")?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|_| "client TCP write timeout failed")?;
    Ok(socket)
}

fn tcp_client(target: SocketAddr, length: usize, timeout: Duration) -> Result<()> {
    let payload: Vec<_> = (0..length).map(|index| (index % 251) as u8).collect();
    tcp_payload_client(target, &payload, timeout, false)
}

fn tcp_payload_client(
    target: SocketAddr,
    payload: &[u8],
    timeout: Duration,
    send_before_greeting: bool,
) -> Result<()> {
    let mut socket = tcp_socket(target, timeout)?;
    if send_before_greeting {
        socket
            .write_all(payload)
            .map_err(|_| "client TCP prefix send failed")?;
    }
    // Ordinary cases wait for server-first data; prefix cases send first to
    // expose accidental HTTP/SOCKS detection on the transparent data path.
    let mut greeting = vec![0; GREETING.len()];
    socket
        .read_exact(&mut greeting)
        .map_err(|_| "server-first greeting missing")?;
    if greeting != GREETING {
        return Err("server-first greeting mismatch");
    }
    if !send_before_greeting {
        socket
            .write_all(payload)
            .map_err(|_| "client TCP body send failed")?;
    }
    socket
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| "client TCP half-close failed")?;
    let mut reply = Vec::new();
    socket
        .take(PAYLOAD_LIMIT as u64 + TAIL.len() as u64 + 1)
        .read_to_end(&mut reply)
        .map_err(|_| "client TCP body reply failed")?;
    if reply.len() != payload.len() + TAIL.len()
        || !reply.starts_with(payload)
        || !reply.ends_with(TAIL)
    {
        return Err("client TCP half-close echo mismatch");
    }
    Ok(())
}

fn wait_tcp_close(socket: &mut TcpStream, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    // A peer reset can make SO_RCVTIMEO fail before read gets to report the
    // reset. Nonblocking reads retain the same absolute observation deadline.
    socket
        .set_nonblocking(true)
        .map_err(|_| "cannot configure close probe read")?;
    let mut byte = [0];
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or("client TCP did not close before its deadline")?;
        match socket.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err("close probe received application bytes"),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                return Ok(());
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(_) => return Err("close probe TCP read failed"),
        }
    }
}

fn skip_name(bytes: &[u8], mut at: usize) -> Result<usize> {
    for _ in 0..128 {
        let length = *bytes.get(at).ok_or("truncated DNS response name")?;
        if length & 0xc0 == 0xc0 {
            return (at + 2 <= bytes.len())
                .then_some(at + 2)
                .ok_or("truncated DNS pointer");
        }
        at += 1;
        if length == 0 {
            return Ok(at);
        }
        if length > 63 || at + usize::from(length) > bytes.len() {
            return Err("invalid DNS response label");
        }
        at += usize::from(length);
    }
    Err("DNS response name exceeds its bound")
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut request = vec![0x70, 0x21, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        request.push(label.len() as u8);
        request.extend_from_slice(label.as_bytes());
    }
    request.extend_from_slice(&[0, 0, 1, 0, 1]);
    request
}

fn parse_fake_answer(request: &[u8], bytes: &[u8]) -> Result<Ipv4Addr> {
    if bytes.len() < request.len()
        || bytes[..2] != request[..2]
        || bytes[2] & 0xfa != 0x80
        || bytes[2] & 1 != request[2] & 1
        || bytes[3] & 15 != 0
        || bytes[4..12] != [0, 1, 0, 1, 0, 0, 0, 0]
        || bytes[12..request.len()] != request[12..]
    {
        return Err("fake DNS header or question mismatch");
    }
    let at = skip_name(bytes, request.len())?;
    if at + 14 != bytes.len()
        || bytes[at..at + 4] != [0, 1, 0, 1]
        || bytes[at + 8..at + 10] != [0, 4]
    {
        return Err("fake DNS answer mismatch");
    }
    let address = Ipv4Addr::new(
        bytes[at + 10],
        bytes[at + 11],
        bytes[at + 12],
        bytes[at + 13],
    );
    if address.octets()[..2] != [198, 18] || u32::from(address) & 0xffff < 4 {
        return Err("DNS response is outside the synthetic fake pool");
    }
    Ok(address)
}

fn fake_address(server: SocketAddr, name: &str, timeout: Duration) -> Result<Ipv4Addr> {
    fake_address_udp(server, name, timeout).map(|(address, _)| address)
}

fn fake_address_udp(
    server: SocketAddr,
    name: &str,
    timeout: Duration,
) -> Result<(Ipv4Addr, usize)> {
    let request = dns_query(name);
    let socket = udp_client(server.ip(), timeout)?;
    send(&socket, server, &request)?;
    let mut bytes = [0; 4096];
    let (size, source) = socket
        .recv_from(&mut bytes)
        .map_err(|_| "fake DNS answer missing")?;
    if source != server {
        return Err("fake DNS source mismatch");
    }
    parse_fake_answer(&request, &bytes[..size]).map(|address| (address, size))
}

fn fake_address_tcp(
    server: SocketAddr,
    name: &str,
    timeout: Duration,
) -> Result<(Ipv4Addr, usize)> {
    let request = dns_query(name);
    let mut socket =
        TcpStream::connect_timeout(&server, timeout).map_err(|_| "DNS TCP connect failed")?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|_| "DNS TCP timeout failed")?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|_| "DNS TCP timeout failed")?;
    socket
        .write_all(&(request.len() as u16).to_be_bytes())
        .map_err(|_| "DNS TCP prefix send failed")?;
    socket
        .write_all(&request)
        .map_err(|_| "DNS TCP query send failed")?;
    let mut prefix = [0; 2];
    socket
        .read_exact(&mut prefix)
        .map_err(|_| "DNS TCP prefix missing")?;
    let length = usize::from(u16::from_be_bytes(prefix));
    if !(12..=4096).contains(&length) {
        return Err("DNS TCP frame exceeds its fixture bound");
    }
    let mut bytes = vec![0; length];
    socket
        .read_exact(&mut bytes)
        .map_err(|_| "DNS TCP frame incomplete")?;
    parse_fake_answer(&request, &bytes).map(|address| (address, length))
}

fn client(options: &Options) -> Result<()> {
    let family = options.text("--family")?;
    if !matches!(family, "ipv4" | "ipv6") {
        return Err("invalid client family");
    }
    let case = options.text("--case")?;
    let target: IpAddr = options
        .text("--target-ip")?
        .parse()
        .map_err(|_| "invalid client target")?;
    if target.is_ipv4() != (family == "ipv4") {
        return Err("client family mismatch");
    }
    let timeout = Duration::from_millis(options.number("--timeout-ms", 100, 10_000)?);
    let tcp = SocketAddr::new(target, options.port("--tcp-port")?);
    let udp = SocketAddr::new(target, options.port("--udp-port")?);
    let udp2 = SocketAddr::new(target, options.port("--udp-port2")?);
    let dns: SocketAddr = options
        .text("--dns-server")?
        .parse()
        .map_err(|_| "invalid client DNS server")?;
    let (size, packets) = match case {
        "dns-udp" => {
            let (_, size) = fake_address_udp(dns, "one.tproxy.test", timeout)?;
            (size, 1)
        }
        "dns-tcp" => {
            let (_, size) = fake_address_tcp(dns, "one.tproxy.test", timeout)?;
            (size, 1)
        }
        "ready" => {
            TcpStream::connect_timeout(&dns, Duration::from_millis(200))
                .map_err(|_| "listener is not ready")?;
            (0, 0)
        }
        "tcp-bulk" => {
            tcp_client(tcp, PAYLOAD_LIMIT, timeout)?;
            (PAYLOAD_LIMIT, 1)
        }
        "tcp-server-first" => {
            tcp_client(tcp, 1, timeout)?;
            (1, 1)
        }
        "tcp-half-close" => {
            tcp_client(tcp, 1024, timeout)?;
            (1024, 1)
        }
        "tcp-protocol-prefix" => {
            for payload in PROTOCOL_PREFIXES {
                tcp_payload_client(tcp, payload, timeout, true)?;
            }
            (
                PROTOCOL_PREFIXES.iter().map(|payload| payload.len()).sum(),
                2,
            )
        }
        "tcp-wait-close" => {
            let mut socket = tcp_socket(tcp, timeout)?;
            socket
                .write_all(CLOSE_MARKER)
                .map_err(|_| "close probe request write failed")?;
            socket
                .shutdown(std::net::Shutdown::Write)
                .map_err(|_| "close probe half-close failed")?;
            let source = socket
                .local_addr()
                .map_err(|_| "close probe source missing")?;
            println!(
                "{{\"status\":\"ready\",\"case\":\"tcp-wait-close\",\"family\":\"{family}\",\"source\":\"{source}\",\"destination\":\"{tcp}\",\"sent_bytes\":{}}}",
                CLOSE_MARKER.len()
            );
            std::io::stdout()
                .flush()
                .map_err(|_| "close probe readiness flush failed")?;
            wait_tcp_close(&mut socket, timeout)?;
            (0, 1)
        }
        "udp-empty" | "udp-large" => {
            let socket = udp_client(target, timeout)?;
            let payload = vec![
                0x57;
                if case == "udp-large" {
                    DATAGRAM_LIMIT
                } else {
                    0
                }
            ];
            send(&socket, udp, &payload)?;
            receive(&socket, udp, &payload)?;
            (payload.len(), 1)
        }
        "udp-repeat" => {
            let socket = udp_client(target, timeout)?;
            for payload in [
                b"first".as_slice(),
                b"second".as_slice(),
                b"third".as_slice(),
            ] {
                send(&socket, udp, payload)?;
                receive(&socket, udp, payload)?;
            }
            (16, 3)
        }
        "udp-two-targets" => {
            let socket = udp_client(target, timeout)?;
            for (address, payload) in [(udp, b"target-one"), (udp2, b"target-two")] {
                send(&socket, address, payload)?;
                receive(&socket, address, payload)?;
            }
            (20, 2)
        }
        "udp-two-clients" => {
            let first = udp_client(target, timeout)?;
            let second = udp_client(target, timeout)?;
            send(&first, udp, b"client-one")?;
            send(&second, udp, b"client-two")?;
            receive(&second, udp, b"client-two")?;
            receive(&first, udp, b"client-one")?;
            (20, 2)
        }
        "fake-tcp" if family == "ipv4" => {
            let fake = fake_address(dns, "one.tproxy.test", timeout)?;
            if fake != Ipv4Addr::new(198, 18, 0, 4) {
                return Err("fake TCP allocation order mismatch");
            }
            tcp_client(
                SocketAddr::new(fake.into(), tcp.port()),
                PAYLOAD_LIMIT,
                timeout,
            )?;
            (PAYLOAD_LIMIT, 1)
        }
        "fake-alias" if family == "ipv4" => {
            let first = fake_address(dns, "one.tproxy.test", timeout)?;
            let second = fake_address(dns, "two.tproxy.test", timeout)?;
            if first != Ipv4Addr::new(198, 18, 0, 4) || second != Ipv4Addr::new(198, 18, 0, 5) {
                return Err("fake pool allocation order mismatch");
            }
            let first = SocketAddr::new(first.into(), udp.port());
            let second = SocketAddr::new(second.into(), udp.port());
            let socket = udp_client(target, timeout)?;
            send(&socket, first, HELD)?;
            send(&socket, second, RELEASE)?;
            let observe = match options.text("--alias-policy")? {
                "strict" => false,
                "observe" => true,
                _ => return Err("invalid alias policy"),
            };
            let mut first_source = None;
            let mut second_source = None;
            let mut bytes = [0; DATAGRAM_LIMIT + 1];
            for _ in 0..2 {
                let (size, peer) = socket
                    .recv_from(&mut bytes)
                    .map_err(|_| "fake alias reply missing")?;
                if peer != first && peer != second {
                    return Err("fake alias reply used an unauthorized source");
                }
                let selected = if &bytes[..size] == HELD {
                    &mut first_source
                } else if &bytes[..size] == RELEASE {
                    &mut second_source
                } else {
                    return Err("fake alias reply payload mismatch");
                };
                if selected.replace(peer).is_some() {
                    return Err("duplicate fake alias reply");
                }
            }
            let first_source = first_source.ok_or("missing first fake alias payload")?;
            let second_source = second_source.ok_or("missing second fake alias payload")?;
            let correct = first_source == first && second_source == second;
            if !observe && !correct {
                return Err("fake alias reply crossed namespaces");
            }
            let status = if correct { "passed" } else { "observed" };
            println!(
                "{{\"status\":\"{status}\",\"case\":\"fake-alias\",\"family\":\"ipv4\",\"packets\":2,\"first_source\":\"{first_source}\",\"second_source\":\"{second_source}\"}}"
            );
            return Ok(());
        }
        "unknown-fake-udp" if family == "ipv4" => {
            let socket = udp_client(target, Duration::from_millis(300))?;
            let fake = SocketAddr::new(Ipv4Addr::new(198, 18, 255, 254).into(), udp.port());
            send(&socket, fake, UNKNOWN)?;
            let mut bytes = [0; 128];
            match socket.recv_from(&mut bytes) {
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                _ => return Err("unknown fake UDP was not rejected"),
            }
            (UNKNOWN.len(), 1)
        }
        "unknown-fake-tcp" if family == "ipv4" => {
            let fake = SocketAddr::new(Ipv4Addr::new(198, 18, 255, 254).into(), tcp.port());
            let mut socket = match TcpStream::connect_timeout(&fake, timeout) {
                Ok(socket) => socket,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    println!(
                        "{{\"status\":\"passed\",\"case\":\"unknown-fake-tcp\",\"family\":\"ipv4\",\"bytes\":0,\"packets\":1}}"
                    );
                    return Ok(());
                }
                Err(_) => return Err("unknown fake TCP handshake failed"),
            };
            socket
                .set_read_timeout(Some(timeout))
                .map_err(|_| "cannot configure unknown TCP")?;
            socket
                .set_write_timeout(Some(timeout))
                .map_err(|_| "cannot configure unknown TCP write")?;
            if let Err(error) = socket.write_all(UNKNOWN) {
                if !matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ) {
                    return Err("unknown fake TCP write failed");
                }
            }
            let _ = socket.shutdown(std::net::Shutdown::Write);
            let mut byte = [0];
            match socket.read(&mut byte) {
                Ok(0) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) => {}
                _ => return Err("unknown fake TCP was not rejected"),
            }
            (0, 1)
        }
        _ => return Err("unsupported client case"),
    };
    println!(
        "{{\"status\":\"passed\",\"case\":\"{case}\",\"family\":\"{family}\",\"bytes\":{size},\"packets\":{packets}}}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn as_user() -> Result<()> {
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;

    let mut arguments = std::env::args().skip(2);
    if arguments.next().as_deref() != Some("--role") {
        return Err("missing fixture UID role");
    }
    let role = arguments.next().ok_or("missing fixture UID role")?;
    if arguments.next().as_deref() != Some("--") {
        return Err("missing fixture command separator");
    }
    let mut command = Vec::new();
    for value in arguments {
        if command.len() == 64 || value.len() > 4096 {
            return Err("fixture command exceeds its bound");
        }
        command.push(value);
    }
    let executable = std::env::current_exe().map_err(|_| "fixture executable is unknown")?;
    let root = executable.parent().ok_or("fixture directory is unknown")?;
    let directory = root
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("mihomo-rust-tproxy."))
        .ok_or("fixture UID wrapper requires its private directory")?;
    if root.parent() != Some(Path::new("/tmp"))
        || directory.is_empty()
        || !directory.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err("invalid fixture UID directory");
    }
    let (uid, target) = match role.as_str() {
        "client" if command.get(1).map(String::as_str) == Some("client") => {
            (61111, executable.clone())
        }
        "backend" if command.len() == 3 && command[1] == "-d" => {
            let run_dir = Path::new(&command[2]);
            if run_dir.parent() != Some(root)
                || !matches!(
                    run_dir.file_name().and_then(|name| name.to_str()),
                    Some("go-backend" | "rust-backend")
                )
            {
                return Err("invalid fixture backend directory");
            }
            (61112, root.join("go"))
        }
        _ => return Err("unsupported fixture UID role or command"),
    };
    if command.first().map(Path::new) != Some(target.as_path()) {
        return Err("fixture UID wrapper refused a foreign executable");
    }
    // uid() also clears supplementary groups. exec() retains this PID and
    // namespace, so the harness checks the final executable, netns and UID.
    let _error = Command::new(target)
        .args(&command[1..])
        .gid(uid)
        .uid(uid)
        .exec();
    Err("fixture UID exec failed")
}

#[cfg(not(target_os = "linux"))]
fn as_user() -> Result<()> {
    Err("fixture UID wrapper requires Linux")
}

fn run() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("as-user") {
        return as_user();
    }
    let options = Options::parse()?;
    if options.mode == "origin" {
        origin(&options)
    } else {
        client(&options)
    }
}

fn main() {
    if let Err(reason) = run() {
        println!("{{\"status\":\"failed\",\"reason\":\"{reason}\"}}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod redir_client_tests {
    use super::*;

    const WAIT: Duration = Duration::from_secs(3);
    const PREFIXES: [&[u8]; 2] = [
        b"GET http://127.0.0.1:1/raw HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n",
        b"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x01raw-prefix",
    ];

    fn configure(socket: &TcpStream) {
        // BSD accept can inherit the listener's nonblocking flag.
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.set_write_timeout(Some(WAIT)).unwrap();
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().unwrap().0;
        configure(&client);
        configure(&server);
        (client, server)
    }

    fn accept(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + WAIT;
        loop {
            match listener.accept() {
                Ok((socket, _)) => return socket,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "fixture TCP accept timed out");
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("fixture TCP accept failed: {error}"),
            }
        }
    }

    #[test]
    fn protocol_prefixes_are_sent_before_greeting_and_echoed_without_changes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for expected in PREFIXES {
                let mut socket = accept(&listener);
                configure(&socket);
                let mut request = vec![0; expected.len()];
                socket.read_exact(&mut request).unwrap();
                assert_eq!(request, expected);
                socket.write_all(GREETING).unwrap();
                let mut byte = [0];
                assert_eq!(socket.read(&mut byte).unwrap(), 0);
                socket.write_all(expected).unwrap();
                socket.write_all(TAIL).unwrap();
                socket.shutdown(std::net::Shutdown::Write).unwrap();
            }
        });
        for payload in PREFIXES {
            tcp_payload_client(address, payload, WAIT, true).unwrap();
        }
        server.join().unwrap();
    }

    #[test]
    fn ordinary_tcp_client_still_waits_for_server_first() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut socket = accept(&listener);
            configure(&socket);
            socket
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let mut byte = [0];
            assert!(
                matches!(socket.read(&mut byte), Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
            );
            configure(&socket);
            socket.write_all(GREETING).unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"server-first-marker");
            socket.write_all(&request).unwrap();
            socket.write_all(TAIL).unwrap();
        });
        tcp_payload_client(address, b"server-first-marker", WAIT, false).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn waiting_for_close_accepts_fin_and_reset_without_application_data() {
        let (mut client, server) = pair();
        server.shutdown(std::net::Shutdown::Write).unwrap();
        wait_tcp_close(&mut client, WAIT).unwrap();
        drop(server);

        let (mut client, server) = pair();
        client.write_all(b"queued-but-unread").unwrap();
        let mut byte = [0];
        assert_eq!(server.peek(&mut byte).unwrap(), 1);
        // Closing with unread request bytes produces a reset on supported
        // hosts; either reset or clean EOF is acceptable to this cancellation probe.
        drop(server);
        wait_tcp_close(&mut client, WAIT).unwrap();
    }

    #[test]
    fn waiting_for_close_rejects_even_one_application_byte() {
        let (mut client, mut server) = pair();
        server.write_all(b"x").unwrap();
        server.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(wait_tcp_close(&mut client, WAIT).is_err());
    }

    #[test]
    fn waiting_for_close_reads_confirmation_after_peer_reset_was_observed() {
        let (mut client, server) = pair();
        client.write_all(b"queued-but-unread").unwrap();
        assert_eq!(server.peek(&mut [0]).unwrap(), 1);
        drop(server);
        client.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + WAIT;
        loop {
            match client.peek(&mut [0]) {
                Ok(0) => break,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    break;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    assert!(
                        Instant::now() < deadline,
                        "fixture peer close was not observed"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
                other => panic!("unexpected fixture close observation: {other:?}"),
            }
        }
        // peek consumes no application bytes, but whether it clears a pending
        // socket error is OS-specific. The helper must still read and confirm
        // EOF/reset after the connection has already reached its closed state.
        wait_tcp_close(&mut client, WAIT).unwrap();
    }

    #[test]
    fn waiting_for_close_polls_pending_reads_and_rejects_late_application_bytes() {
        for send_byte in [false, true] {
            let (mut client, mut server) = pair();
            client.set_nonblocking(true).unwrap();
            assert!(
                matches!(client.read(&mut [0]), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
            );
            let peer = thread::spawn(move || {
                thread::sleep(Duration::from_millis(50));
                if send_byte {
                    server.write_all(b"x").unwrap();
                }
                server.shutdown(std::net::Shutdown::Write).unwrap();
            });
            let result = wait_tcp_close(&mut client, WAIT);
            peer.join().unwrap();
            if send_byte {
                assert_eq!(
                    result.unwrap_err(),
                    "close probe received application bytes"
                );
            } else {
                result.unwrap();
            }
        }
    }

    #[test]
    fn waiting_for_close_rejects_an_open_peer_at_the_original_deadline() {
        let (mut client, _server) = pair();
        let started = Instant::now();
        assert!(wait_tcp_close(&mut client, Duration::from_millis(50)).is_err());
        assert!(started.elapsed() < WAIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_pair_accepts_both_arrival_orders_and_preserves_each_peer() {
        let held: SocketAddr = "198.19.2.1:30101".parse().unwrap();
        let release: SocketAddr = "198.19.2.1:30102".parse().unwrap();
        let started = Instant::now();
        for packets in [
            [(HELD, held), (RELEASE, release)],
            [(RELEASE, release), (HELD, held)],
        ] {
            let mut pair = AliasPair::default();
            assert!(pair
                .push(packets[0].0, packets[0].1, started)
                .unwrap()
                .is_none());
            assert_eq!(
                pair.push(
                    packets[1].0,
                    packets[1].1,
                    started + Duration::from_millis(1)
                )
                .unwrap(),
                Some([(held, HELD), (release, RELEASE)])
            );
            // The same bounded origin serves the next routing lane as well.
            assert!(pair
                .push(RELEASE, release, started + Duration::from_secs(6))
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn alias_pair_rejects_duplicate_slots_and_unknown_payloads() {
        let peer: SocketAddr = "198.19.2.1:30101".parse().unwrap();
        let started = Instant::now();
        for packet in [HELD, RELEASE] {
            let mut pair = AliasPair::default();
            assert!(pair.push(packet, peer, started).unwrap().is_none());
            assert!(pair
                .push(packet, peer, started + Duration::from_millis(1))
                .is_err());
        }
        assert!(AliasPair::default()
            .push(b"unknown", peer, started)
            .is_err());
    }

    #[test]
    fn alias_pair_enforces_the_original_five_second_window() {
        let peer: SocketAddr = "198.19.2.1:30101".parse().unwrap();
        let started = Instant::now();
        for packet in [HELD, RELEASE] {
            let other = if packet == HELD { RELEASE } else { HELD };
            let mut pair = AliasPair::default();
            pair.push(packet, peer, started).unwrap();
            assert!(pair
                .check_deadline(started + Duration::from_secs(5))
                .is_ok());
            let expired = started + Duration::from_secs(5) + Duration::from_nanos(1);
            assert!(pair.check_deadline(expired).is_err());
            assert!(pair.push(other, peer, expired).is_err());

            let mut pair = AliasPair::default();
            pair.push(packet, peer, started + Duration::from_secs(1))
                .unwrap();
            assert!(pair.push(other, peer, started).is_err());
        }
    }
}

#[cfg(test)]
mod tun_dns_fixture_tests {
    use super::*;

    fn response() -> (Vec<u8>, Vec<u8>) {
        let request = dns_query("one.tproxy.test");
        let mut response = request.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 1;
        response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 198, 18, 0, 4]);
        (request, response)
    }

    #[test]
    fn synthetic_dns_response_requires_matching_transaction_question_and_pool() {
        let (request, response) = response();
        assert_eq!(
            parse_fake_answer(&request, &response).unwrap(),
            Ipv4Addr::new(198, 18, 0, 4)
        );
        for position in [0, 2, 5, 13, response.len() - 4] {
            let mut changed = response.clone();
            changed[position] ^= 1;
            assert!(parse_fake_answer(&request, &changed).is_err());
        }
    }

    #[test]
    fn truncated_or_extra_dns_bytes_do_not_count_as_success() {
        let (request, mut response) = response();
        for length in 0..response.len() {
            assert!(parse_fake_answer(&request, &response[..length]).is_err());
        }
        response.push(0);
        assert!(parse_fake_answer(&request, &response).is_err());
    }
}
