//! Full-message plain DNS exchange over literal UDP/TCP endpoints.
//!
//! DNS wire parsing/encoding belongs to Hickory. Tokio owns sockets, absolute
//! deadlines and admission: at most 16 parent jobs per client and 16 actual
//! network attempts across all roles sharing a DnsBudget. Up to eight upstream
//! attempts per group are polled inside the parent job, without spawned child tasks.

use std::fmt;
use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use futures_util::future::maybe_done;
use hickory_resolver::proto::op::{Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RecordType};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinDecoder};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{oneshot, watch, Mutex, OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::task::JoinSet;
use tokio::time::Instant;

pub const MAX_DNS_MESSAGE_BYTES: usize = u16::MAX as usize;
const MAX_RECORDS: usize = 1024;
const MAX_ENDPOINTS: usize = 8;
const MAX_WORK: usize = 16;
const MAX_ROUTED_WORK: usize = 8;
const MAX_DISCARDS: usize = 16;
const MAX_FALLBACK_DOMAIN_KEY_BYTES: usize = 1024;
const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsProtocol {
    Udp,
    Tcp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsEndpoint {
    pub protocol: DnsProtocol,
    pub address: SocketAddr,
}

impl DnsEndpoint {
    pub fn new(address: SocketAddr, protocol: DnsProtocol) -> io::Result<Self> {
        if address.port() == 0 {
            return Err(invalid_input("DNS endpoint port is zero"));
        }
        Ok(Self { protocol, address })
    }

    /// Only literal endpoints are supported in this batch. Secure transports,
    /// URL fragments/options and DNS bootstrap names are rejected explicitly.
    pub fn parse(value: &str) -> io::Result<Self> {
        let (protocol, address) = if let Some(value) = value.strip_prefix("udp://") {
            (DnsProtocol::Udp, value)
        } else if let Some(value) = value.strip_prefix("tcp://") {
            (DnsProtocol::Tcp, value)
        } else if value.contains("://") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DNS upstream protocol is not supported",
            ));
        } else {
            (DnsProtocol::Udp, value)
        };
        let parsed = if let Ok(ip) = address.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else if let Some(ip) = address
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
        {
            SocketAddr::new(
                ip.parse::<Ipv6Addr>()
                    .map_err(|_| invalid_input("DNS endpoint must be a literal IP address"))?
                    .into(),
                53,
            )
        } else {
            address
                .parse::<SocketAddr>()
                .map_err(|_| invalid_input("DNS endpoint must be a literal IP address"))?
        };
        Self::new(parsed, protocol)
    }
}

/// Caller-owned, cancellable DNS transport operations. No additional runtime
/// or per-socket task is needed by a routed dialer.
pub type DnsFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

pub trait DnsStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DnsStream for T {}

/// A connected logical datagram channel. `recv` returns the unwrapped source
/// endpoint, which the DNS client still validates before accepting a response.
pub trait DnsDatagram: Send {
    fn send<'a>(&'a mut self, wire: &'a [u8]) -> DnsFuture<'a, usize>;
    fn recv<'a>(&'a mut self, buffer: &'a mut [u8]) -> DnsFuture<'a, (usize, SocketAddr)>;
}

/// Optional rule-aware network boundary. Errors propagate without retrying a
/// direct socket. Truncated UDP answers obtain a fresh TCP routing decision.
pub trait DnsDialer: Send + Sync {
    fn connect_tcp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsStream>>;
    fn connect_udp(&self, address: SocketAddr) -> DnsFuture<'_, Box<dyn DnsDatagram>>;
}

/// A fixed network-work cap shared by service, proxy and bootstrap roles.
/// A role's shutdown never closes this budget for other independent roles.
pub struct DnsBudget {
    network: Arc<Semaphore>,
    // Routed queries may bootstrap a domain-named proxy with this same global
    // budget. Limit them to eight, leaving capacity for bootstrap exchanges.
    routed: Arc<Semaphore>,
}
impl Default for DnsBudget {
    fn default() -> Self {
        Self::new()
    }
}
impl DnsBudget {
    pub fn new() -> Self {
        Self {
            network: Arc::new(Semaphore::new(MAX_WORK)),
            routed: Arc::new(Semaphore::new(MAX_ROUTED_WORK)),
        }
    }
    pub fn available_work(&self) -> usize {
        self.network.available_permits()
    }
}
impl fmt::Debug for DnsBudget {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("DnsBudget")
            .field("available_work", &self.available_work())
            .finish()
    }
}

/// Pure domain selection and fallible main-answer IP qualification.
/// Configuration and geodata matching remain outside the transport layer.
pub trait DnsFallbackFilter: Send + Sync {
    fn matches_domain(&self, name: &str) -> bool;
    fn rejects_main_ip(&self, ip: IpAddr) -> io::Result<bool>;
}

pub struct DnsFallback {
    pub endpoints: Vec<DnsEndpoint>,
    pub lazy: bool,
    pub filter: Arc<dyn DnsFallbackFilter>,
}

struct State {
    endpoints: Vec<DnsEndpoint>,
    fallback: Option<DnsFallback>,
    budget: Arc<DnsBudget>,
    dialer: Option<Arc<dyn DnsDialer>>,
    stop: watch::Sender<bool>,
}

pub struct DnsClient {
    state: Arc<State>,
    admission: Arc<Semaphore>,
    jobs: Mutex<JoinSet<()>>,
}
impl fmt::Debug for DnsClient {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("DnsClient")
            .field("closed", &*self.state.stop.borrow())
            .finish_non_exhaustive()
    }
}
impl DnsClient {
    pub fn new(endpoints: Vec<DnsEndpoint>, budget: Arc<DnsBudget>) -> io::Result<Self> {
        Self::configured(endpoints, None, budget, None)
    }

    pub fn with_fallback(
        main: Vec<DnsEndpoint>,
        fallback: DnsFallback,
        budget: Arc<DnsBudget>,
    ) -> io::Result<Self> {
        Self::configured(main, Some(fallback), budget, None)
    }

    /// Apply the dialer to both main and fallback attempts. Bootstrap clients
    /// must use `new`/`with_fallback` so proxy endpoint DNS stays independent.
    pub fn with_dialer(
        endpoints: Vec<DnsEndpoint>,
        fallback: Option<DnsFallback>,
        budget: Arc<DnsBudget>,
        dialer: Arc<dyn DnsDialer>,
    ) -> io::Result<Self> {
        Self::configured(endpoints, fallback, budget, Some(dialer))
    }

    fn configured(
        endpoints: Vec<DnsEndpoint>,
        fallback: Option<DnsFallback>,
        budget: Arc<DnsBudget>,
        dialer: Option<Arc<dyn DnsDialer>>,
    ) -> io::Result<Self> {
        for group in
            std::iter::once(&endpoints).chain(fallback.iter().map(|value| &value.endpoints))
        {
            if group.is_empty()
                || group.len() > MAX_ENDPOINTS
                || group.iter().any(|endpoint| endpoint.address.port() == 0)
            {
                return Err(invalid_input(
                    "DNS endpoint configuration exceeds its bounds",
                ));
            }
        }
        let (stop, _) = watch::channel(false);
        Ok(Self {
            state: Arc::new(State {
                endpoints,
                fallback,
                budget,
                dialer,
                stop,
            }),
            admission: Arc::new(Semaphore::new(MAX_WORK)),
            jobs: Mutex::new(JoinSet::new()),
        })
    }

    /// Admit without an unbounded queue. Cancellation of this caller does not
    /// release its job/attempt permits; the owned job finishes or times out.
    pub async fn exchange(&self, request: Message) -> io::Result<Message> {
        if self.admission.is_closed() {
            return Err(closed());
        }
        validate_request(&request)?;
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(admission_error)?;
        let deadline = Instant::now() + DEADLINE;
        let (sender, receiver) = oneshot::channel();
        {
            let mut jobs = self.jobs.lock().await;
            while jobs.try_join_next().is_some() {}
            if self.admission.is_closed() {
                return Err(closed());
            }
            let state = self.state.clone();
            jobs.spawn(async move {
                let _permit = permit;
                let result = exchange_owned(state, request, deadline).await;
                let _ = sender.send(result);
            });
        }
        receiver.await.map_err(|_| closed())?
    }

    /// Bridge for AddressResolver's already-owned, separately bounded CPU job.
    /// No extra job is spawned, and only actual socket attempts take the shared
    /// network permit. Cancelling that address job drops sockets immediately.
    pub(crate) async fn exchange_in_current_task(&self, request: Message) -> io::Result<Message> {
        validate_request(&request)?;
        exchange_owned(self.state.clone(), request, Instant::now() + DEADLINE).await
    }

    pub async fn shutdown(&self) {
        self.admission.close();
        self.state.stop.send_replace(true);
        self.jobs.lock().await.shutdown().await;
    }
}
impl Drop for DnsClient {
    fn drop(&mut self) {
        self.admission.close();
        self.state.stop.send_replace(true);
        // JoinSet drops/aborts jobs; none of them retains an Arc<DnsClient>.
    }
}

async fn exchange_owned(
    state: Arc<State>,
    request: Message,
    deadline: Instant,
) -> io::Result<Message> {
    let mut stop = state.stop.subscribe();
    if *stop.borrow() {
        return Err(closed());
    }
    let exchanges = async {
        let fallback = state.fallback.as_ref().filter(|_| is_ip_request(&request));
        let Some(fallback) = fallback else {
            return exchange_group(
                admit(&state.endpoints, &state.budget, state.dialer.is_some()),
                &request,
                state.dialer.as_deref(),
            )
            .await;
        };
        let domain = fallback_domain(request.queries[0].name())?;
        if !domain.is_empty() && fallback.filter.matches_domain(&domain) {
            return exchange_group(
                admit(&fallback.endpoints, &state.budget, state.dialer.is_some()),
                &request,
                state.dialer.as_deref(),
            )
            .await;
        }
        if fallback.lazy {
            if let Ok(message) = exchange_group(
                admit(&state.endpoints, &state.budget, state.dialer.is_some()),
                &request,
                state.dialer.as_deref(),
            )
            .await
            {
                if qualified_main(&message, fallback.filter.as_ref())? {
                    return Ok(message);
                }
            }
            return exchange_group(
                admit(&fallback.endpoints, &state.budget, state.dialer.is_some()),
                &request,
                state.dialer.as_deref(),
            )
            .await;
        }
        // Alternate admission so another role leaving only part of the budget
        // cannot let one group consume every available attempt before the other.
        let mut main = Vec::with_capacity(state.endpoints.len());
        let mut backup = Vec::with_capacity(fallback.endpoints.len());
        for index in 0..state.endpoints.len().max(fallback.endpoints.len()) {
            for (endpoints, admitted) in [
                (&state.endpoints, &mut main),
                (&fallback.endpoints, &mut backup),
            ] {
                if let Some(endpoint) = endpoints.get(index) {
                    if let Some(attempt) =
                        admit_one(*endpoint, &state.budget, state.dialer.is_some())
                    {
                        admitted.push(attempt);
                    }
                }
            }
        }
        let main = maybe_done(exchange_group(main, &request, state.dialer.as_deref()));
        let backup = maybe_done(exchange_group(backup, &request, state.dialer.as_deref()));
        tokio::pin!(main, backup);
        let mut main_checked = false;
        poll_fn(|cx| {
            if !main_checked {
                let _ = main.as_mut().poll(cx);
            }
            // Poll both admitted groups before inspecting a ready main result.
            // A ready backup is retained, but never answers ahead of main.
            let _ = backup.as_mut().poll(cx);
            if !main_checked {
                if let Some(result) = main.as_mut().take_output() {
                    main_checked = true;
                    if let Ok(message) = result {
                        match qualified_main(&message, fallback.filter.as_ref()) {
                            Ok(true) => return Poll::Ready(Ok(message)),
                            Ok(false) => {}
                            Err(error) => return Poll::Ready(Err(error)),
                        }
                    }
                }
            }
            if main_checked {
                if let Some(result) = backup.as_mut().take_output() {
                    return Poll::Ready(result);
                }
            }
            Poll::Pending
        })
        .await
    };
    tokio::select! {
        biased;
        _ = stop.changed() => Err(closed()),
        result = tokio::time::timeout_at(deadline, exchanges) => result.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "DNS query deadline exceeded"))),
    }
}

struct AdmittedAttempt {
    endpoint: DnsEndpoint,
    permit: OwnedSemaphorePermit,
    routed_permit: Option<OwnedSemaphorePermit>,
}

fn admit_one(endpoint: DnsEndpoint, budget: &DnsBudget, routed: bool) -> Option<AdmittedAttempt> {
    let routed_permit = if routed {
        Some(budget.routed.clone().try_acquire_owned().ok()?)
    } else {
        None
    };
    let permit = budget.network.clone().try_acquire_owned().ok()?;
    Some(AdmittedAttempt {
        endpoint,
        permit,
        routed_permit,
    })
}

fn admit(endpoints: &[DnsEndpoint], budget: &DnsBudget, routed: bool) -> Vec<AdmittedAttempt> {
    let mut admitted = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let Some(attempt) = admit_one(*endpoint, budget, routed) else {
            break;
        };
        admitted.push(attempt);
    }
    admitted
}

async fn exchange_group(
    admitted: Vec<AdmittedAttempt>,
    request: &Message,
    dialer: Option<&dyn DnsDialer>,
) -> io::Result<Message> {
    if admitted.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "DNS network work budget exhausted",
        ));
    }
    let mut attempts: Vec<_> = admitted
        .into_iter()
        .map(|attempt| {
            let request = request.clone();
            Some(Box::pin(async move {
                let _permit = attempt.permit;
                let _routed_permit = attempt.routed_permit;
                exchange_one(attempt.endpoint, request, dialer).await
            }))
        })
        .collect();
    let mut last_error = None;
    poll_fn(|cx| {
        let mut winner = None;
        for attempt in &mut attempts {
            let Some(future) = attempt else {
                continue;
            };
            let Poll::Ready(response) = future.as_mut().poll(cx) else {
                continue;
            };
            *attempt = None;
            match response {
                // Go batchExchange skips these failures; NXDOMAIN and NODATA
                // remain ordinary winning packets within either group.
                Ok(message)
                    if !matches!(
                        message.response_code,
                        ResponseCode::ServFail | ResponseCode::Refused
                    ) =>
                {
                    if winner.is_none() {
                        winner = Some(message);
                    }
                }
                Ok(_) => {
                    last_error = Some(io::Error::other("DNS upstream returned a failure response"));
                }
                Err(error) => last_error = Some(error),
            }
        }
        // Every admitted attempt has been polled before a winner can return.
        if let Some(message) = winner {
            return Poll::Ready(Ok(message));
        }
        if attempts.iter().all(Option::is_none) {
            return Poll::Ready(Err(last_error
                .take()
                .unwrap_or_else(|| io::Error::other("DNS upstream query failed"))));
        }
        Poll::Pending
    })
    .await
}

fn is_ip_request(request: &Message) -> bool {
    let question = &request.queries[0];
    question.query_class() == DNSClass::IN
        && matches!(
            question.query_type(),
            RecordType::A | RecordType::AAAA | RecordType::CNAME
        )
}

fn fallback_domain(name: &Name) -> io::Result<String> {
    let mut key = String::new();
    for label in name.iter() {
        for &byte in label {
            match byte {
                b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\' => {
                    key.push('\\');
                    key.push(char::from(byte));
                }
                0x20..=0x7e => key.push(char::from(byte)),
                _ => {
                    key.push('\\');
                    key.push(char::from(b'0' + byte / 100));
                    key.push(char::from(b'0' + byte / 10 % 10));
                    key.push(char::from(b'0' + byte % 10));
                }
            }
            if key.len() > MAX_FALLBACK_DOMAIN_KEY_BYTES {
                return Err(invalid_input("DNS fallback domain key exceeds its bounds"));
            }
        }
        key.push('.');
    }
    // Deliberately reproduce Go's miekg presentation and msgToDomain TrimRight,
    // including a literal last-label dot leaving a trailing escape backslash.
    // This is only a matcher key; the original wire Message is unchanged.
    key.truncate(key.trim_end_matches('.').len());
    Ok(key)
}

fn qualified_main(message: &Message, filter: &dyn DnsFallbackFilter) -> io::Result<bool> {
    let mut has_ip = false;
    for answer in &message.answers {
        if let Some(ip) = answer.data.ip_addr() {
            has_ip = true;
            if filter
                .rejects_main_ip(ip.to_canonical())
                .map_err(|error| io::Error::new(error.kind(), "DNS fallback filter failed"))?
            {
                return Ok(false);
            }
        }
    }
    Ok(has_ip)
}

async fn exchange_one(
    endpoint: DnsEndpoint,
    mut request: Message,
    dialer: Option<&dyn DnsDialer>,
) -> io::Result<Message> {
    let original_id = request.id;
    let mut id = [0; 2];
    getrandom::fill(&mut id).map_err(|_| io::Error::other("cannot generate DNS query identity"))?;
    request.metadata.id = u16::from_be_bytes(id);
    let wire = encode_request(&request)?;
    let mut discarded = 0;
    let mut response = match endpoint.protocol {
        DnsProtocol::Tcp => {
            exchange_tcp(endpoint.address, &request, &wire, &mut discarded, dialer).await?
        }
        DnsProtocol::Udp => {
            match exchange_udp(endpoint.address, &request, &wire, &mut discarded, dialer).await? {
                UdpResponse::Complete(message) => message,
                UdpResponse::Truncated => {
                    exchange_tcp(endpoint.address, &request, &wire, &mut discarded, dialer).await?
                }
            }
        }
    };
    response.metadata.id = original_id;
    Ok(response)
}

enum UdpResponse {
    Complete(Message),
    Truncated,
}
async fn exchange_udp(
    address: SocketAddr,
    request: &Message,
    wire: &[u8],
    discarded: &mut usize,
    dialer: Option<&dyn DnsDialer>,
) -> io::Result<UdpResponse> {
    let bind = if address.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let mut routed = match dialer {
        Some(dialer) => Some(dialer.connect_udp(address).await.map_err(network_error)?),
        None => None,
    };
    let native = if routed.is_none() {
        Some(
            UdpSocket::bind(SocketAddr::new(bind, 0))
                .await
                .map_err(network_error)?,
        )
    } else {
        None
    };
    let sent = match routed.as_mut() {
        Some(socket) => socket.send(wire).await,
        None => {
            native
                .as_ref()
                .expect("native DNS socket")
                .send_to(wire, address)
                .await
        }
    }
    .map_err(network_error)?;
    if sent != wire.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "DNS datagram was not sent completely",
        ));
    }
    let mut bytes = vec![0; MAX_DNS_MESSAGE_BYTES + 1];
    while *discarded < MAX_DISCARDS {
        let (size, source) = match routed.as_mut() {
            Some(socket) => socket.recv(&mut bytes).await,
            None => {
                native
                    .as_ref()
                    .expect("native DNS socket")
                    .recv_from(&mut bytes)
                    .await
            }
        }
        .map_err(network_error)?;
        if size > bytes.len() {
            *discarded += 1;
            continue;
        }
        if source.ip().to_canonical() != address.ip().to_canonical()
            || source.port() != address.port()
        {
            *discarded += 1;
            continue;
        }
        let Ok(header) = response_header(&bytes[..size], request) else {
            *discarded += 1;
            continue;
        };
        if header.truncation {
            // A TC response may end inside an RR. Validate the complete echoed
            // question without requiring the truncated RR section to decode.
            let mut decoder = BinDecoder::new(&bytes[..size]);
            if Header::read(&mut decoder).is_ok()
                && Query::read(&mut decoder).is_ok_and(|query| query == request.queries[0])
            {
                return Ok(UdpResponse::Truncated);
            }
            *discarded += 1;
            continue;
        }
        if let Ok(message) = decode_message(&bytes[..size]) {
            if message.queries == request.queries {
                return Ok(UdpResponse::Complete(message));
            }
        }
        *discarded += 1;
    }
    Err(invalid_data("DNS invalid response budget exhausted"))
}

async fn exchange_tcp(
    address: SocketAddr,
    request: &Message,
    wire: &[u8],
    discarded: &mut usize,
    dialer: Option<&dyn DnsDialer>,
) -> io::Result<Message> {
    let mut socket: Box<dyn DnsStream> = match dialer {
        Some(dialer) => dialer.connect_tcp(address).await.map_err(network_error)?,
        None => Box::new(TcpStream::connect(address).await.map_err(network_error)?),
    };
    socket
        .write_all(&(wire.len() as u16).to_be_bytes())
        .await
        .map_err(network_error)?;
    socket.write_all(wire).await.map_err(network_error)?;
    socket.flush().await.map_err(network_error)?;
    let mut bytes = vec![0; MAX_DNS_MESSAGE_BYTES];
    while *discarded < MAX_DISCARDS {
        let size = socket.read_u16().await.map_err(network_error)? as usize;
        // The buffer is fixed independently of this untrusted length prefix.
        socket
            .read_exact(&mut bytes[..size])
            .await
            .map_err(network_error)?;
        if response_header(&bytes[..size], request).is_err() {
            *discarded += 1;
            continue;
        }
        if let Ok(message) = decode_message(&bytes[..size]) {
            if message.queries == request.queries {
                return Ok(message);
            }
        }
        *discarded += 1;
    }
    Err(invalid_data("DNS invalid response budget exhausted"))
}

fn validate_request(request: &Message) -> io::Result<()> {
    if request.message_type != MessageType::Query
        || request.op_code != OpCode::Query
        || request.queries.len() != 1
        || request
            .answers
            .len()
            .saturating_add(request.authorities.len())
            .saturating_add(request.additionals.len())
            .saturating_add(usize::from(request.edns.is_some()))
            .saturating_add(usize::from(request.signature.is_some()))
            > MAX_RECORDS
    {
        return Err(invalid_input(
            "DNS requires one standard question within its record budget",
        ));
    }
    Ok(())
}
fn encode_request(request: &Message) -> io::Result<Vec<u8>> {
    let bytes = request
        .to_vec()
        .map_err(|_| invalid_input("DNS query exceeds its wire budget"))?;
    if bytes.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(invalid_input("DNS query exceeds its wire budget"));
    }
    Ok(bytes)
}
fn checked_header(bytes: &[u8]) -> io::Result<Header> {
    if bytes.len() < 12 || bytes.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(invalid_data("DNS packet exceeds its bounds"));
    }
    let header = Header::read(&mut BinDecoder::new(bytes))
        .map_err(|_| invalid_data("invalid DNS header"))?;
    let records = usize::from(header.counts.answers)
        + usize::from(header.counts.authorities)
        + usize::from(header.counts.additionals);
    if header.counts.queries != 1 || records > MAX_RECORDS {
        return Err(invalid_data("DNS header exceeds its record budget"));
    }
    Ok(header)
}
fn response_header(bytes: &[u8], request: &Message) -> io::Result<Header> {
    let header = checked_header(bytes)?;
    if header.id != request.id
        || header.message_type != MessageType::Response
        || header.op_code != request.op_code
    {
        return Err(invalid_data("DNS response does not match its request"));
    }
    Ok(header)
}
/// Preflight header counts before Hickory allocates/deserializes sections.
/// Shared by service ingress and this upstream client; all wire parsing stays
/// in Hickory, including compressed names and EDNS options.
pub fn decode_message(bytes: &[u8]) -> io::Result<Message> {
    checked_header(bytes)?;
    Message::from_vec(bytes).map_err(|_| invalid_data("invalid DNS message"))
}
fn admission_error(error: TryAcquireError) -> io::Error {
    match error {
        TryAcquireError::Closed => closed(),
        TryAcquireError::NoPermits => {
            io::Error::new(io::ErrorKind::WouldBlock, "DNS query work budget exhausted")
        }
    }
}
fn network_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), "DNS upstream transport failed")
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "DNS client is shut down")
}
fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "dns_exchange_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "dns_fallback_tests.rs"]
mod fallback_tests;

#[cfg(test)]
#[path = "dns_dialer_tests.rs"]
mod dialer_tests;
