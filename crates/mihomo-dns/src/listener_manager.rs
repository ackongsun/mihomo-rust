//! A single DNS listener owner whose retired queries keep their original socket.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::{Id, JoinError, JoinSet};

use crate::wire::{prepare_udp, serve_tcp_with_source_until};
use crate::DnsRuntimeSource;

const WIRE_LIMIT: usize = 65535;
const TASK_LIMIT: usize = 32 + 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct Binding {
    identity: Arc<()>,
    address: SocketAddr,
    udp: Arc<UdpSocket>,
    tcp: Arc<TcpListener>,
    retired: watch::Sender<bool>,
}
impl Binding {
    async fn bind(address: SocketAddr) -> io::Result<Self> {
        let udp = UdpSocket::bind(address).await?;
        let address = udp.local_addr()?;
        let tcp = TcpListener::bind(address).await?;
        let (retired, _) = watch::channel(false);
        Ok(Self {
            identity: Arc::new(()),
            address,
            udp: Arc::new(udp),
            tcp: Arc::new(tcp),
            retired,
        })
    }
}
struct Current {
    binding: Option<Binding>,
    revision: u64,
    closed: bool,
}
struct Shared(Mutex<Current>);

/// Admission for one prepared listener transaction. Cloning does not add tasks.
#[derive(Clone)]
pub struct DnsListenerControl {
    shared: Arc<Shared>,
    updates: mpsc::Sender<Update>,
}
/// Both protocols are prepared before publication; dropping this leaves the
/// current plan unchanged and releases any privately bound sockets.
pub struct PreparedDnsListeners {
    owner: Weak<Shared>,
    revision: u64,
    binding: Option<Binding>,
}
struct Update {
    prepared: PreparedDnsListeners,
    response: oneshot::Sender<io::Result<()>>,
}
struct PendingAck {
    retired: Arc<()>,
    response: oneshot::Sender<io::Result<()>>,
}
/// Observation only: dropping the receipt never cancels an admitted update.
pub struct DnsListenerReceipt(oneshot::Receiver<io::Result<()>>);
impl Future for DnsListenerReceipt {
    type Output = io::Result<()>;
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0)
            .poll(context)
            .map(|result| result.unwrap_or_else(|_| Err(stopped())))
    }
}

impl DnsListenerControl {
    pub fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.with_current(|binding| Ok(binding.map(|binding| binding.address)))
    }
    pub fn tcp_listener_addresses(&self) -> io::Result<Vec<SocketAddr>> {
        self.with_current(|binding| match binding {
            Some(binding) => mihomo_transport::transparent::tcp_listener_addresses(&binding.tcp),
            None => Ok(Vec::new()),
        })
    }
    pub fn udp_listener_addresses(&self) -> io::Result<Vec<SocketAddr>> {
        self.with_current(|binding| match binding {
            Some(binding) => mihomo_transport::transparent::udp_listener_addresses(&binding.udp),
            None => Ok(Vec::new()),
        })
    }
    fn with_current<T>(
        &self,
        read: impl FnOnce(Option<&Binding>) -> io::Result<T>,
    ) -> io::Result<T> {
        let current = self
            .shared
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if current.closed {
            return Err(stopped());
        }
        read(current.binding.as_ref())
    }
    pub async fn prepare(&self, address: Option<SocketAddr>) -> io::Result<PreparedDnsListeners> {
        let (previous, revision) = {
            let current = self
                .shared
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if current.closed || self.updates.is_closed() {
                return Err(stopped());
            }
            (current.binding.clone(), current.revision)
        };
        let binding = match address {
            None => None,
            Some(address) => match previous.filter(|binding| binding.address == address) {
                Some(binding) => Some(binding),
                None => Some(Binding::bind(address).await?),
            },
        };
        Ok(PreparedDnsListeners {
            owner: Arc::downgrade(&self.shared),
            revision,
            binding,
        })
    }
    pub fn install(&self, prepared: PreparedDnsListeners) -> io::Result<DnsListenerReceipt> {
        if !prepared.owner.ptr_eq(&Arc::downgrade(&self.shared)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS listener preparation belongs to another manager",
            ));
        }
        {
            let current = self
                .shared
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            validate(&current, &prepared)?;
        }
        let (response, receipt) = oneshot::channel();
        self.updates
            .try_send(Update { prepared, response })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "DNS listener installation is busy",
                ),
                mpsc::error::TrySendError::Closed(_) => stopped(),
            })?;
        Ok(DnsListenerReceipt(receipt))
    }
}

/// One receive/accept loop and one bounded task set across all listener plans.
/// Shared work/client semaphores remain owned by the caller on shutdown.
pub struct DnsListenerManager<S> {
    shared: Arc<Shared>,
    binding: Option<Binding>,
    updates: mpsc::Receiver<Update>,
    source: S,
    work: Arc<Semaphore>,
    clients: Arc<Semaphore>,
}
impl<S: DnsRuntimeSource> DnsListenerManager<S> {
    pub async fn bind(
        address: Option<SocketAddr>,
        source: S,
        work: Arc<Semaphore>,
        clients: Arc<Semaphore>,
    ) -> io::Result<(DnsListenerControl, Self)> {
        let binding = match address {
            Some(address) => Some(Binding::bind(address).await?),
            None => None,
        };
        let shared = Arc::new(Shared(Mutex::new(Current {
            binding: binding.clone(),
            revision: 0,
            closed: false,
        })));
        let (updates, receiver) = mpsc::channel(1);
        Ok((
            DnsListenerControl {
                shared: shared.clone(),
                updates,
            },
            Self {
                shared,
                binding,
                updates: receiver,
                source,
                work,
                clients,
            },
        ))
    }
    pub async fn serve(mut self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        enum Event {
            Stop,
            Drained,
            Update(Option<Update>),
            Completed(Option<Result<(Id, ()), JoinError>>),
            Inbound(io::Result<Inbound>),
        }
        let mut tasks = JoinSet::new();
        let mut owners = Vec::<(Id, Arc<()>)>::with_capacity(TASK_LIMIT);
        let mut pending: Option<PendingAck> = None;
        let mut buffer = vec![0; WIRE_LIMIT];
        let mut updates_open = true;
        tokio::pin!(shutdown);
        let result = 'serving: loop {
            while let Some(completed) = tasks.try_join_next_with_id() {
                if let Err(error) = reap(completed, &mut owners) {
                    break 'serving Err(error);
                }
            }
            let drained = pending.as_ref().is_some_and(|ack| {
                !owners
                    .iter()
                    .any(|(_, identity)| Arc::ptr_eq(identity, &ack.retired))
            });
            let event = tokio::select! {
                biased;
                _ = &mut shutdown => Event::Stop,
                _ = std::future::ready(()), if drained => Event::Drained,
                update = self.updates.recv(), if updates_open => Event::Update(update),
                completed = tasks.join_next_with_id(), if !tasks.is_empty() => Event::Completed(completed),
                inbound = inbound(self.binding.as_ref(), &mut buffer) => Event::Inbound(inbound),
            };
            match event {
                Event::Stop => break Ok(()),
                Event::Drained => {
                    let ack = pending
                        .take()
                        .expect("drained installation acknowledgement");
                    let _ = ack.response.send(Ok(()));
                }
                Event::Completed(Some(completed)) => {
                    if let Err(error) = reap(completed, &mut owners) {
                        break Err(error);
                    }
                }
                Event::Completed(None) => {}
                Event::Update(None) => updates_open = false,
                Event::Update(Some(update)) => {
                    if pending.is_some() {
                        let _ = update.response.send(Err(busy()));
                        continue;
                    }
                    match self.apply(update.prepared) {
                        Ok(Some(retired)) => {
                            pending = Some(PendingAck {
                                retired,
                                response: update.response,
                            })
                        }
                        Ok(None) => {
                            let _ = update.response.send(Ok(()));
                        }
                        Err(error) => {
                            let _ = update.response.send(Err(error));
                        }
                    }
                }
                Event::Inbound(Err(error)) => break Err(error),
                Event::Inbound(Ok(Inbound::Udp(length, peer))) => {
                    if tasks.len() >= TASK_LIMIT {
                        continue;
                    }
                    let Ok(permit) = self.work.clone().try_acquire_owned() else {
                        continue;
                    };
                    let prepared = match prepare_udp(&buffer[..length]) {
                        Ok(prepared) => prepared,
                        Err(_) => continue,
                    };
                    let lease = if prepared.needs_runtime() {
                        match self.source.pin() {
                            Ok(lease) => Some(lease),
                            Err(_) => continue,
                        }
                    } else {
                        None
                    };
                    let binding = self.binding.as_ref().expect("received on active binding");
                    let socket = binding.udp.clone();
                    let identity = binding.identity.clone();
                    let task = tasks.spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(REQUEST_TIMEOUT, async move {
                            if let Ok(Some(bytes)) = prepared
                                .answer_with_runtime(lease.as_ref().map(AsRef::as_ref))
                                .await
                            {
                                let _ = socket.send_to(&bytes, peer).await;
                            }
                            drop(lease);
                        })
                        .await;
                    });
                    owners.push((task.id(), identity));
                }
                Event::Inbound(Ok(Inbound::Tcp(socket))) => {
                    if tasks.len() >= TASK_LIMIT {
                        continue;
                    }
                    let Ok(permit) = self.clients.clone().try_acquire_owned() else {
                        continue;
                    };
                    let source = self.source.clone();
                    let work = self.work.clone();
                    let binding = self.binding.as_ref().expect("accepted on active binding");
                    let retired = binding.retired.subscribe();
                    let identity = binding.identity.clone();
                    let task = tasks.spawn(async move {
                        let _permit = permit;
                        let _ = serve_tcp_with_source_until(socket, source, work, retired).await;
                    });
                    owners.push((task.id(), identity));
                }
            }
        };
        self.updates.close();
        self.close();
        if let Some(ack) = pending.take() {
            let _ = ack.response.send(Err(stopped()));
        }
        while let Ok(update) = self.updates.try_recv() {
            let _ = update.response.send(Err(stopped()));
        }
        tasks.shutdown().await;
        result
    }
    fn apply(&mut self, prepared: PreparedDnsListeners) -> io::Result<Option<Arc<()>>> {
        let mut current = self
            .shared
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        validate(&current, &prepared)?;
        let mut retired = None;
        if let Some(previous) = self.binding.as_ref() {
            if !prepared
                .binding
                .as_ref()
                .is_some_and(|next| Arc::ptr_eq(&previous.tcp, &next.tcp))
            {
                previous.retired.send_replace(true);
                retired = Some(previous.identity.clone());
            }
        }
        self.binding = prepared.binding;
        current.binding = self.binding.clone();
        current.revision = current.revision.wrapping_add(1);
        Ok(retired)
    }
}
impl<S> DnsListenerManager<S> {
    fn close(&mut self) {
        let mut current = self
            .shared
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        current.closed = true;
        if let Some(binding) = self.binding.as_ref() {
            binding.retired.send_replace(true);
        }
        current.binding = None;
        self.binding = None;
    }
}
impl<S> Drop for DnsListenerManager<S> {
    fn drop(&mut self) {
        self.close();
    }
}
enum Inbound {
    Udp(usize, SocketAddr),
    Tcp(TcpStream),
}
async fn inbound(binding: Option<&Binding>, buffer: &mut [u8]) -> io::Result<Inbound> {
    let Some(binding) = binding else {
        return std::future::pending().await;
    };
    // Keep stop/update priority outside; fair protocol polling avoids UDP flood
    // starving TCP accepts (or a TCP flood starving UDP queries).
    tokio::select! {
        packet = binding.udp.recv_from(buffer) => packet.map(|(length, peer)| Inbound::Udp(length, peer)),
        connection = binding.tcp.accept() => connection.map(|(socket, _)| Inbound::Tcp(socket)),
    }
}
fn validate(current: &Current, prepared: &PreparedDnsListeners) -> io::Result<()> {
    if current.closed {
        return Err(stopped());
    }
    if current.revision != prepared.revision {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "DNS listener bindings changed during preparation",
        ));
    }
    Ok(())
}
fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "DNS listener manager stopped")
}
fn task_failed() -> io::Error {
    io::Error::other("DNS request task failed")
}
fn busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "DNS listener installation is busy",
    )
}
fn reap(completed: Result<(Id, ()), JoinError>, owners: &mut Vec<(Id, Arc<()>)>) -> io::Result<()> {
    match completed {
        Ok((id, ())) => {
            owners.retain(|(owner, _)| *owner != id);
            Ok(())
        }
        Err(error) => {
            owners.retain(|(owner, _)| *owner != error.id());
            Err(task_failed())
        }
    }
}

#[cfg(test)]
#[path = "listener_manager_tests.rs"]
mod tests;
