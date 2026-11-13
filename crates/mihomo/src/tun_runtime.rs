//! TUN packet driver and bounded adapters into the existing TCP/UDP data plane.
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mihomo_budget::Budget;
use mihomo_config::{Config, TunDnsHijack};
use mihomo_dns::DnsRuntimeSource;
use mihomo_tun::{Stack, StackOptions, TcpListener, UdpReceiver, UdpSender};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::generation_source::SnapshotSource;
use crate::tun_device::TunDevice;
use crate::udp_flow::{FlowTable, ReplySink};

const MAX_TCP_JOBS: usize = 256;
const MAX_DNS_JOBS: usize = 32;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

type StackParts = (Stack, TcpListener, UdpReceiver, UdpSender);

struct InboundContext {
    snapshot: SnapshotSource,
    targets: Arc<[TunDnsHijack]>,
    dns_work: Arc<Semaphore>,
    dns_clients: Arc<Semaphore>,
}
impl InboundContext {
    fn hijacks(&self, destination: SocketAddr) -> bool {
        self.targets
            .iter()
            .any(|target| target.matches(destination))
    }
}

pub(crate) struct TunRuntime {
    device: TunDevice,
    name: String,
    parts: StackParts,
    context: Arc<InboundContext>,
    udp_budget: Arc<Budget>,
}

impl TunRuntime {
    /// Construct the down interface and stack. Activation belongs to the final
    /// successful startup step after every required listener has been bound.
    pub(crate) fn bind(
        config: &Config,
        snapshot: impl Into<SnapshotSource>,
        tcp_budget: Arc<Budget>,
        udp_budget: Arc<Budget>,
        dns_work: Arc<Semaphore>,
        dns_clients: Arc<Semaphore>,
    ) -> io::Result<Self> {
        let addresses = config
            .tun
            .resolved_addresses(&config.dns, config.general.ipv6)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN addresses"))?;
        let targets = config
            .tun
            .resolved_dns_hijack(&config.dns, config.general.ipv6)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN DNS targets"))?;
        let snapshot = snapshot.into();
        snapshot.pin()?.dns_runtime()?;
        let parts = mihomo_tun::stack(
            StackOptions {
                addresses: addresses.clone(),
                mtu: usize::from(config.tun.mtu),
            },
            tcp_budget,
        )?;
        let device = TunDevice::create(&config.tun.device, &addresses, config.tun.mtu)?;
        Ok(Self {
            device,
            name: config.tun.device.clone(),
            parts,
            context: Arc::new(InboundContext {
                snapshot,
                targets: targets.into(),
                dns_work,
                dns_clients,
            }),
            udp_budget,
        })
    }

    pub(crate) fn activate(&self) -> io::Result<()> {
        self.device.activate()
    }

    pub(crate) fn device_name(&self) -> &str {
        &self.name
    }

    pub(crate) async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        serve_parts(
            self.parts,
            self.device,
            self.context,
            self.udp_budget,
            shutdown,
        )
        .await
    }
}

async fn stopped(mut receiver: watch::Receiver<bool>) {
    if !*receiver.borrow() {
        let _ = receiver.changed().await;
    }
}

async fn serve_parts(
    (stack, tcp, udp, sender): StackParts,
    device: impl mihomo_tun::PacketIo + 'static,
    context: Arc<InboundContext>,
    udp_budget: Arc<Budget>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let (stop, receiver) = watch::channel(false);
    let mut tasks = JoinSet::new();
    tasks.spawn(stack.run(device, stopped(receiver.clone())));
    tasks.spawn(serve_tcp(tcp, context.clone(), receiver.clone()));
    tasks.spawn(serve_udp(udp, sender, context, udp_budget, receiver));
    tokio::pin!(shutdown);
    let mut result = tokio::select! {
        biased;
        _ = &mut shutdown => Ok(()),
        completed = tasks.join_next() => match completed {
            Some(Ok(Err(error))) => Err(error),
            Some(Ok(Ok(()))) | None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN subsystem stopped")),
            Some(Err(_)) => Err(io::Error::other("TUN subsystem task failed")),
        },
    };
    let _ = stop.send(true);
    // Every subsystem selects its stop signal around pending network work and
    // joins its owned connection/flow jobs before finishing.
    while let Some(completed) = tasks.join_next().await {
        if result.is_ok() {
            result = match completed {
                Ok(result) => result,
                Err(_) => Err(io::Error::other(
                    "TUN subsystem task failed during shutdown",
                )),
            };
        }
    }
    result
}

async fn serve_tcp(
    mut listener: TcpListener,
    context: Arc<InboundContext>,
    receiver: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut jobs = JoinSet::new();
    let shutdown = stopped(receiver);
    tokio::pin!(shutdown);
    let result = loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break Ok(()),
            completed = jobs.join_next(), if !jobs.is_empty() => {
                if matches!(completed, Some(Err(_))) {
                    break Err(io::Error::other("TUN TCP handler task failed"));
                }
            }
            accepted = listener.accept() => {
                let connection = match accepted { Ok(connection) => connection, Err(error) => break Err(error) };
                // Stack permits follow the TCB lifetime. Keep a separate task
                // cap so a retired/reset TCB cannot leave unbounded handlers.
                if jobs.len() >= MAX_TCP_JOBS { continue; }
                let aborted = connection.stream.aborted();
                let context = context.clone();
                jobs.spawn(async move {
                    let _ = serve_connection(connection.stream, connection.source, connection.destination, context, aborted).await;
                });
            }
        }
    };
    jobs.shutdown().await;
    result
}

async fn serve_connection<S>(
    socket: S,
    source: SocketAddr,
    destination: SocketAddr,
    context: Arc<InboundContext>,
    aborted: impl Future<Output = ()>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let serve = async {
        if context.hijacks(destination) {
            let Ok(_permit) = context.dns_clients.clone().try_acquire_owned() else {
                return Ok(());
            };
            mihomo_dns::wire::serve_tcp_with_source(
                socket,
                context.snapshot.clone(),
                context.dns_work.clone(),
            )
            .await
        } else {
            crate::transparent_tcp::serve_stream(
                socket,
                source,
                destination,
                None,
                context.snapshot.pin()?,
            )
            .await
        }
    };
    tokio::select! {
        biased;
        _ = aborted => Ok(()),
        result = serve => result,
    }
}

struct TunUdpSink(UdpSender);
impl ReplySink for TunUdpSink {
    async fn send(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        self.0.send(source, destination, payload).await
    }
}

fn spawn_dns<P, S>(
    source: SocketAddr,
    destination: SocketAddr,
    payload: P,
    mut sink: S,
    context: Arc<InboundContext>,
    jobs: &mut JoinSet<()>,
) where
    P: AsRef<[u8]>,
    S: ReplySink + Send + 'static,
{
    if jobs.len() >= MAX_DNS_JOBS {
        return;
    }
    let Ok(permit) = context.dns_work.clone().try_acquire_owned() else {
        return;
    };
    let prepared = mihomo_dns::wire::prepare_udp(payload.as_ref());
    // The stack has two ingress slabs. Retain only the decoded DNS message
    // across resolution, so DNS cannot hold both slabs and starve ordinary UDP.
    drop(payload);
    let Ok(prepared) = prepared else {
        return;
    };
    let lease = if prepared.needs_runtime() {
        match DnsRuntimeSource::pin(&context.snapshot) {
            Ok(lease) => Some(lease),
            Err(_) => return,
        }
    } else {
        None
    };
    jobs.spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(DNS_TIMEOUT, async {
            let response = prepared
                .answer_with_runtime(lease.as_ref().map(AsRef::as_ref))
                .await;
            if let Ok(Some(bytes)) = response {
                let _ = sink.send(destination, source, &bytes).await;
            }
        })
        .await;
        drop(lease);
    });
}

async fn serve_udp(
    mut receiver: UdpReceiver,
    sender: UdpSender,
    context: Arc<InboundContext>,
    budget: Arc<Budget>,
    stopped_receiver: watch::Receiver<bool>,
) -> io::Result<()> {
    let reply_sender = sender.clone();
    let mut table = FlowTable::new(context.snapshot.clone(), budget, None, move |_| {
        Ok(TunUdpSink(reply_sender.clone()))
    });
    let mut dns_jobs = JoinSet::new();
    let shutdown = stopped(stopped_receiver);
    tokio::pin!(shutdown);
    let result = loop {
        if let Err(error) = table.reap() {
            break Err(error);
        }
        tokio::select! {
            biased;
            _ = &mut shutdown => break Ok(()),
            completed = table.jobs.join_next(), if !table.jobs.is_empty() => {
                if let Err(error) = table.completed(completed) { break Err(error); }
            }
            completed = dns_jobs.join_next(), if !dns_jobs.is_empty() => {
                if matches!(completed, Some(Err(_))) { break Err(io::Error::other("TUN DNS handler task failed")); }
            }
            received = receiver.recv() => {
                let datagram = match received { Ok(datagram) => datagram, Err(error) => break Err(error) };
                if context.hijacks(datagram.destination) {
                    spawn_dns(datagram.source, datagram.destination, datagram.payload, TunUdpSink(sender.clone()), context.clone(), &mut dns_jobs);
                } else {
                    table.dispatch(datagram.source, datagram.destination, datagram.payload.as_ref());
                }
            }
        }
    };
    dns_jobs.shutdown().await;
    table.stop().await;
    result
}

#[cfg(test)]
#[path = "tun_runtime_tests.rs"]
mod tests;
