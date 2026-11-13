//! Bounded Linux transparent UDP flows. The listener trusts only validated
//! kernel original-destination metadata; replies never substitute a local source.
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use mihomo_core::ConnectionContext;
use mihomo_transport::transparent::{
    bind_tproxy_udp_reply, local_ip_addresses, TransparentUdpSocket,
};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

use crate::generation_source::SnapshotSource;
use crate::udp_channel::DATAGRAM_CAPACITY;
use crate::udp_flow::{FlowTable, ReplySink};

pub(crate) struct TransparentUdpServer {
    socket: TransparentUdpSocket,
    address: SocketAddr,
    local_ips: Vec<IpAddr>,
    self_targets: Arc<[SocketAddr]>,
}

impl TransparentUdpServer {
    pub(crate) fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = TransparentUdpSocket::bind(address)?;
        let address = socket.local_addr()?;
        let local_ips = local_ip_addresses()?;
        Ok(Self {
            socket,
            address,
            local_ips,
            self_targets: Arc::from([]),
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) fn set_self_targets(&mut self, targets: Arc<[SocketAddr]>) {
        self.self_targets = targets;
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn guarded_targets(&self) -> &[SocketAddr] {
        &self.self_targets
    }

    pub(crate) async fn serve(
        self,
        snapshot: impl Into<SnapshotSource>,
        budget: Arc<Semaphore>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        // Go's redir UDP listener also uses the TProxy packet adapter; its
        // inbound address is the bound listener, never the original target.
        let mut context = ConnectionContext::new("TProxy", Some(self.address));
        context.inbound_name = "DEFAULT-TPROXY".into();
        let mut table = FlowTable::with_context(snapshot, budget, context, |source| {
            bind_tproxy_udp_reply(source).map(TransparentReply)
        });
        let mut buffer = vec![0; DATAGRAM_CAPACITY];
        tokio::pin!(shutdown);
        let result = loop {
            if let Err(error) = table.reap() {
                break Err(error);
            }
            tokio::select! {
                _ = &mut shutdown => break Ok(()),
                completed = table.jobs.join_next(), if !table.jobs.is_empty() => {
                    if let Err(error) = table.completed(completed) { break Err(error); }
                }
                received = self.socket.recv(&mut buffer) => match received {
                    Ok(metadata) => {
                        if !guarded_target(self.address, metadata.destination, &self.local_ips, &self.self_targets) {
                            table.dispatch(metadata.source, metadata.destination, &buffer[..metadata.length]);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
                    Err(error) => break Err(error),
                }
            }
        };
        table.stop().await;
        result
    }
}

pub(crate) fn guarded_target(
    listener: SocketAddr,
    destination: SocketAddr,
    local_ips: &[IpAddr],
    targets: &[SocketAddr],
) -> bool {
    self_target(listener, destination, local_ips)
        || targets
            .iter()
            .any(|listen| self_target(*listen, destination, local_ips))
}

fn self_target(listener: SocketAddr, destination: SocketAddr, local_ips: &[IpAddr]) -> bool {
    let listener = canonical(listener);
    let destination = canonical(destination);
    if listener.port() != destination.port() || listener.is_ipv4() != destination.is_ipv4() {
        return false;
    }
    if listener.ip().is_unspecified() {
        destination.ip().is_loopback() || local_ips.contains(&destination.ip())
    } else {
        listener == destination
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(address) = address {
        if let Some(ip) = address.ip().to_ipv4_mapped() {
            return SocketAddr::new(ip.into(), address.port());
        }
    }
    address
}

struct TransparentReply(UdpSocket);

impl ReplySink for TransparentReply {
    async fn send(
        &mut self,
        _source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        if self.0.send_to(payload, destination).await? != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial transparent UDP reply",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "transparent_udp_tests.rs"]
mod tests;
