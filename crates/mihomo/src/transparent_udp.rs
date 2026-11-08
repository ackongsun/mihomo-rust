//! Bounded Linux transparent UDP flows. The listener trusts only validated
//! kernel original-destination metadata; replies never substitute a local source.
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use mihomo_core::RuntimeSnapshot;
use mihomo_transport::transparent::{
    bind_tproxy_udp_reply, local_ip_addresses, TransparentUdpSocket,
};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

use crate::udp_channel::DATAGRAM_CAPACITY;
use crate::udp_flow::{FlowTable, ReplySink};

pub(crate) struct TransparentUdpServer {
    socket: TransparentUdpSocket,
    address: SocketAddr,
    local_ips: Vec<IpAddr>,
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
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn serve(
        self,
        snapshot: Arc<RuntimeSnapshot>,
        budget: Arc<Semaphore>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let mut table = FlowTable::new(snapshot, budget, |source| {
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
                        if !self_target(self.address, metadata.destination, &self.local_ips) {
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

fn self_target(listener: SocketAddr, destination: SocketAddr, local_ips: &[IpAddr]) -> bool {
    if listener.port() != destination.port() {
        return false;
    }
    if listener.ip().is_unspecified() {
        destination.ip().is_loopback() || local_ips.contains(&destination.ip().to_canonical())
    } else {
        canonical(listener) == canonical(destination)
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
