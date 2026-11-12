//! Transparent TCP consumes application bytes only after routing and dialing.
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::RuntimeSnapshot;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REJECT_DROP_DELAY: Duration = Duration::from_secs(60);

fn representable(address: SocketAddr) -> bool {
    address.port() != 0
        && match address {
            SocketAddr::V4(address) => {
                !address.ip().is_unspecified()
                    && !address.ip().is_multicast()
                    && !address.ip().is_broadcast()
            }
            SocketAddr::V6(address) => {
                !address.ip().is_unspecified()
                    && !address.ip().is_multicast()
                    && address.scope_id() == 0
                    && address.flowinfo() == 0
            }
        }
}

fn transparent_flow(
    source: SocketAddr,
    target: SocketAddr,
    inbound_port: Option<u16>,
) -> io::Result<FlowMetadata> {
    if !representable(source) || !representable(target) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid transparent TCP endpoint",
        ));
    }
    let mut flow = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip(target.ip().to_canonical()),
        target.port(),
    )
    .with_source_addr(source);
    flow.inbound_port = inbound_port;
    Ok(flow)
}

pub(crate) async fn serve_tcp(
    socket: TcpStream,
    target: SocketAddr,
    inbound_port: u16,
    snapshot: Arc<RuntimeSnapshot>,
) -> io::Result<()> {
    let source = socket.peer_addr()?;
    serve_stream(socket, source, target, Some(inbound_port), snapshot).await
}

/// Relay an accepted caller-owned stream using its original network endpoints.
pub(crate) async fn serve_stream<S>(
    socket: S,
    source: SocketAddr,
    target: SocketAddr,
    inbound_port: Option<u16>,
    snapshot: Arc<RuntimeSnapshot>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let flow = transparent_flow(source, target, inbound_port)?;
    let upstream = match snapshot
        .connect_tcp_with_deadline(&flow, tokio::time::Instant::now() + CONNECT_TIMEOUT)
        .await
    {
        Ok(upstream) => upstream,
        Err(error) if mihomo_core::is_reject_drop(&error) => {
            // Retain the shared accept permit until this DROP finishes or the
            // owning listener aborts its handlers during shutdown.
            tokio::time::sleep(REJECT_DROP_DELAY).await;
            return Ok(());
        }
        // There is no proxy-protocol acknowledgement on a transparent stream.
        Err(_) => return Ok(()),
    };
    mihomo_transport::relay_bidirectional(socket, upstream).await?;
    Ok(())
}

pub(crate) fn self_target(target: SocketAddr, listen: SocketAddr, local_ips: &[IpAddr]) -> bool {
    let ip = target.ip().to_canonical();
    let listen_ip = listen.ip().to_canonical();
    target.port() == listen.port()
        && ip.is_ipv4() == listen_ip.is_ipv4()
        && if listen_ip.is_unspecified() {
            ip.is_loopback() || local_ips.contains(&ip)
        } else {
            ip == listen_ip
        }
}

#[cfg(test)]
mod tests {
    include!("transparent_tcp_tests.rs");
}
