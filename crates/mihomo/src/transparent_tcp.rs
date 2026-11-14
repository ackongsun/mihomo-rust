//! Transparent TCP preserves optional sniff read-ahead before routing and dialing.
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_core::{ConnectionContext, ConnectionGuard, RuntimeSnapshot, TrackedTcp};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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
    inbound_type: &'static str,
    snapshot: Arc<RuntimeSnapshot>,
) -> io::Result<()> {
    let source = socket.peer_addr()?;
    let mut context = ConnectionContext::new(inbound_type, Some(socket.local_addr()?));
    context.inbound_name = if inbound_type == "Redir" {
        "DEFAULT-REDIR"
    } else {
        "DEFAULT-TPROXY"
    }
    .to_string();
    serve_stream_with_context(
        socket,
        source,
        target,
        Some(inbound_port),
        snapshot,
        context,
        (
            |socket, guard: ConnectionGuard| async move {
                crate::reject_drop::wait(socket, guard.cancelled()).await;
            },
            async |socket: &mut TcpStream| mihomo_transport::wait_for_tcp_error(socket).await,
        ),
    )
    .await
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
    let mut context = ConnectionContext::new("Tun", None);
    context.inbound_name = "DEFAULT-TUN".to_string();
    serve_stream_with_context(
        socket,
        source,
        target,
        inbound_port,
        snapshot,
        context,
        (
            |socket, guard: ConnectionGuard| async move {
                // Generic streams have no kernel SO_ERROR interface. TUN retains
                // its independent aborted() observer in the owning runtime.
                crate::reject_drop::until_cancelled(guard.cancelled()).await;
                drop(socket);
            },
            async |_socket: &mut S| std::future::pending::<io::Result<()>>().await,
        ),
    )
    .await
}

async fn serve_stream_with_context<S, D, F, E>(
    mut socket: S,
    source: SocketAddr,
    target: SocketAddr,
    inbound_port: Option<u16>,
    snapshot: Arc<RuntimeSnapshot>,
    context: ConnectionContext,
    (on_drop, on_error): (D, E),
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    D: FnOnce(S, ConnectionGuard) -> F,
    F: Future<Output = ()>,
    E: std::ops::AsyncFnOnce(&mut S) -> io::Result<()>,
{
    let mut flow = transparent_flow(source, target, inbound_port)?;
    let captured = crate::tcp_sniff::inspect(&mut socket, &[], &snapshot, &mut flow).await?;
    let upstream = tokio::select! {
        biased;
        _ = on_error(&mut socket) => return Ok(()),
        result = snapshot.connect_tcp_tracked(
            &flow,
            tokio::time::Instant::now() + CONNECT_TIMEOUT,
            context,
        ) => result,
    };
    let (mut upstream, guard) = match upstream {
        Ok(TrackedTcp::Stream(upstream, guard)) => (upstream, guard),
        Ok(TrackedTcp::Drop(guard)) => {
            drop(captured);
            on_drop(socket, guard).await;
            return Ok(());
        }
        // There is no proxy-protocol acknowledgement on a transparent stream.
        Err(_) => return Ok(()),
    };
    if let Some(bytes) = captured {
        tokio::select! {
            _ = guard.cancelled() => return Ok(()),
            result = tokio::time::timeout(CONNECT_TIMEOUT, async {
                upstream.write_all(&bytes).await?;
                upstream.flush().await
            }) => { result??; }
        }
    }
    tokio::select! {
        _ = guard.cancelled() => {}
        result = mihomo_transport::relay_bidirectional(socket, upstream) => { result?; }
    }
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

#[cfg(test)]
#[path = "transparent_setup_tests.rs"]
mod setup_tests;
