//! Bounded, caller-owned TUN packet processing over smoltcp.
mod packet;
mod stack;
mod stream;

pub use stack::{
    stack, Datagram, DatagramPayload, Stack, StackOptions, TcpConnection, TcpListener, UdpReceiver,
    UdpSender,
};
pub use stream::TunStream;

use std::io;
use std::task::{Context, Poll};

/// Exactly one IP packet is read or written per successful operation.
/// The driver owns the sole reader and writer; implementations must not
/// retain the supplied slices after returning from a poll.
pub trait PacketIo: Send + Sync {
    fn poll_recv(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>>;
    fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>>;
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod lifecycle_tests;

#[cfg(test)]
mod tcp_identity_tests;
