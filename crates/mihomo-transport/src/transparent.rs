//! Linux transparent listeners and original-destination UDP reception.
//!
//! Policy routing and firewall installation belong to the host administrator.
//! Malformed datagrams return `InvalidData`; socket and readiness failures retain
//! their OS errors so the serving task can distinguish bad traffic from failure.

use std::io;
use std::net::{IpAddr, SocketAddr};

/// One complete datagram, with the kernel-provided original target. IPv6 scoped
/// addresses and nonzero flowinfo are rejected because flow metadata cannot
/// represent those fields; IPv4-mapped IPv6 addresses are also rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransparentDatagram {
    pub length: usize,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Only unavailable protocol families permit a caller to omit one wildcard
/// listener. Permission, address-in-use and option failures remain fatal.
pub fn is_address_family_unavailable(error: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(
            error.raw_os_error(),
            Some(code)
                if code == nix::errno::Errno::EAFNOSUPPORT as i32
                    || code == nix::errno::Errno::EPROTONOSUPPORT as i32
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = error;
        false
    }
}

/// Snapshot local interface IPs once at listener startup. Canonical addresses
/// let callers reject self-targets without treating IPv4-mapped IPs differently.
pub fn local_ip_addresses() -> io::Result<Vec<IpAddr>> {
    #[cfg(target_os = "linux")]
    {
        let interfaces = nix::ifaddrs::getifaddrs()?;
        bounded_local_addresses(interfaces.filter_map(|interface| {
            let address = interface.address?;
            address
                .as_sockaddr_in()
                .map(|address| IpAddr::V4(address.ip()))
                .or_else(|| {
                    address
                        .as_sockaddr_in6()
                        .map(|address| IpAddr::V6(address.ip()))
                })
        }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(unsupported())
    }
}

/// Canonical bound endpoints for startup self-target protection.
///
/// On Linux, an IPv6 wildcard with `IPV6_V6ONLY` disabled additionally reports
/// its IPv4 wildcard coverage. Other platforms report only the canonical local
/// address, without inferring dual-stack coverage or requiring transparent I/O.
pub fn tcp_listener_addresses(listener: &tokio::net::TcpListener) -> io::Result<Vec<SocketAddr>> {
    let address = listener.local_addr()?;
    #[cfg(target_os = "linux")]
    {
        linux::listener_addresses(address, || socket2::SockRef::from(listener).only_v6())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(vec![canonical_listener_address(address)])
    }
}

/// Canonical UDP listener coverage, with Linux-only dual-stack expansion.
/// Each socket is inspected independently; a TCP socket's flags do not describe
/// a UDP socket bound to the same address and port.
pub fn udp_listener_addresses(socket: &tokio::net::UdpSocket) -> io::Result<Vec<SocketAddr>> {
    let address = socket.local_addr()?;
    #[cfg(target_os = "linux")]
    {
        linux::listener_addresses(address, || socket2::SockRef::from(socket).only_v6())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(vec![canonical_listener_address(address)])
    }
}

fn canonical_listener_address(address: SocketAddr) -> SocketAddr {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => SocketAddr::new(ip.into(), address.port()),
        IpAddr::V6(_) => address,
    }
}

#[cfg(target_os = "linux")]
fn bounded_local_addresses(addresses: impl IntoIterator<Item = IpAddr>) -> io::Result<Vec<IpAddr>> {
    let mut result = Vec::new();
    for address in addresses {
        let address = address.to_canonical();
        if !result.contains(&address) {
            if result.len() == 256 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "local IP address limit exceeded",
                ));
            }
            result.push(address);
        }
    }
    result.sort_unstable();
    Ok(result)
}

#[cfg(target_os = "linux")]
pub use linux::{
    bind_redir_tcp, bind_tproxy_tcp, bind_tproxy_udp_reply, redir_original_destination,
    TransparentUdpSocket,
};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use nix::libc;
    use nix::sys::socket::{recvmsg, sockopt, ControlMessageOwned, MsgFlags, SockaddrStorage};
    use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
    use std::io::IoSliceMut;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    // Room for two original-destination messages, including the larger IPv6
    // form, so duplicates can be rejected. Further metadata is bounded by CTRUNC.
    const CONTROL_BYTES: usize = 2 * nix::sys::socket::cmsg_space::<libc::sockaddr_in6>();

    // recvmsg's cmsg header requires alignment; a plain [u8; N] does not promise
    // it. A zero-length header array gives fixed stack storage its ABI alignment.
    #[repr(C)]
    pub(super) struct ControlBuffer {
        alignment: [libc::cmsghdr; 0],
        bytes: [u8; CONTROL_BYTES],
    }

    fn invalid_data(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    pub(super) fn listener_addresses(
        address: SocketAddr,
        only_v6: impl FnOnce() -> io::Result<bool>,
    ) -> io::Result<Vec<SocketAddr>> {
        let mut addresses = vec![canonical_listener_address(address)];
        // A specific or mapped IPv6 bind never covers arbitrary IPv4 targets.
        // Query the option only when the native IPv6 wildcard needs it.
        if address.is_ipv6() && address.ip().is_unspecified() && !only_v6()? {
            addresses.push(SocketAddr::new(
                Ipv4Addr::UNSPECIFIED.into(),
                address.port(),
            ));
        }
        Ok(addresses)
    }

    fn valid_endpoint(address: SocketAddr) -> bool {
        address.port() != 0
            && match address {
                SocketAddr::V4(address) => {
                    let ip = address.ip();
                    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
                }
                SocketAddr::V6(address) => {
                    let ip = address.ip();
                    !ip.is_unspecified()
                        && !ip.is_multicast()
                        && ip.to_ipv4_mapped().is_none()
                        // FlowMetadata has neither zone nor flow-label fields.
                        // Reject loss of either field rather than erase it.
                        && address.scope_id() == 0
                        && address.flowinfo() == 0
                }
            }
    }

    fn socket(address: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        if address.is_ipv6() {
            socket.set_only_v6(true)?;
            socket.set_ip_transparent_v6(true)?;
        } else {
            socket.set_ip_transparent_v4(true)?;
        }
        Ok(socket)
    }

    /// Bind a nonblocking TPROXY TCP listener. Accepted streams' local addresses
    /// are their original targets. IPv6 listeners are always IPv6-only.
    pub fn bind_tproxy_tcp(address: SocketAddr) -> io::Result<TcpListener> {
        let socket = socket(address, Type::STREAM, Protocol::TCP)?;
        socket.bind(&address.into())?;
        socket.listen(1024)?;
        TcpListener::from_std(socket.into())
    }

    /// Bind ordinary TCP for REDIRECT. Conntrack lookup on accepted streams
    /// supplies the target; the listener does not require IP_TRANSPARENT.
    pub fn bind_redir_tcp(address: SocketAddr) -> io::Result<TcpListener> {
        let socket = Socket::new(
            Domain::for_address(address),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        if address.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind(&address.into())?;
        socket.listen(1024)?;
        TcpListener::from_std(socket.into())
    }

    /// Recover a conntrack target while retaining Tokio's socket ownership.
    /// A plain connection may report the listener tuple; callers must apply
    /// their local-listener guard before routing the recovered target.
    pub fn redir_original_destination(stream: &TcpStream) -> io::Result<SocketAddr> {
        let local = stream.local_addr()?;
        let socket = SockRef::from(stream);
        let original = if local.ip().to_canonical().is_ipv4() {
            socket.original_dst_v4()
        } else {
            socket.original_dst_v6()
        };
        decode_redir_destination(local, original)
    }

    pub(super) fn decode_redir_destination(
        local: SocketAddr,
        original: io::Result<SockAddr>,
    ) -> io::Result<SocketAddr> {
        let destination = original?
            .as_socket()
            .ok_or_else(|| invalid_data("invalid REDIRECT original destination family"))?;
        if destination.is_ipv6() != local.ip().to_canonical().is_ipv6()
            || !valid_endpoint(destination)
        {
            return Err(invalid_data("invalid REDIRECT original destination"));
        }
        Ok(destination)
    }

    /// Bind an **unconnected** transparent UDP reply socket to the original
    /// destination. Use `send_to(payload, client)` to reply; do not connect it.
    /// A connected socket could capture subsequent client packets through the
    /// kernel's established-flow lookup before they reach the TPROXY listener.
    /// Unconnected reply delivery still requires validation with the host's
    /// actual TPROXY routing setup.
    pub fn bind_tproxy_udp_reply(source: SocketAddr) -> io::Result<UdpSocket> {
        if !valid_endpoint(source) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid transparent UDP reply source",
            ));
        }
        let socket = socket(source, Type::DGRAM, Protocol::UDP)?;
        socket.bind(&source.into())?;
        let socket = UdpSocket::from_std(socket.into())?;
        crate::configure_udp_buffers(&socket)?;
        Ok(socket)
    }

    /// Nonblocking transparent UDP listener. No per-socket worker thread or
    /// payload allocation is used; the caller owns the bounded payload buffer.
    pub struct TransparentUdpSocket {
        socket: UdpSocket,
        ipv6: bool,
    }

    impl TransparentUdpSocket {
        pub fn bind(address: SocketAddr) -> io::Result<Self> {
            let socket = socket(address, Type::DGRAM, Protocol::UDP)?;
            if address.is_ipv6() {
                nix::sys::socket::setsockopt(&socket, sockopt::Ipv6OrigDstAddr, &true)?;
            } else {
                nix::sys::socket::setsockopt(&socket, sockopt::Ipv4OrigDstAddr, &true)?;
            }
            socket.bind(&address.into())?;
            Self::from_socket(socket, address.is_ipv6())
        }

        pub(super) fn from_socket(socket: Socket, ipv6: bool) -> io::Result<Self> {
            let socket = UdpSocket::from_std(socket.into())?;
            crate::configure_udp_buffers(&socket)?;
            Ok(Self { socket, ipv6 })
        }

        pub fn local_addr(&self) -> io::Result<SocketAddr> {
            self.socket.local_addr()
        }

        /// Receive one whole datagram. A rejected packet has been consumed;
        /// callers may continue after `InvalidData`. Cancellation while waiting
        /// for readiness leaves the socket usable.
        pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<TransparentDatagram> {
            loop {
                match self
                    .socket
                    .async_io(Interest::READABLE, || {
                        recv_datagram(&self.socket, buffer, self.ipv6)
                    })
                    .await
                {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    result => return result,
                }
            }
        }
    }

    fn recv_datagram(
        socket: &impl AsRawFd,
        buffer: &mut [u8],
        ipv6: bool,
    ) -> io::Result<TransparentDatagram> {
        let capacity = buffer.len();
        let mut iov = [IoSliceMut::new(buffer)];
        let mut control = ControlBuffer {
            alignment: [],
            bytes: [0; CONTROL_BYTES],
        };
        let message = recvmsg::<SockaddrStorage>(
            socket.as_raw_fd(),
            &mut iov,
            Some(&mut control.bytes),
            MsgFlags::MSG_DONTWAIT,
        )?;
        if message.flags.contains(MsgFlags::MSG_CTRUNC) {
            return Err(invalid_data("truncated original destination metadata"));
        }
        let source = message.address.and_then(|address| {
            address
                .as_sockaddr_in()
                .map(|address| SocketAddr::V4((*address).into()))
                .or_else(|| {
                    address
                        .as_sockaddr_in6()
                        .map(|address| SocketAddr::V6((*address).into()))
                })
        });
        let messages = message
            .cmsgs()
            .map_err(|_| invalid_data("invalid original destination metadata"))?;
        decode_datagram(
            message.bytes,
            capacity,
            source,
            message.flags,
            messages,
            ipv6,
        )
    }

    pub(super) fn decode_datagram(
        length: usize,
        capacity: usize,
        source: Option<SocketAddr>,
        flags: MsgFlags,
        messages: impl IntoIterator<Item = ControlMessageOwned>,
        ipv6: bool,
    ) -> io::Result<TransparentDatagram> {
        if flags.contains(MsgFlags::MSG_TRUNC) || length > capacity {
            return Err(invalid_data("truncated transparent UDP datagram"));
        }
        if flags.contains(MsgFlags::MSG_CTRUNC) {
            return Err(invalid_data("truncated original destination metadata"));
        }
        let source = source
            .filter(|address| valid_endpoint(*address) && address.is_ipv6() == ipv6)
            .ok_or_else(|| invalid_data("invalid transparent UDP source"))?;
        let mut destination = None;
        for message in messages {
            let address = match message {
                ControlMessageOwned::Ipv4OrigDstAddr(address) => {
                    if address.sin_family as i32 != libc::AF_INET || ipv6 {
                        return Err(invalid_data("invalid original destination family"));
                    }
                    SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
                        u16::from_be(address.sin_port),
                    ))
                }
                ControlMessageOwned::Ipv6OrigDstAddr(address) => {
                    if address.sin6_family as i32 != libc::AF_INET6 || !ipv6 {
                        return Err(invalid_data("invalid original destination family"));
                    }
                    SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(address.sin6_addr.s6_addr),
                        u16::from_be(address.sin6_port),
                        address.sin6_flowinfo,
                        address.sin6_scope_id,
                    ))
                }
                _ => continue,
            };
            if destination.replace(address).is_some() {
                return Err(invalid_data("duplicate original destination"));
            }
        }
        let destination =
            destination.ok_or_else(|| invalid_data("missing original destination"))?;
        if !valid_endpoint(destination) {
            return Err(invalid_data("invalid original destination"));
        }
        Ok(TransparentDatagram {
            length,
            source,
            destination,
        })
    }
}

#[cfg(not(target_os = "linux"))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "transparent sockets require Linux",
    )
}

#[cfg(not(target_os = "linux"))]
pub fn bind_tproxy_tcp(_: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    Err(unsupported())
}

#[cfg(not(target_os = "linux"))]
pub fn bind_redir_tcp(_: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    Err(unsupported())
}

#[cfg(not(target_os = "linux"))]
pub fn redir_original_destination(_: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    Err(unsupported())
}

#[cfg(not(target_os = "linux"))]
pub fn bind_tproxy_udp_reply(_: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    Err(unsupported())
}

#[cfg(not(target_os = "linux"))]
pub struct TransparentUdpSocket;

#[cfg(not(target_os = "linux"))]
impl TransparentUdpSocket {
    pub fn bind(_: SocketAddr) -> io::Result<Self> {
        Err(unsupported())
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(unsupported())
    }

    pub async fn recv(&self, _: &mut [u8]) -> io::Result<TransparentDatagram> {
        Err(unsupported())
    }
}

#[cfg(test)]
#[path = "transparent_tests.rs"]
mod tests;
