//! Exclusive, nonpersistent Linux TUN ownership. No default/policy routes,
//! firewall, resolver, or existing device configuration is managed here.
use std::io;
use std::task::{Context, Poll};

use ipnet::IpNet;
use mihomo_tun::PacketIo;

pub(crate) struct TunDevice {
    #[cfg(target_os = "linux")]
    inner: tun_rs::AsyncDevice,
}

impl TunDevice {
    #[cfg(target_os = "linux")]
    pub(crate) fn create(name: &str, addresses: &[IpNet], mtu: u16) -> io::Result<Self> {
        use std::os::unix::fs::FileTypeExt;

        // Prevent tun-rs from attempting to create a host device node. Kernel
        // availability/permissions belong to the caller's startup boundary.
        if !std::fs::metadata("/dev/net/tun")?
            .file_type()
            .is_char_device()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN requires a character device",
            ));
        }
        let local = mihomo_transport::transparent::local_ip_addresses()?;
        if addresses
            .iter()
            .any(|address| local.contains(&address.addr()))
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "TUN address is already assigned",
            ));
        }
        let mut builder = tun_rs::DeviceBuilder::new()
            .name(name)
            .layer(tun_rs::Layer::L3)
            .mtu(mtu)
            .packet_information(false)
            .offload(false)
            .multi_queue(false)
            .tx_queue_len(64)
            .enable(false);
        for address in addresses {
            builder = match address {
                IpNet::V4(address) => builder.ipv4(address.addr(), address.prefix_len(), None),
                IpNet::V6(address) => builder.ipv6(address.addr(), address.prefix_len()),
            };
        }
        // The narrow vendor patch sets IFF_TUN_EXCL atomically with TUNSETIFF.
        // An existence check alone cannot prevent attaching a racing device.
        let inner = builder.build_async()?;
        if inner.name()? != name {
            return Err(io::Error::other(
                "TUN device identity differs from the configured name",
            ));
        }
        Ok(Self { inner })
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn create(_name: &str, _addresses: &[IpNet], _mtu: u16) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN requires Linux",
        ))
    }

    pub(crate) fn activate(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.inner.enabled(true)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN requires Linux",
            ))
        }
    }
}

impl PacketIo for TunDevice {
    fn poll_recv(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        #[cfg(target_os = "linux")]
        {
            self.inner.poll_recv(cx, buffer)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (cx, buffer);
            Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
        }
    }

    fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        #[cfg(target_os = "linux")]
        {
            self.inner.poll_send(cx, packet)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (cx, packet);
            Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
        }
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod tests {
    #[test]
    fn unsupported_host_does_not_open_or_configure_a_device() {
        assert!(
            matches!(super::TunDevice::create("fixture", &[], 9000), Err(error) if error.kind() == std::io::ErrorKind::Unsupported)
        );
    }
}
