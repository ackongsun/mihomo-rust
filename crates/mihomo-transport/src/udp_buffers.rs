//! Kernel queue room for one maximum-size datagram, independent of OS defaults.
use socket2::SockRef;
use std::io;
use tokio::net::UdpSocket;
const MINIMUM: usize = 2 * 65536;

/// Increase only small per-socket queues; larger system defaults remain intact.
/// Kernel accounting and actual memory usage are platform-specific. The caller
/// owns admission and the socket; this does not change any system setting.
pub fn configure(socket: &UdpSocket) -> io::Result<()> {
    let reference = SockRef::from(socket);
    if reference.send_buffer_size()? < MINIMUM {
        reference.set_send_buffer_size(MINIMUM)?;
    }
    if reference.recv_buffer_size()? < MINIMUM {
        reference.set_recv_buffer_size(MINIMUM)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[tokio::test]
    async fn configured_buffers_only_grow_and_are_idempotent() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reference = SockRef::from(&socket);
        reference.set_send_buffer_size(8192).unwrap();
        reference.set_recv_buffer_size(8192).unwrap();
        let before = (
            reference.send_buffer_size().unwrap(),
            reference.recv_buffer_size().unwrap(),
        );
        configure(&socket).unwrap();
        let after = (
            reference.send_buffer_size().unwrap(),
            reference.recv_buffer_size().unwrap(),
        );
        assert!(
            after.0 >= MINIMUM && after.1 >= MINIMUM && after.0 >= before.0 && after.1 >= before.1
        );
        configure(&socket).unwrap();
        assert_eq!(
            (
                reference.send_buffer_size().unwrap(),
                reference.recv_buffer_size().unwrap()
            ),
            after
        );
    }
    #[tokio::test]
    async fn configured_ipv4_and_ipv6_sockets_carry_a_maximum_wire_datagram() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let sender = UdpSocket::bind(host).await.unwrap();
            let receiver = UdpSocket::bind(host).await.unwrap();
            configure(&sender).unwrap();
            configure(&receiver).unwrap();
            let payload = vec![0x43; 65507];
            assert_eq!(
                sender
                    .send_to(&payload, receiver.local_addr().unwrap())
                    .await
                    .unwrap(),
                payload.len()
            );
            let mut buffer = vec![0; 65536];
            let (size, _) =
                tokio::time::timeout(Duration::from_secs(3), receiver.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buffer[..size], payload);
        }
    }
}
