use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use etherparse::PacketBuilder;
use tokio::sync::{mpsc, Semaphore};

use crate::{stack, PacketIo, StackOptions};

pub(crate) struct Device {
    pub input: Mutex<mpsc::Receiver<Vec<u8>>>,
    pub output: mpsc::Sender<Vec<u8>>,
}
impl PacketIo for Device {
    fn poll_recv(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        match self.input.lock().unwrap().poll_recv(cx) {
            Poll::Ready(Some(packet)) if packet.len() <= buffer.len() => {
                buffer[..packet.len()].copy_from_slice(&packet);
                Poll::Ready(Ok(packet.len()))
            }
            Poll::Ready(Some(_)) => Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
            Poll::Ready(None) => Poll::Ready(Ok(0)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_send(&self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        match self.output.try_send(packet.to_vec()) {
            Ok(()) => Poll::Ready(Ok(packet.len())),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                Poll::Ready(Err(io::Error::other("fixture output budget exhausted")))
            }
        }
    }
}

pub(crate) fn options(mtu: usize) -> StackOptions {
    StackOptions {
        addresses: vec![
            "198.18.0.1/30".parse().unwrap(),
            "fd00::1/126".parse().unwrap(),
        ],
        mtu,
    }
}

pub(crate) fn udp(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let builder =
        match (source.ip(), destination.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => PacketBuilder::ipv4(a.octets(), b.octets(), 64)
                .udp(source.port(), destination.port()),
            (IpAddr::V6(a), IpAddr::V6(b)) => PacketBuilder::ipv6(a.octets(), b.octets(), 64)
                .udp(source.port(), destination.port()),
            _ => unreachable!(),
        };
    let mut packet = Vec::new();
    builder.write(&mut packet, payload).unwrap();
    packet
}

#[test]
fn invalid_options_are_rejected_before_starting_any_driver() {
    for mtu in [0, 1279, 65536, usize::MAX] {
        assert!(stack(options(mtu), Arc::new(Semaphore::new(1))).is_err());
    }
    assert!(stack(
        StackOptions {
            addresses: vec![],
            mtu: 1500
        },
        Arc::new(Semaphore::new(1))
    )
    .is_err());
}

#[tokio::test]
async fn udp_preserves_original_endpoints_empty_payload_and_checksum_validation() {
    for (source, destination) in [
        ("192.0.2.3:41000", "198.18.0.8:53"),
        ("[fd00::3]:41000", "[2001:db8::8]:53"),
    ] {
        let source: SocketAddr = source.parse().unwrap();
        let destination: SocketAddr = destination.parse().unwrap();
        let (driver, _, mut incoming, _) =
            stack(options(1500), Arc::new(Semaphore::new(1))).unwrap();
        let (input, input_rx) = mpsc::channel(4);
        let (output, _output_rx) = mpsc::channel(4);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let running = tokio::spawn(driver.run(
            Device {
                input: Mutex::new(input_rx),
                output,
            },
            async {
                let _ = stopped.await;
            },
        ));
        let mut malformed = udp(source, destination, b"bad");
        *malformed.last_mut().unwrap() ^= 0xff;
        input.send(malformed).await.unwrap();
        input.send(vec![0x60, 0, 0]).await.unwrap();
        input.send(udp(source, destination, b"")).await.unwrap();
        let packet = tokio::time::timeout(std::time::Duration::from_secs(1), incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.source, source);
        assert_eq!(packet.destination, destination);
        assert!(packet.payload.is_empty());
        stop.send(()).unwrap();
        running.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn stopping_a_driver_closes_accept_and_datagram_receivers() {
    let (driver, mut listener, mut incoming, mut outgoing) =
        stack(options(1500), Arc::new(Semaphore::new(1))).unwrap();
    let (_input, input_rx) = mpsc::channel(1);
    let (output, _output_rx) = mpsc::channel(1);
    driver
        .run(
            Device {
                input: Mutex::new(input_rx),
                output,
            },
            async {},
        )
        .await
        .unwrap();
    assert!(listener.accept().await.is_err());
    assert!(incoming.recv().await.is_err());
    assert!(outgoing
        .send(
            "198.18.0.2:53".parse().unwrap(),
            "192.0.2.1:1".parse().unwrap(),
            b""
        )
        .await
        .is_err());
}
