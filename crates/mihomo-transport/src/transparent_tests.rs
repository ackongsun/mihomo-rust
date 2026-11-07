use super::*;

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn non_linux_entries_report_fixed_unsupported() {
    let address = "127.0.0.1:12345".parse().unwrap();
    let errors = [
        bind_tproxy_tcp(address).unwrap_err(),
        TransparentUdpSocket::bind(address).err().unwrap(),
        bind_tproxy_udp_reply(address).unwrap_err(),
        local_ip_addresses().unwrap_err(),
    ];
    for error in errors {
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(error.to_string(), "transparent sockets require Linux");
        assert!(!is_address_family_unavailable(&error));
    }
    let socket = TransparentUdpSocket;
    assert_eq!(
        socket.local_addr().unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
    assert_eq!(
        socket.recv(&mut [0; 1]).await.unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
}

#[cfg(target_os = "linux")]
mod linux_tests {
    use super::*;
    use crate::transparent::linux::{decode_datagram, ControlBuffer};
    use nix::libc;
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn, SockaddrIn6};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io;
    use std::mem::{align_of, size_of};
    use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    fn original(address: &str) -> ControlMessageOwned {
        match address.parse::<SocketAddr>().unwrap() {
            SocketAddr::V4(address) => {
                ControlMessageOwned::Ipv4OrigDstAddr(SockaddrIn::from(address).into())
            }
            SocketAddr::V6(address) => {
                ControlMessageOwned::Ipv6OrigDstAddr(SockaddrIn6::from(address).into())
            }
        }
    }

    #[test]
    fn family_fallback_only_accepts_explicit_unsupported_family_errors() {
        for error in [
            nix::errno::Errno::EAFNOSUPPORT,
            nix::errno::Errno::EPROTONOSUPPORT,
        ] {
            assert!(is_address_family_unavailable(
                &io::Error::from_raw_os_error(error as i32)
            ));
        }
        for error in [
            nix::errno::Errno::EPERM,
            nix::errno::Errno::EADDRINUSE,
            nix::errno::Errno::ENOPROTOOPT,
        ] {
            assert!(!is_address_family_unavailable(
                &io::Error::from_raw_os_error(error as i32)
            ));
        }
        assert!(!is_address_family_unavailable(&io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic"
        )));
    }

    fn decode(
        source: Option<&str>,
        messages: Vec<ControlMessageOwned>,
        flags: MsgFlags,
        ipv6: bool,
    ) -> io::Result<TransparentDatagram> {
        decode_datagram(
            7,
            7,
            source.map(|value| value.parse().unwrap()),
            flags,
            messages,
            ipv6,
        )
    }

    #[test]
    fn original_destination_preserves_addresses_and_ports() {
        for (source, destination, ipv6) in [
            ("127.0.0.1:1234", "198.18.0.1:443", false),
            ("[::1]:1234", "[2001:db8::1]:443", true),
        ] {
            let packet = decode(
                Some(source),
                vec![original(destination)],
                MsgFlags::empty(),
                ipv6,
            )
            .unwrap();
            assert_eq!(
                packet,
                TransparentDatagram {
                    length: 7,
                    source: source.parse().unwrap(),
                    destination: destination.parse().unwrap(),
                }
            );
        }
    }

    #[test]
    fn ipv6_scope_and_flowinfo_are_rejected_without_losing_metadata() {
        for address in [
            SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 0, 7),
            SocketAddrV6::new("2001:db8::1".parse().unwrap(), 443, 1, 0),
        ] {
            let message = ControlMessageOwned::Ipv6OrigDstAddr(SockaddrIn6::from(address).into());
            assert_eq!(
                decode(Some("[::1]:1234"), vec![message], MsgFlags::empty(), true)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                decode_datagram(
                    0,
                    0,
                    Some(SocketAddr::V6(address)),
                    MsgFlags::empty(),
                    [original("[::1]:443")],
                    true
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                bind_tproxy_udp_reply(SocketAddr::V6(address))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn local_addresses_are_canonical_deduplicated_and_bounded() {
        let addresses = ["127.0.0.1", "::ffff:127.0.0.1", "::1", "127.0.0.1"];
        assert_eq!(
            bounded_local_addresses(addresses.map(|value| value.parse().unwrap())).unwrap(),
            vec![
                "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
                "::1".parse().unwrap()
            ]
        );
        let addresses = (0..256)
            .map(|index| std::net::IpAddr::V4(std::net::Ipv4Addr::from(0xc0000200 + index)))
            .collect::<Vec<_>>();
        assert_eq!(
            bounded_local_addresses(addresses.iter().copied())
                .unwrap()
                .len(),
            256
        );
        let error = bounded_local_addresses(addresses.into_iter().chain(["::1".parse().unwrap()]))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "local IP address limit exceeded");
        let snapshot = local_ip_addresses().unwrap();
        assert!(snapshot.contains(&"127.0.0.1".parse().unwrap()));
        assert!(snapshot.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn truncated_missing_duplicate_and_wrong_family_metadata_are_invalid_data() {
        let cases = [
            (Some("127.0.0.1:1234"), vec![], MsgFlags::empty(), false),
            (
                None,
                vec![original("127.0.0.1:443")],
                MsgFlags::empty(),
                false,
            ),
            (
                Some("127.0.0.1:1234"),
                vec![original("127.0.0.1:443")],
                MsgFlags::MSG_TRUNC,
                false,
            ),
            (
                Some("127.0.0.1:1234"),
                vec![original("127.0.0.1:443")],
                MsgFlags::MSG_CTRUNC,
                false,
            ),
            (
                Some("127.0.0.1:1234"),
                vec![original("127.0.0.1:443"), original("127.0.0.1:443")],
                MsgFlags::empty(),
                false,
            ),
            (
                Some("127.0.0.1:1234"),
                vec![original("[::1]:443")],
                MsgFlags::empty(),
                false,
            ),
            (
                Some("[::1]:1234"),
                vec![original("[::1]:443")],
                MsgFlags::empty(),
                false,
            ),
            (
                Some("127.0.0.1:1234"),
                vec![original("[::1]:443"), original("127.0.0.1:443")],
                MsgFlags::empty(),
                false,
            ),
        ];
        for (source, messages, flags, ipv6) in cases {
            assert_eq!(
                decode(source, messages, flags, ipv6).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        let mut wrong_v4: libc::sockaddr_in =
            SockaddrIn::from("127.0.0.1:443".parse::<SocketAddrV4>().unwrap()).into();
        wrong_v4.sin_family = libc::AF_INET6 as libc::sa_family_t;
        let mut wrong_v6: libc::sockaddr_in6 =
            SockaddrIn6::from("[::1]:443".parse::<SocketAddrV6>().unwrap()).into();
        wrong_v6.sin6_family = libc::AF_INET as libc::sa_family_t;
        assert_eq!(
            decode(
                Some("127.0.0.1:1234"),
                vec![ControlMessageOwned::Ipv4OrigDstAddr(wrong_v4)],
                MsgFlags::empty(),
                false
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            decode(
                Some("[::1]:1234"),
                vec![ControlMessageOwned::Ipv6OrigDstAddr(wrong_v6)],
                MsgFlags::empty(),
                true
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn invalid_sources_and_targets_are_rejected_for_both_families() {
        for invalid in [
            "0.0.0.0:1234",
            "224.0.0.1:1234",
            "255.255.255.255:1234",
            "127.0.0.1:0",
            "[::]:1234",
            "[ff02::1]:1234",
            "[::1]:0",
            "[::ffff:127.0.0.1]:1234",
        ] {
            let ipv6 = invalid.starts_with('[');
            let valid = if ipv6 { "[::1]:443" } else { "127.0.0.1:443" };
            assert_eq!(
                decode(
                    Some(invalid),
                    vec![original(valid)],
                    MsgFlags::empty(),
                    ipv6
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidData,
                "source {invalid}"
            );
            assert_eq!(
                decode(
                    Some(valid),
                    vec![original(invalid)],
                    MsgFlags::empty(),
                    ipv6
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidData,
                "target {invalid}"
            );
        }
    }

    #[test]
    fn cmsg_storage_is_fixed_and_properly_aligned() {
        assert!(align_of::<ControlBuffer>() >= align_of::<libc::cmsghdr>());
        assert!(size_of::<ControlBuffer>() <= 128);
    }

    fn ordinary_receiver(ipv6: bool, metadata: bool) -> TransparentUdpSocket {
        let address: SocketAddr = if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }
            .parse()
            .unwrap();
        let socket = Socket::new(
            Domain::for_address(address),
            Type::DGRAM,
            Some(Protocol::UDP),
        )
        .unwrap();
        socket.set_nonblocking(true).unwrap();
        if ipv6 {
            socket.set_only_v6(true).unwrap();
        }
        if metadata {
            if ipv6 {
                nix::sys::socket::setsockopt(
                    &socket,
                    nix::sys::socket::sockopt::Ipv6OrigDstAddr,
                    &true,
                )
                .unwrap();
            } else {
                nix::sys::socket::setsockopt(
                    &socket,
                    nix::sys::socket::sockopt::Ipv4OrigDstAddr,
                    &true,
                )
                .unwrap();
            }
        }
        socket.bind(&address.into()).unwrap();
        crate::transparent::linux::TransparentUdpSocket::from_socket(socket, ipv6).unwrap()
    }

    #[tokio::test]
    async fn recvmsg_preserves_empty_exact_capacity_and_subsequent_packets() {
        timeout(Duration::from_secs(5), async {
            for ipv6 in [false, true] {
                let receiver = ordinary_receiver(ipv6, true);
                let target = receiver.local_addr().unwrap();
                let sender = UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" })
                    .await
                    .unwrap();
                for payload in [b"".as_slice(), b"1234567".as_slice(), b"next".as_slice()] {
                    sender.send_to(payload, target).await.unwrap();
                    let mut buffer = [0; 7];
                    let packet = receiver.recv(&mut buffer[..payload.len()]).await.unwrap();
                    assert_eq!(&buffer[..packet.length], payload);
                    assert_eq!(packet.source, sender.local_addr().unwrap());
                    assert_eq!(packet.destination, target);
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn oversized_and_missing_original_destination_do_not_poison_next_recv() {
        timeout(Duration::from_secs(5), async {
            let receiver = ordinary_receiver(false, true);
            let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sender
                .send_to(b"oversized", receiver.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(
                receiver.recv(&mut [0; 2]).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            sender
                .send_to(b"ok", receiver.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(receiver.recv(&mut [0; 2]).await.unwrap().length, 2);
            let missing = ordinary_receiver(false, false);
            sender
                .send_to(b"ok", missing.local_addr().unwrap())
                .await
                .unwrap();
            let error = missing.recv(&mut [0; 2]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "missing original destination");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_readiness_wait_leaves_socket_usable() {
        timeout(Duration::from_secs(5), async {
            let receiver = ordinary_receiver(false, true);
            assert!(
                timeout(Duration::from_millis(20), receiver.recv(&mut [0; 8]))
                    .await
                    .is_err()
            );
            let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sender
                .send_to(b"resumed", receiver.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(receiver.recv(&mut [0; 8]).await.unwrap().length, 7);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reply_factory_rejects_invalid_source_before_privileged_socket_creation() {
        for invalid in [
            "0.0.0.0:1234",
            "224.0.0.1:1234",
            "255.255.255.255:1234",
            "127.0.0.1:0",
            "[::]:1234",
            "[ff02::1]:1234",
            "[::1]:0",
        ] {
            assert_eq!(
                bind_tproxy_udp_reply(invalid.parse().unwrap())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}
