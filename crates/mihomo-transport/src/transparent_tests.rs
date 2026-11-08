use super::*;

#[test]
fn listener_address_canonicalization_preserves_native_endpoints_and_maps_only_ipv4() {
    for (address, expected) in [
        ("0.0.0.0:12345", "0.0.0.0:12345"),
        ("127.0.0.1:12345", "127.0.0.1:12345"),
        ("[::]:12345", "[::]:12345"),
        ("[::1]:12345", "[::1]:12345"),
        ("[::ffff:127.0.0.1]:12345", "127.0.0.1:12345"),
        ("[::ffff:0.0.0.0]:12345", "0.0.0.0:12345"),
    ] {
        assert_eq!(
            canonical_listener_address(address.parse().unwrap()),
            expected.parse::<SocketAddr>().unwrap(),
            "{address}"
        );
    }
    let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        12345,
        3,
        7,
    ));
    assert_eq!(canonical_listener_address(scoped), scoped);
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn non_linux_listener_addresses_work_for_ordinary_servers_without_transparent_support() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let tcp = tokio::net::TcpListener::bind(address).await.unwrap();
        let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
        let tcp_address = tcp.local_addr().unwrap();
        let udp_address = udp.local_addr().unwrap();
        assert_eq!(tcp_listener_addresses(&tcp).unwrap(), [tcp_address]);
        assert_eq!(udp_listener_addresses(&udp).unwrap(), [udp_address]);
        assert_eq!(tcp.local_addr().unwrap(), tcp_address);
        assert_eq!(udp.local_addr().unwrap(), udp_address);
    }
}

#[cfg(target_os = "linux")]
mod linux_listener_address_tests {
    use super::*;
    use crate::transparent::linux::listener_addresses;
    use socket2::{Domain, Protocol, SockRef, Socket, Type};
    use std::cell::Cell;
    use std::io;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::time::timeout;

    #[test]
    fn only_native_ipv6_wildcard_reads_v6only_and_expands_at_most_once() {
        for (address, expected) in [
            ("0.0.0.0:12345", "0.0.0.0:12345"),
            ("127.0.0.1:12345", "127.0.0.1:12345"),
            ("[::1]:12345", "[::1]:12345"),
            ("[2001:db8::1]:12345", "[2001:db8::1]:12345"),
            ("[::ffff:127.0.0.1]:12345", "127.0.0.1:12345"),
            ("[::ffff:0.0.0.0]:12345", "0.0.0.0:12345"),
        ] {
            let actual = listener_addresses(address.parse().unwrap(), || {
                panic!("V6ONLY must not be read for {address}")
            })
            .unwrap();
            assert_eq!(actual, [expected.parse::<SocketAddr>().unwrap()]);
        }
        for only_v6 in [true, false] {
            let calls = Cell::new(0);
            let actual = listener_addresses("[::]:12345".parse().unwrap(), || {
                calls.set(calls.get() + 1);
                Ok(only_v6)
            })
            .unwrap();
            let mut expected = vec!["[::]:12345".parse::<SocketAddr>().unwrap()];
            if !only_v6 {
                expected.push("0.0.0.0:12345".parse().unwrap());
            }
            assert_eq!(actual, expected);
            assert_eq!(calls.get(), 1);
            assert!(actual.len() <= 2);
        }
    }

    #[test]
    fn required_v6only_lookup_errors_keep_original_os_identity() {
        for code in [nix::libc::ENOPROTOOPT, nix::libc::EPERM, nix::libc::EBADF] {
            let expected = io::Error::from_raw_os_error(code);
            let actual = listener_addresses("[::]:12345".parse().unwrap(), || {
                Err(io::Error::from_raw_os_error(code))
            })
            .unwrap_err();
            assert_eq!(actual.raw_os_error(), Some(code));
            assert_eq!(actual.kind(), expected.kind());
            assert_eq!(actual.to_string(), expected.to_string());
        }
    }

    type ListenerCase = (&'static str, Option<bool>, &'static str, bool);

    fn cases() -> [ListenerCase; 7] {
        [
            ("0.0.0.0:0", None, "0.0.0.0", false),
            ("127.0.0.1:0", None, "127.0.0.1", false),
            ("[::]:0", Some(true), "::", false),
            ("[::]:0", Some(false), "::", true),
            ("[::1]:0", Some(false), "::1", false),
            ("[::ffff:127.0.0.1]:0", Some(false), "127.0.0.1", false),
            ("[::ffff:0.0.0.0]:0", Some(false), "0.0.0.0", false),
        ]
    }

    fn socket(address: &str, kind: Type, protocol: Protocol, only_v6: Option<bool>) -> Socket {
        let address: SocketAddr = address.parse().unwrap();
        let socket = Socket::new(Domain::for_address(address), kind, Some(protocol)).unwrap();
        socket.set_nonblocking(true).unwrap();
        if let Some(only_v6) = only_v6 {
            socket.set_only_v6(only_v6).unwrap();
        }
        socket.bind(&address.into()).unwrap();
        socket
    }

    fn expected_addresses(port: u16, canonical_ip: &str, ipv4_alias: bool) -> Vec<SocketAddr> {
        let mut expected = vec![SocketAddr::new(canonical_ip.parse().unwrap(), port)];
        if ipv4_alias {
            expected.push(SocketAddr::from(([0, 0, 0, 0], port)));
        }
        expected
    }

    fn loopback_target(port: u16, canonical_ip: &str, ipv4_alias: bool) -> SocketAddr {
        if canonical_ip.parse::<IpAddr>().unwrap().is_ipv4() || ipv4_alias {
            SocketAddr::from(([127, 0, 0, 1], port))
        } else {
            SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), port)
        }
    }

    #[tokio::test]
    async fn tcp_listener_addresses_read_actual_v6only_without_changing_coverage_or_ownership() {
        timeout(Duration::from_secs(3), async {
            for (address, only_v6, canonical_ip, ipv4_alias) in cases() {
                let socket = socket(address, Type::STREAM, Protocol::TCP, only_v6);
                socket.listen(1).unwrap();
                let listener = TcpListener::from_std(socket.into()).unwrap();
                let bound = listener.local_addr().unwrap();
                // A specific IPv6 bind may normalize V6ONLY. Compare against
                // the actual post-bind state when checking the helper's reads.
                let before_v6_only = only_v6.map(|_| SockRef::from(&listener).only_v6().unwrap());
                if bound.is_ipv6() && bound.ip().is_unspecified() {
                    assert_eq!(before_v6_only, only_v6, "native wildcard {address}");
                }
                assert_eq!(
                    tcp_listener_addresses(&listener).unwrap(),
                    expected_addresses(bound.port(), canonical_ip, ipv4_alias),
                    "{address}/{only_v6:?}"
                );
                if let Some(before_v6_only) = before_v6_only {
                    assert_eq!(
                        SockRef::from(&listener).only_v6().unwrap(),
                        before_v6_only,
                        "helper changed V6ONLY for {address}"
                    );
                }
                let mut client =
                    TcpStream::connect(loopback_target(bound.port(), canonical_ip, ipv4_alias))
                        .await
                        .unwrap();
                let (mut accepted, _) = listener.accept().await.unwrap();
                client.write_all(b"tcp-owned").await.unwrap();
                let mut bytes = [0; 9];
                accepted.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"tcp-owned");
                assert_eq!(listener.local_addr().unwrap(), bound);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_listener_addresses_read_actual_v6only_without_changing_coverage_or_ownership() {
        timeout(Duration::from_secs(3), async {
            for (address, only_v6, canonical_ip, ipv4_alias) in cases() {
                let socket = socket(address, Type::DGRAM, Protocol::UDP, only_v6);
                let socket = UdpSocket::from_std(socket.into()).unwrap();
                let bound = socket.local_addr().unwrap();
                let before_v6_only = only_v6.map(|_| SockRef::from(&socket).only_v6().unwrap());
                if bound.is_ipv6() && bound.ip().is_unspecified() {
                    assert_eq!(before_v6_only, only_v6, "native wildcard {address}");
                }
                assert_eq!(
                    udp_listener_addresses(&socket).unwrap(),
                    expected_addresses(bound.port(), canonical_ip, ipv4_alias),
                    "{address}/{only_v6:?}"
                );
                if let Some(before_v6_only) = before_v6_only {
                    assert_eq!(
                        SockRef::from(&socket).only_v6().unwrap(),
                        before_v6_only,
                        "helper changed V6ONLY for {address}"
                    );
                }
                let target = loopback_target(bound.port(), canonical_ip, ipv4_alias);
                let peer = UdpSocket::bind(SocketAddr::new(target.ip(), 0))
                    .await
                    .unwrap();
                peer.send_to(b"udp-owned", target).await.unwrap();
                let mut bytes = [0; 9];
                let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
                assert_eq!(&bytes[..length], b"udp-owned");
                socket.send_to(&bytes[..length], source).await.unwrap();
                let (length, source) = peer.recv_from(&mut bytes).await.unwrap();
                assert_eq!(&bytes[..length], b"udp-owned");
                assert_eq!(source, target);
                assert_eq!(socket.local_addr().unwrap(), bound);
            }
        })
        .await
        .unwrap();
    }
}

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

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn non_linux_redir_entries_report_fixed_unsupported_without_consuming_stream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let error = bind_redir_tcp("127.0.0.1:0".parse().unwrap()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(error.to_string(), "transparent sockets require Linux");
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        let error = redir_original_destination(&accepted).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(error.to_string(), "transparent sockets require Linux");
        assert!(!is_address_family_unavailable(&error));
        client.write_all(b"still-owned").await.unwrap();
        let mut bytes = [0; 11];
        accepted.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"still-owned");
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
mod linux_redir_tests {
    use super::*;
    use crate::transparent::linux::decode_redir_destination;
    use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
    use std::io;
    use std::net::{SocketAddr, SocketAddrV6};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    #[test]
    fn redir_targets_preserve_native_addresses_and_network_order_ports() {
        for (local, target) in [
            ("127.0.0.1:12345", "198.18.0.9:1"),
            ("127.0.0.1:12345", "198.18.0.9:4660"),
            ("[::1]:12345", "[2001:db8::1234]:443"),
            ("[::1]:12345", "[2001:db8::1234]:65535"),
            ("[::ffff:127.0.0.1]:12345", "198.18.0.9:4660"),
        ] {
            let local = local.parse().unwrap();
            let target: SocketAddr = target.parse().unwrap();
            assert_eq!(
                decode_redir_destination(local, Ok(SockAddr::from(target))).unwrap(),
                target
            );
        }
    }

    #[test]
    fn redir_rejects_wrong_returned_family_and_non_ip_addresses() {
        for (local, target) in [
            ("127.0.0.1:12345", "[2001:db8::1]:443"),
            ("[::1]:12345", "198.18.0.1:443"),
            ("[::ffff:127.0.0.1]:12345", "[2001:db8::1]:443"),
            ("[::1]:12345", "[::ffff:198.18.0.1]:443"),
            ("127.0.0.1:12345", "[::ffff:198.18.0.1]:443"),
        ] {
            assert_eq!(
                decode_redir_destination(
                    local.parse().unwrap(),
                    Ok(SockAddr::from(target.parse::<SocketAddr>().unwrap()))
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidData,
                "{local} -> {target}"
            );
        }
        assert_eq!(
            decode_redir_destination(
                "127.0.0.1:12345".parse().unwrap(),
                Ok(SockAddr::unix("/synthetic-redir-address").unwrap())
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn redir_rejects_zero_port_and_unsafe_targets_without_local_fallback() {
        for target in [
            "0.0.0.0:443",
            "224.0.0.1:443",
            "255.255.255.255:443",
            "198.18.0.1:0",
            "[::]:443",
            "[ff02::1]:443",
            "[2001:db8::1]:0",
            "[::ffff:198.18.0.1]:443",
        ] {
            let target: SocketAddr = target.parse().unwrap();
            let local = if target.is_ipv4() {
                "127.0.0.1:12345"
            } else {
                "[::1]:12345"
            }
            .parse()
            .unwrap();
            assert_eq!(
                decode_redir_destination(local, Ok(target.into()))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData,
                "{target}"
            );
        }
    }

    #[test]
    fn redir_rejects_ipv6_scope_and_flowinfo_instead_of_erasing_them() {
        for target in [
            SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 0, 7),
            SocketAddrV6::new("2001:db8::1".parse().unwrap(), 443, 1, 0),
        ] {
            assert_eq!(
                decode_redir_destination(
                    "[::1]:12345".parse().unwrap(),
                    Ok(SocketAddr::V6(target).into())
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn redir_original_destination_errors_keep_their_os_identity() {
        for code in [
            nix::libc::ENOENT,
            nix::libc::ENOPROTOOPT,
            nix::libc::ENOTCONN,
            nix::libc::EPERM,
            nix::libc::EINVAL,
            nix::libc::EAFNOSUPPORT,
        ] {
            let expected = io::Error::from_raw_os_error(code);
            let actual = decode_redir_destination(
                "127.0.0.1:12345".parse().unwrap(),
                Err(io::Error::from_raw_os_error(code)),
            )
            .unwrap_err();
            assert_eq!(actual.raw_os_error(), Some(code));
            assert_eq!(actual.kind(), expected.kind());
            assert_eq!(actual.to_string(), expected.to_string());
        }
    }

    #[tokio::test]
    async fn redir_listener_is_normal_nonblocking_tcp_and_releases_its_tuple() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = bind_redir_tcp(address.parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let socket = SockRef::from(&listener);
            assert!(socket.nonblocking().unwrap());
            assert!(socket.reuse_address().unwrap());
            if address.is_ipv6() {
                assert!(socket.only_v6().unwrap());
                assert!(!socket.ip_transparent_v6().unwrap());
            } else {
                assert!(!socket.ip_transparent_v4().unwrap());
            }
            let error = bind_redir_tcp(address).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
            assert_eq!(error.raw_os_error(), Some(nix::libc::EADDRINUSE));
            drop(listener);
            let rebound = bind_redir_tcp(address).unwrap();
            assert_eq!(rebound.local_addr().unwrap(), address);
        }
    }

    #[tokio::test]
    async fn redir_ipv6_wildcard_does_not_capture_the_ipv4_listener() {
        let ipv6 = bind_redir_tcp("[::]:0".parse().unwrap()).unwrap();
        let address = SocketAddr::from(([0, 0, 0, 0], ipv6.local_addr().unwrap().port()));
        let ipv4 = bind_redir_tcp(address).unwrap();
        assert_eq!(ipv4.local_addr().unwrap(), address);
        assert!(SockRef::from(&ipv6).only_v6().unwrap());
    }

    #[tokio::test]
    async fn redir_getter_matches_kernel_result_without_taking_socket_ownership() {
        timeout(Duration::from_secs(3), async {
            for address in ["127.0.0.1:0", "[::1]:0"] {
                let listener = bind_redir_tcp(address.parse().unwrap()).unwrap();
                let mut client = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (mut accepted, _) = listener.accept().await.unwrap();
                let local = accepted.local_addr().unwrap();
                let socket = SockRef::from(&accepted);
                let raw = if local.ip().to_canonical().is_ipv6() {
                    socket.original_dst_v6()
                } else {
                    socket.original_dst_v4()
                };
                // A plain socket may return its own tuple or an OS error.
                // Only private conntrack acceptance can prove a NAT target.
                let expected = decode_redir_destination(local, raw);
                match (redir_original_destination(&accepted), expected) {
                    (Ok(actual), Ok(expected)) => assert_eq!(actual, expected),
                    (Err(actual), Err(expected)) => {
                        assert_eq!(actual.kind(), expected.kind());
                        assert_eq!(actual.raw_os_error(), expected.raw_os_error());
                        assert_eq!(actual.to_string(), expected.to_string());
                    }
                    (actual, expected) => panic!("kernel target mismatch: {actual:?}/{expected:?}"),
                }
                client.write_all(b"still-owned").await.unwrap();
                let mut bytes = [0; 11];
                accepted.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"still-owned");
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn redir_getter_uses_ipv4_for_an_accepted_mapped_local_address() {
        timeout(Duration::from_secs(3), async {
            let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).unwrap();
            socket.set_only_v6(false).unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
                .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
                .unwrap();
            socket.listen(1).unwrap();
            let listener = tokio::net::TcpListener::from_std(socket.into()).unwrap();
            let mut client = TcpStream::connect((
                std::net::Ipv4Addr::LOCALHOST,
                listener.local_addr().unwrap().port(),
            ))
            .await
            .unwrap();
            let (mut accepted, _) = listener.accept().await.unwrap();
            let local = accepted.local_addr().unwrap();
            assert!(local.is_ipv6());
            assert!(local.ip().to_canonical().is_ipv4());
            let expected =
                decode_redir_destination(local, SockRef::from(&accepted).original_dst_v4());
            match (redir_original_destination(&accepted), expected) {
                (Ok(actual), Ok(expected)) => assert_eq!(actual, expected),
                (Err(actual), Err(expected)) => {
                    assert_eq!(actual.kind(), expected.kind());
                    assert_eq!(actual.raw_os_error(), expected.raw_os_error());
                    assert_eq!(actual.to_string(), expected.to_string());
                }
                (actual, expected) => {
                    panic!("mapped kernel target mismatch: {actual:?}/{expected:?}")
                }
            }
            client.write_all(b"mapped-owned").await.unwrap();
            let mut bytes = [0; 12];
            accepted.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"mapped-owned");
        })
        .await
        .unwrap();
    }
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
