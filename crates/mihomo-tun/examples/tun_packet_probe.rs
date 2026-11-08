//! One-shot packet probes restricted to a private Linux network namespace.
//! This helper never changes routes, interfaces, firewall rules, or sysctls.

#[cfg(any(target_os = "linux", test))]
mod probe {
    #[cfg(test)]
    mod tests {
        use super::*;
        use smoltcp::wire::{UdpPacket, UdpRepr};

        fn args(mode: &str, source: &str, target: &str) -> Vec<String> {
            let mut values = vec![
                mode,
                "--device",
                "fixture-tun",
                "--source",
                source,
                "--target",
                target,
                "--timeout-ms",
                "1000",
            ];
            if mode == "udp-fragments" {
                values.extend(["--port", "18081"]);
            }
            values.into_iter().map(str::to_owned).collect()
        }

        #[test]
        fn parameters_accept_both_families_and_reject_ambiguous_or_live_targets() {
            for mode in ["icmp", "udp-fragments"] {
                for (source, target) in [("198.18.0.1", "192.0.2.7"), ("fd00::1", "2001:db8::7")] {
                    let options = parse(args(mode, source, target).into_iter()).unwrap();
                    assert!(matches!(options.mode, Mode::Icmp | Mode::UdpFragments));
                    assert_eq!(options.device, "fixture-tun");
                    assert_eq!(options.source, source.parse::<IpAddr>().unwrap());
                    assert_eq!(options.target, target.parse::<IpAddr>().unwrap());
                    assert_eq!(options.timeout, Duration::from_millis(1000));
                    assert_eq!(options.port.is_some(), mode == "udp-fragments");
                }
            }
            for (source, target) in [
                ("198.18.0.1", "8.8.8.8"),
                ("198.18.0.1", "::1"),
                ("0.0.0.0", "192.0.2.7"),
                ("fd00::1", "fe80::1"),
                ("198.18.0.1", "198.18.0.1"),
            ] {
                assert!(parse(args("icmp", source, target).into_iter()).is_err());
            }
            for (key, value) in [
                ("--device", "lo"),
                ("--device", "../tun"),
                ("--device", "bad\nname"),
                ("--device", "1234567890123456"),
                ("--timeout-ms", "0"),
                ("--timeout-ms", "60001"),
                ("--timeout-ms", "-1"),
            ] {
                let mut values = args("icmp", "198.18.0.1", "192.0.2.7");
                let index = values.iter().position(|arg| arg == key).unwrap();
                values[index + 1] = value.into();
                assert!(parse(values.into_iter()).is_err());
            }
            for tail in [
                vec!["--port", "18081"],
                vec!["--device", "again"],
                vec!["--unknown", "x"],
                vec!["--target"],
            ] {
                let mut values = args("icmp", "198.18.0.1", "192.0.2.7");
                values.extend(tail.into_iter().map(str::to_owned));
                assert!(parse(values.into_iter()).is_err());
            }
            for port in ["0", "65536", "-1"] {
                let mut values = args("udp-fragments", "198.18.0.1", "192.0.2.7");
                *values.last_mut().unwrap() = port.into();
                assert!(parse(values.into_iter()).is_err());
            }
            let mut values = args("udp-fragments", "198.18.0.1", "192.0.2.7");
            values.truncate(values.len() - 2);
            assert!(parse(values.into_iter()).is_err());
            assert!(parse(Vec::<String>::new().into_iter()).is_err());
        }

        #[test]
        fn namespace_guard_requires_a_distinct_device_or_inode_pair() {
            assert!(!private_namespace((1, 10), (1, 10)));
            assert!(private_namespace((1, 11), (1, 10)));
            assert!(private_namespace((2, 10), (1, 10)));
        }

        #[test]
        fn echo_reply_requires_exact_tuple_identifier_sequence_payload_and_checksums() {
            for (source, target) in [("198.18.0.1", "192.0.2.7"), ("fd00::1", "2001:db8::7")] {
                let source: IpAddr = source.parse().unwrap();
                let target: IpAddr = target.parse().unwrap();
                let reply = echo(target, source, true, 0x1234, 7).unwrap();
                let wire = if source.is_ipv4() {
                    ip_packet(target, source, IpProtocol::Icmp, &reply).unwrap()
                } else {
                    reply.clone()
                };
                assert!(valid_echo(&wire, target, source, target, 0x1234, 7));
                assert!(!valid_echo(&wire, source, source, target, 0x1234, 7));
                assert!(!valid_echo(&wire, target, source, target, 0x1235, 7));
                assert!(!valid_echo(&wire, target, source, target, 0x1234, 8));
                assert!(!valid_echo(
                    &wire[..wire.len() - 1],
                    target,
                    source,
                    target,
                    0x1234,
                    7
                ));
                let mut corrupt = wire.clone();
                *corrupt.last_mut().unwrap() ^= 1;
                assert!(!valid_echo(&corrupt, target, source, target, 0x1234, 7));
                let request = echo(target, source, false, 0x1234, 7).unwrap();
                let request = if source.is_ipv4() {
                    ip_packet(target, source, IpProtocol::Icmp, &request).unwrap()
                } else {
                    request
                };
                assert!(!valid_echo(&request, target, source, target, 0x1234, 7));
                let mut altered = reply.clone();
                *altered.last_mut().unwrap() ^= 1;
                let altered = match (source, target) {
                    (IpAddr::V4(_), IpAddr::V4(_)) => {
                        Icmpv4Packet::new_unchecked(altered.as_mut_slice()).fill_checksum();
                        ip_packet(target, source, IpProtocol::Icmp, &altered).unwrap()
                    }
                    (IpAddr::V6(source), IpAddr::V6(target)) => {
                        Icmpv6Packet::new_unchecked(altered.as_mut_slice())
                            .fill_checksum(&target, &source);
                        altered
                    }
                    _ => unreachable!(),
                };
                assert!(!valid_echo(&altered, target, source, target, 0x1234, 7));
                if source.is_ipv6() {
                    let framed = ip_packet(target, source, IpProtocol::Icmpv6, &reply).unwrap();
                    assert!(valid_echo(&framed, target, source, target, 0x1234, 7));
                }
            }
        }

        #[test]
        fn fragments_are_aligned_bounded_reassemble_in_reverse_and_preserve_udp_checksum() {
            for (source, target) in [
                ("198.18.0.1:32123", "192.0.2.7:18081"),
                ("[fd00::1]:32123", "[2001:db8::7]:18081"),
            ] {
                let source: SocketAddr = source.parse().unwrap();
                let target: SocketAddr = target.parse().unwrap();
                let fragments = udp_fragments(source, target, 0x12345678).unwrap();
                assert!(fragments.len() > 1 && fragments.len() <= MAX_FILTERED);
                let mut reassembled = vec![0; UDP_SIZE + 8];
                let mut coverage = vec![false; UDP_SIZE + 8];
                for (index, fragment) in fragments.iter().enumerate().rev() {
                    assert!(fragment.len() <= FRAGMENT_MTU);
                    let (offset, more, data) = if source.is_ipv4() {
                        let packet = Ipv4Packet::new_checked(fragment.as_slice()).unwrap();
                        assert!(packet.verify_checksum());
                        assert_eq!(packet.ident(), 0x5678);
                        assert_eq!(IpAddr::V4(packet.src_addr()), source.ip());
                        assert_eq!(IpAddr::V4(packet.dst_addr()), target.ip());
                        (
                            usize::from(packet.frag_offset()),
                            packet.more_frags(),
                            packet.payload(),
                        )
                    } else {
                        let ip = Ipv6Packet::new_checked(fragment.as_slice()).unwrap();
                        assert_eq!(ip.next_header(), IpProtocol::Ipv6Frag);
                        let header =
                            etherparse::Ipv6FragmentHeaderSlice::from_slice(ip.payload()).unwrap();
                        assert_eq!(header.identification(), 0x12345678);
                        assert_eq!(header.next_header(), etherparse::IpNumber::UDP);
                        (
                            usize::from(header.fragment_offset().value()) * 8,
                            header.more_fragments(),
                            &ip.payload()[8..],
                        )
                    };
                    assert_eq!(more, index + 1 != fragments.len());
                    assert_eq!(offset % 8, 0);
                    if more {
                        assert_eq!(data.len() % 8, 0);
                    }
                    for covered in &mut coverage[offset..offset + data.len()] {
                        assert!(!*covered);
                        *covered = true;
                    }
                    reassembled[offset..offset + data.len()].copy_from_slice(data);
                }
                assert!(coverage.into_iter().all(|covered| covered));
                let packet = UdpPacket::new_checked(reassembled.as_slice()).unwrap();
                let udp = UdpRepr::parse(
                    &packet,
                    &source.ip().into(),
                    &target.ip().into(),
                    &ChecksumCapabilities::default(),
                )
                .unwrap();
                assert_eq!(udp.src_port, source.port());
                assert_eq!(udp.dst_port, target.port());
                assert_eq!(packet.payload(), payload(UDP_SIZE));
                *reassembled.last_mut().unwrap() ^= 1;
                let packet = UdpPacket::new_checked(reassembled.as_slice()).unwrap();
                assert!(UdpRepr::parse(
                    &packet,
                    &source.ip().into(),
                    &target.ip().into(),
                    &ChecksumCapabilities::default()
                )
                .is_err());
            }
        }

        #[test]
        fn fragment_endpoints_are_same_family_nonzero_ports_and_ipv4_id_is_nonzero() {
            let source: SocketAddr = "198.18.0.1:32123".parse().unwrap();
            for target in ["[fd00::1]:18081", "192.0.2.7:0"] {
                assert!(udp_fragments(source, target.parse().unwrap(), 1).is_err());
            }
            let fragments = udp_fragments(source, "192.0.2.7:18081".parse().unwrap(), 0).unwrap();
            for fragment in fragments {
                assert_eq!(
                    Ipv4Packet::new_checked(fragment.as_slice())
                        .unwrap()
                        .ident(),
                    1
                );
            }
        }

        #[test]
        fn fnv_hash_has_a_stable_algorithm_and_payload_length_is_exact() {
            assert_eq!(hash(b""), 0xcbf29ce484222325);
            assert_eq!(hash(b"hello"), 0xa430d84680aabd0b);
            assert_eq!(payload(UDP_SIZE).len(), 8192);
            assert_eq!(payload(ICMP_SIZE).len(), 64);
        }
    }

    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::time::Duration;

    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv4Packet, Ipv4Repr,
        Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr,
    };

    const ICMP_SIZE: usize = 64;
    const UDP_SIZE: usize = 8192;
    const FRAGMENT_MTU: usize = 1280;
    const MAX_FILTERED: usize = 64;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Icmp,
        UdpFragments,
    }

    struct Options {
        mode: Mode,
        device: String,
        source: IpAddr,
        target: IpAddr,
        port: Option<u16>,
        timeout: Duration,
    }

    fn invalid() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid probe parameters")
    }
    fn malformed() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, "invalid probe packet")
    }

    fn parse(mut args: impl Iterator<Item = String>) -> io::Result<Options> {
        let mode = match args.next().as_deref() {
            Some("icmp") => Mode::Icmp,
            Some("udp-fragments") => Mode::UdpFragments,
            _ => return Err(invalid()),
        };
        let (mut device, mut source, mut target, mut port, mut timeout) =
            (None, None, None, None, None);
        while let Some(key) = args.next() {
            let value = args.next().ok_or_else(invalid)?;
            match key.as_str() {
                "--device" if device.is_none() => device = Some(value),
                "--source" if source.is_none() => {
                    source = Some(value.parse::<IpAddr>().map_err(|_| invalid())?)
                }
                "--target" if target.is_none() => {
                    target = Some(value.parse::<IpAddr>().map_err(|_| invalid())?)
                }
                "--port" if port.is_none() => {
                    port = Some(value.parse::<u16>().map_err(|_| invalid())?)
                }
                "--timeout-ms" if timeout.is_none() => {
                    timeout = Some(value.parse::<u64>().map_err(|_| invalid())?)
                }
                _ => return Err(invalid()),
            }
        }
        let device = device.ok_or_else(invalid)?;
        let source = source.ok_or_else(invalid)?;
        let target = target.ok_or_else(invalid)?;
        let timeout = timeout.ok_or_else(invalid)?;
        if device.is_empty()
            || device.len() > 15
            || matches!(device.as_str(), "lo" | "." | "..")
            || !device
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
            || !synthetic(source)
            || !synthetic(target)
            || source.is_ipv4() != target.is_ipv4()
            || source == target
            || !(1..=60000).contains(&timeout)
            || match mode {
                Mode::Icmp => port.is_some(),
                Mode::UdpFragments => port.is_none_or(|port| port == 0),
            }
        {
            return Err(invalid());
        }
        Ok(Options {
            mode,
            device,
            source,
            target,
            port,
            timeout: Duration::from_millis(timeout),
        })
    }

    fn synthetic(address: IpAddr) -> bool {
        match address {
            IpAddr::V4(address) => {
                let [a, b, c, _] = address.octets();
                a == 10
                    || (a == 172 && (16..=31).contains(&b))
                    || (a == 192 && b == 168)
                    || (a == 198 && (18..=19).contains(&b))
                    || (a == 192 && b == 0 && c == 2)
                    || (a == 198 && b == 51 && c == 100)
                    || (a == 203 && b == 0 && c == 113)
            }
            IpAddr::V6(address) => {
                let bytes = address.octets();
                bytes[0] & 0xfe == 0xfc || bytes[..4] == [0x20, 0x01, 0x0d, 0xb8]
            }
        }
    }

    fn private_namespace(current: (u64, u64), initial: (u64, u64)) -> bool {
        current != initial
    }

    fn payload(size: usize) -> Vec<u8> {
        (0..size)
            .map(|index| ((index * 17 + 3) % 251) as u8)
            .collect()
    }
    fn hash(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf29ce484222325, |state, byte| {
            (state ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
        })
    }

    fn echo(
        source: IpAddr,
        target: IpAddr,
        reply: bool,
        ident: u16,
        seq_no: u16,
    ) -> io::Result<Vec<u8>> {
        let data = payload(ICMP_SIZE);
        let mut bytes = vec![0; 8 + ICMP_SIZE];
        match (source, target) {
            (IpAddr::V4(_), IpAddr::V4(_)) => {
                let repr = if reply {
                    Icmpv4Repr::EchoReply {
                        ident,
                        seq_no,
                        data: &data,
                    }
                } else {
                    Icmpv4Repr::EchoRequest {
                        ident,
                        seq_no,
                        data: &data,
                    }
                };
                repr.emit(
                    &mut Icmpv4Packet::new_unchecked(bytes.as_mut_slice()),
                    &ChecksumCapabilities::default(),
                );
            }
            (IpAddr::V6(source), IpAddr::V6(target)) => {
                let repr = if reply {
                    Icmpv6Repr::EchoReply {
                        ident,
                        seq_no,
                        data: &data,
                    }
                } else {
                    Icmpv6Repr::EchoRequest {
                        ident,
                        seq_no,
                        data: &data,
                    }
                };
                repr.emit(
                    &source,
                    &target,
                    &mut Icmpv6Packet::new_unchecked(bytes.as_mut_slice()),
                    &ChecksumCapabilities::default(),
                );
            }
            _ => return Err(invalid()),
        }
        Ok(bytes)
    }

    fn ip_packet(
        source: IpAddr,
        target: IpAddr,
        protocol: IpProtocol,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        let header = if source.is_ipv4() { 20 } else { 40 };
        let mut bytes = vec![0; header + payload.len()];
        match (source, target) {
            (IpAddr::V4(source), IpAddr::V4(target)) => {
                Ipv4Repr {
                    src_addr: source,
                    dst_addr: target,
                    next_header: protocol,
                    payload_len: payload.len(),
                    hop_limit: 64,
                }
                .emit(
                    &mut Ipv4Packet::new_unchecked(&mut bytes[..20]),
                    &ChecksumCapabilities::default(),
                );
            }
            (IpAddr::V6(source), IpAddr::V6(target)) => {
                Ipv6Repr {
                    src_addr: source,
                    dst_addr: target,
                    next_header: protocol,
                    payload_len: payload.len(),
                    hop_limit: 64,
                }
                .emit(&mut Ipv6Packet::new_unchecked(&mut bytes[..40]));
            }
            _ => return Err(invalid()),
        }
        bytes[header..].copy_from_slice(payload);
        Ok(bytes)
    }

    fn valid_echo(
        bytes: &[u8],
        peer: IpAddr,
        source: IpAddr,
        target: IpAddr,
        ident: u16,
        seq: u16,
    ) -> bool {
        if peer != target {
            return false;
        }
        let data = payload(ICMP_SIZE);
        match (source, target) {
            (IpAddr::V4(source), IpAddr::V4(target)) => {
                let Ok(ip) = Ipv4Packet::new_checked(bytes) else {
                    return false;
                };
                if ip.src_addr() != target
                    || ip.dst_addr() != source
                    || ip.next_header() != IpProtocol::Icmp
                    || usize::from(ip.total_len()) != bytes.len()
                    || !ip.verify_checksum()
                    || ip.more_frags()
                    || ip.frag_offset() != 0
                {
                    return false;
                }
                let Ok(packet) = Icmpv4Packet::new_checked(ip.payload()) else {
                    return false;
                };
                matches!(Icmpv4Repr::parse(&packet, &ChecksumCapabilities::default()), Ok(Icmpv4Repr::EchoReply {ident: actual, seq_no, data: actual_data}) if actual == ident && seq_no == seq && actual_data == data)
            }
            (IpAddr::V6(source), IpAddr::V6(target)) => {
                // Linux raw ICMPv6 receives only ICMP bytes; accept an explicitly
                // checked IPv6 wrapper as well, without guessing offsets.
                let bytes = if bytes.first().is_some_and(|byte| byte >> 4 == 6) {
                    let Ok(ip) = Ipv6Packet::new_checked(bytes) else {
                        return false;
                    };
                    if ip.src_addr() != target
                        || ip.dst_addr() != source
                        || ip.next_header() != IpProtocol::Icmpv6
                        || 40 + usize::from(ip.payload_len()) != bytes.len()
                    {
                        return false;
                    }
                    ip.payload()
                } else {
                    bytes
                };
                let Ok(packet) = Icmpv6Packet::new_checked(bytes) else {
                    return false;
                };
                matches!(Icmpv6Repr::parse(&target, &source, &packet, &ChecksumCapabilities::default()), Ok(Icmpv6Repr::EchoReply {ident: actual, seq_no, data: actual_data}) if actual == ident && seq_no == seq && actual_data == data)
            }
            _ => false,
        }
    }

    fn udp_fragments(source: SocketAddr, target: SocketAddr, id: u32) -> io::Result<Vec<Vec<u8>>> {
        if source.is_ipv4() != target.is_ipv4() || source.port() == 0 || target.port() == 0 {
            return Err(invalid());
        }
        let data = payload(UDP_SIZE);
        let mut udp = vec![0; 8 + data.len()];
        UdpRepr {
            src_port: source.port(),
            dst_port: target.port(),
        }
        .emit(
            &mut UdpPacket::new_unchecked(udp.as_mut_slice()),
            &source.ip().into(),
            &target.ip().into(),
            data.len(),
            |output| output.copy_from_slice(&data),
            &ChecksumCapabilities::default(),
        );
        let overhead = if source.is_ipv4() { 20 } else { 48 };
        let stride = (FRAGMENT_MTU - overhead) / 8 * 8;
        let mut fragments = Vec::new();
        for (index, chunk) in udp.chunks(stride).enumerate() {
            if fragments.len() >= MAX_FILTERED {
                return Err(malformed());
            }
            let offset = index * stride;
            let more = offset + chunk.len() < udp.len();
            let bytes = if source.is_ipv4() {
                let mut bytes = ip_packet(source.ip(), target.ip(), IpProtocol::Udp, chunk)?;
                let mut header = Ipv4Packet::new_unchecked(bytes.as_mut_slice());
                header.set_ident((id as u16).max(1));
                header.set_dont_frag(false);
                header.set_more_frags(more);
                header.set_frag_offset(offset as u16);
                header.fill_checksum();
                bytes
            } else {
                let header = etherparse::Ipv6FragmentHeader {
                    next_header: etherparse::IpNumber::UDP,
                    fragment_offset: etherparse::IpFragOffset::try_from((offset / 8) as u16)
                        .map_err(|_| malformed())?,
                    more_fragments: more,
                    identification: id,
                };
                let mut payload = Vec::with_capacity(8 + chunk.len());
                payload.extend_from_slice(&header.to_bytes());
                payload.extend_from_slice(chunk);
                ip_packet(source.ip(), target.ip(), IpProtocol::Ipv6Frag, &payload)?
            };
            fragments.push(bytes);
        }
        Ok(fragments)
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use std::io::IoSliceMut;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        use std::time::Instant;

        use nix::sys::socket::{recvmsg, MsgFlags, SockaddrIn, SockaddrIn6};
        use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};

        pub(super) fn ensure_namespace() -> io::Result<()> {
            let current = std::fs::metadata("/proc/self/ns/net")?;
            let initial = std::fs::metadata("/proc/1/ns/net")?;
            if private_namespace(
                (current.dev(), current.ino()),
                (initial.dev(), initial.ino()),
            ) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "private network namespace required",
                ))
            }
        }

        fn remaining(deadline: Instant) -> io::Result<Duration> {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|time| !time.is_zero())
                .ok_or_else(|| io::ErrorKind::TimedOut.into())
        }

        fn raw(options: &Options, protocol: Protocol) -> io::Result<Socket> {
            let address = SocketAddr::new(options.source, 0);
            let socket = Socket::new(Domain::for_address(address), Type::RAW, Some(protocol))?;
            socket.bind_device(Some(options.device.as_bytes()))?;
            socket.bind(&SockAddr::from(address))?;
            Ok(socket)
        }

        fn send_once(
            socket: &Socket,
            bytes: &[u8],
            destination: IpAddr,
            deadline: Instant,
        ) -> io::Result<()> {
            ensure_namespace()?;
            socket.set_write_timeout(Some(remaining(deadline)?))?;
            let sent = socket.send_to(bytes, &SockAddr::from(SocketAddr::new(destination, 0)))?;
            if sent != bytes.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            remaining(deadline)?;
            Ok(())
        }

        fn receive_raw(
            socket: &Socket,
            bytes: &mut [u8],
            v4: bool,
        ) -> io::Result<(usize, Option<IpAddr>)> {
            let mut slices = [IoSliceMut::new(bytes)];
            if v4 {
                recvmsg::<SockaddrIn>(socket.as_raw_fd(), &mut slices, None, MsgFlags::MSG_TRUNC)
                    .map(|message| {
                        (
                            message.bytes,
                            message.address.map(|peer| IpAddr::V4(peer.ip())),
                        )
                    })
                    .map_err(|error| io::Error::from_raw_os_error(error as i32))
            } else {
                recvmsg::<SockaddrIn6>(socket.as_raw_fd(), &mut slices, None, MsgFlags::MSG_TRUNC)
                    .map(|message| {
                        (
                            message.bytes,
                            message.address.map(|peer| IpAddr::V6(peer.ip())),
                        )
                    })
                    .map_err(|error| io::Error::from_raw_os_error(error as i32))
            }
        }

        fn icmp(options: &Options, deadline: Instant, id: u16) -> io::Result<usize> {
            let socket = raw(
                options,
                if options.source.is_ipv4() {
                    Protocol::ICMPV4
                } else {
                    Protocol::ICMPV6
                },
            )?;
            let packet = echo(options.source, options.target, false, id, 1)?;
            // ICMPv6's checksum is constructed using the bound source and target
            // pseudo-header. Linux may calculate the same checksum on raw send.
            send_once(&socket, &packet, options.target, deadline)?;
            let mut buffer = vec![0; 65575];
            for _ in 0..MAX_FILTERED {
                socket.set_read_timeout(Some(remaining(deadline)?))?;
                let (length, peer) = receive_raw(&socket, &mut buffer, options.source.is_ipv4())?;
                remaining(deadline)?;
                if length <= buffer.len()
                    && peer.is_some_and(|peer| {
                        valid_echo(
                            &buffer[..length],
                            peer,
                            options.source,
                            options.target,
                            id,
                            1,
                        )
                    })
                {
                    return Ok(ICMP_SIZE);
                }
            }
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ICMP packet filter budget exhausted",
            ))
        }

        fn udp(options: &Options, deadline: Instant, id: u32) -> io::Result<usize> {
            let receiver = std::net::UdpSocket::bind(SocketAddr::new(options.source, 0))?;
            SockRef::from(&receiver).bind_device(Some(options.device.as_bytes()))?;
            let source = receiver.local_addr()?;
            let target = SocketAddr::new(options.target, options.port.ok_or_else(invalid)?);
            let fragments = udp_fragments(source, target, id)?;
            // IPPROTO_RAW plus HDRINCL transmits the already-checksummed UDP
            // bytes unchanged, including our explicitly emitted fragment headers.
            let socket = raw(options, Protocol::from(255))?;
            if options.source.is_ipv4() {
                socket.set_header_included_v4(true)?;
            } else {
                socket.set_header_included_v6(true)?;
            }
            for fragment in fragments.iter().rev() {
                send_once(&socket, fragment, options.target, deadline)?;
            }
            let expected = payload(UDP_SIZE);
            let mut bytes = vec![0; UDP_SIZE + 1];
            for _ in 0..MAX_FILTERED {
                receiver.set_read_timeout(Some(remaining(deadline)?))?;
                let (length, peer) = receiver.recv_from(&mut bytes)?;
                remaining(deadline)?;
                if peer == target && length == expected.len() && bytes[..length] == expected {
                    return Ok(UDP_SIZE);
                }
            }
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDP packet filter budget exhausted",
            ))
        }

        pub(super) fn run(options: &Options) -> io::Result<usize> {
            let deadline = Instant::now() + options.timeout;
            let mut random = [0; 4];
            getrandom::fill(&mut random)
                .map_err(|_| io::Error::other("probe random identifier unavailable"))?;
            let id = u32::from_be_bytes(random);
            match options.mode {
                Mode::Icmp => icmp(options, deadline, id as u16),
                Mode::UdpFragments => udp(options, deadline, id),
            }
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn safe_receive_reports_original_length_for_a_truncated_datagram() {
                let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let address = receiver.local_addr().unwrap();
                receiver
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let socket = Socket::from(receiver);
                let payload = [7; 31];
                sender.send_to(&payload, address).unwrap();
                let mut buffer = [0; 7];
                let (length, source) = receive_raw(&socket, &mut buffer, true).unwrap();
                assert_eq!(length, payload.len());
                assert!(length > buffer.len());
                assert_eq!(source, Some(sender.local_addr().unwrap().ip()));
                assert_eq!(&buffer, &payload[..buffer.len()]);
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn main_code() -> i32 {
        let options = match parse(std::env::args().skip(1)) {
            Ok(options) => options,
            Err(_) => {
                println!("{{\"event\":\"invalid-arguments\",\"size\":0,\"hash\":\"\"}}");
                return 2;
            }
        };
        if linux::ensure_namespace().is_err() {
            println!("{{\"event\":\"namespace-required\",\"size\":0,\"hash\":\"\"}}");
            return 1;
        }
        match linux::run(&options) {
            Ok(size) => {
                let event = match options.mode {
                    Mode::Icmp => "icmp-ok",
                    Mode::UdpFragments => "udp-fragments-ok",
                };
                println!(
                    "{{\"event\":\"{event}\",\"size\":{size},\"hash\":\"fnv1a64:{:016x}\"}}",
                    hash(&payload(size))
                );
                0
            }
            Err(_) => {
                println!("{{\"event\":\"probe-failed\",\"size\":0,\"hash\":\"\"}}");
                1
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(probe::main_code());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("{{\"event\":\"unsupported-platform\",\"size\":0,\"hash\":\"\"}}");
    std::process::exit(1);
}
