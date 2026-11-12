//! Best-effort local process identity. Forwarded hosts have no local process.
//!
//! Linux procfs scans run on Tokio's blocking pool with shared admission. The
//! permit stays inside the blocking job when a waiting connection is cancelled.

use std::borrow::Cow;

use mihomo_common::FlowMetadata;

use crate::RuntimeSnapshot;

impl RuntimeSnapshot {
    pub(crate) async fn prepare_process_flow<'a>(
        &self,
        flow: &'a FlowMetadata,
        provider_needs_process: bool,
    ) -> Cow<'a, FlowMetadata> {
        if flow.process_name.is_some() || (!self.rules.needs_process() && !provider_needs_process) {
            return Cow::Borrowed(flow);
        }
        #[cfg(target_os = "linux")]
        {
            use std::net::SocketAddr;
            use std::sync::{Arc, OnceLock};
            use tokio::sync::Semaphore;

            let (Some(ip), Some(port)) = (flow.source_ip, flow.source_port) else {
                return Cow::Borrowed(flow);
            };
            static ADMISSION: OnceLock<Arc<Semaphore>> = OnceLock::new();
            let admission = ADMISSION.get_or_init(|| Arc::new(Semaphore::new(4)));
            let Ok(permit) = admission.clone().acquire_owned().await else {
                return Cow::Borrowed(flow);
            };
            let source = SocketAddr::new(ip.to_canonical(), port);
            let network = flow.network;
            let name = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                linux::lookup(network, source)
            })
            .await
            .ok()
            .flatten();
            if let Some(name) = name {
                let mut enriched = flow.clone();
                enriched.process_name = Some(name);
                return Cow::Owned(enriched);
            }
        }
        Cow::Borrowed(flow)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::{Path, PathBuf};

    use mihomo_common::Network;

    const MAX_SOCKET_ROWS: usize = 65_536;
    const MAX_PROCESSES: usize = 4096;
    const MAX_FDS: usize = 65_536;

    pub(super) fn lookup(network: Network, source: SocketAddr) -> Option<String> {
        let source = SocketAddr::new(source.ip().to_canonical(), source.port());
        // In particular, never attribute a forwarded LAN packet to a local
        // wildcard UDP socket which happens to use the same port.
        if source.port() == 0 || source.ip().is_unspecified() {
            return None;
        }
        let local = mihomo_transport::transparent::local_ip_addresses().ok()?;
        if !local.contains(&source.ip()) && !source.ip().is_loopback() {
            return None;
        }
        let inode = socket_inode(network, source)?;
        process_name(inode)
    }

    fn socket_inode(network: Network, source: SocketAddr) -> Option<u64> {
        let protocol = network.as_str();
        let mut found = None;
        let mut inspected_rows = 0;
        for suffix in ["", "6"] {
            let Ok(file) = fs::File::open(format!("/proc/net/{protocol}{suffix}")) else {
                continue;
            };
            for row in BufReader::new(file).lines().skip(1) {
                inspected_rows += 1;
                if inspected_rows > MAX_SOCKET_ROWS {
                    // A truncated scan cannot prove this source tuple is unique.
                    return None;
                }
                let Ok(row) = row else { break };
                let Some((local, state, inode)) = parse_row(&row) else {
                    continue;
                };
                if inode == 0 || (network == Network::Tcp && state == "0A") {
                    continue;
                }
                let local_ip = local.ip().to_canonical();
                if local.port() != source.port()
                    || !(local_ip == source.ip()
                        || (network == Network::Udp && local_ip.is_unspecified()))
                {
                    continue;
                }
                // An ambiguous reused source tuple has no trustworthy identity.
                if found.is_some_and(|previous| previous != inode) {
                    return None;
                }
                found = Some(inode);
            }
        }
        found
    }

    fn parse_row(row: &str) -> Option<(SocketAddr, &str, u64)> {
        let mut fields = row.split_whitespace();
        fields.next()?;
        let local = parse_address(fields.next()?)?;
        fields.next()?;
        let state = fields.next()?;
        let inode = fields.nth(5)?.parse().ok()?;
        Some((local, state, inode))
    }

    fn parse_address(value: &str) -> Option<SocketAddr> {
        let (ip, port) = value.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        let ip = match ip.len() {
            8 => IpAddr::V4(Ipv4Addr::from(
                u32::from_str_radix(ip, 16).ok()?.to_ne_bytes(),
            )),
            32 => {
                let mut bytes = [0; 16];
                for (index, word) in ip.as_bytes().chunks_exact(8).enumerate() {
                    let value = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16).ok()?;
                    bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_ne_bytes());
                }
                IpAddr::V6(Ipv6Addr::from(bytes))
            }
            _ => return None,
        };
        Some(SocketAddr::new(ip, port))
    }

    fn process_name(inode: u64) -> Option<String> {
        let expected = PathBuf::from(format!("socket:[{inode}]"));
        let mut inspected_fds = 0;
        for entry in fs::read_dir("/proc").ok()?.take(MAX_PROCESSES).flatten() {
            let name = entry.file_name();
            if !name.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
                continue;
            }
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                inspected_fds += 1;
                if inspected_fds > MAX_FDS {
                    return None;
                }
                if fs::read_link(fd.path()).ok().as_deref() != Some(expected.as_path()) {
                    continue;
                }
                let executable = fs::read_link(entry.path().join("exe")).ok()?;
                let name = Path::new(&executable).file_name()?.to_str()?;
                if name.len() > 4096 || name.is_empty() {
                    return None;
                }
                // Recheck after reading exe to reduce a process-exit/PID-reuse race.
                if fs::read_link(fd.path()).ok().as_deref() == Some(expected.as_path()) {
                    return Some(name.to_string());
                }
            }
        }
        None
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::net::{TcpListener, TcpStream, UdpSocket};

    use mihomo_common::{Destination, FlowMetadata, Network};
    use mihomo_config::parse_config_str;
    use mihomo_outbound::{DIRECT_ROUTE, REJECT_ROUTE};

    use super::{linux, RuntimeSnapshot};
    use crate::UdpRoute;

    fn executable_basename() -> String {
        std::env::current_exe()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn tcp_source_tuple_supplies_real_process_identity_to_routing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let config = parse_config_str(&format!(
            "rules: ['PROCESS-NAME,{},REJECT', 'MATCH,DIRECT']",
            executable_basename()
        ))
        .unwrap();
        let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
        let flow = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("synthetic.invalid".into()),
            443,
        )
        .with_source_addr(client.local_addr().unwrap());
        let prepared = snapshot.prepare_process_flow(&flow, false).await;
        assert_eq!(
            prepared.process_name.as_deref(),
            Some(executable_basename().as_str())
        );
        assert_eq!(snapshot.rules.resolve(&prepared, None), Some("REJECT"));
        assert_eq!(snapshot.tcp_route(&flow).await.unwrap(), REJECT_ROUTE);
        let remote = flow.clone().with_source_addr(
            format!("192.0.2.99:{}", client.local_addr().unwrap().port())
                .parse()
                .unwrap(),
        );
        assert_eq!(snapshot.tcp_route(&remote).await.unwrap(), DIRECT_ROUTE);
        assert_eq!(flow.process_name, None);
    }

    #[tokio::test]
    async fn udp_source_routes_by_process_but_forwarded_source_falls_through() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(
            linux::lookup(Network::Udp, socket.local_addr().unwrap()),
            Some(executable_basename())
        );
        assert_eq!(
            linux::lookup(
                Network::Udp,
                format!("[::ffff:127.0.0.1]:{}", socket.local_addr().unwrap().port())
                    .parse()
                    .unwrap()
            ),
            Some(executable_basename())
        );
        assert_eq!(
            linux::lookup(
                Network::Udp,
                format!("192.0.2.99:{}", socket.local_addr().unwrap().port())
                    .parse()
                    .unwrap()
            ),
            None
        );
        let config = parse_config_str(&format!(
            "rules: ['PROCESS-NAME,{},REJECT', 'MATCH,DIRECT']",
            executable_basename()
        ))
        .unwrap();
        let snapshot = RuntimeSnapshot::from_config(&config).unwrap();
        let target = "127.0.0.1:53".parse::<std::net::SocketAddr>().unwrap();
        let flow = FlowMetadata::new(Network::Udp, Destination::Ip(target.ip()), target.port())
            .with_source_addr(socket.local_addr().unwrap());
        assert_eq!(snapshot.udp_route(&flow).await.unwrap(), UdpRoute::Drop);
        let remote = flow.with_source_addr(
            format!("192.0.2.99:{}", socket.local_addr().unwrap().port())
                .parse()
                .unwrap(),
        );
        assert_eq!(
            snapshot.udp_route(&remote).await.unwrap(),
            UdpRoute::Direct(target)
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod provider_linux_tests {
    use std::net::{TcpListener, TcpStream, UdpSocket};

    use mihomo_common::{Destination, FlowMetadata, Network};
    use mihomo_config::parse_config_str;
    use mihomo_outbound::REJECT_ROUTE;

    use crate::{RuntimeSnapshot, UdpRoute};

    #[tokio::test]
    async fn classical_provider_process_requirement_identifies_real_tcp_and_udp_sources() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let name = std::env::current_exe()
                .unwrap()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let mut config =
                parse_config_str("rules: ['RULE-SET,processes,REJECT', 'MATCH,DIRECT']").unwrap();
            config.rule_providers = serde_yaml::from_str(&format!(
                "processes: {{type: inline, behavior: classical, payload: [{:?}]}}",
                format!("PROCESS-NAME,{name}")
            ))
            .unwrap();
            let state = RuntimeSnapshot::from_config(&config).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (_accepted, _) = listener.accept().unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let tcp = FlowMetadata::new(
                Network::Tcp,
                Destination::Domain("provider-process.invalid".into()),
                443,
            )
            .with_source_addr(client.local_addr().unwrap());
            let udp = FlowMetadata::new(
                Network::Udp,
                Destination::Domain("provider-process.invalid".into()),
                443,
            )
            .with_source_addr(socket.local_addr().unwrap());
            assert_eq!(state.tcp_route(&tcp).await.unwrap(), REJECT_ROUTE);
            assert!(matches!(
                state.udp_route(&udp).await.unwrap(),
                UdpRoute::Drop
            ));
            assert!(
                state.resolver.get().is_none(),
                "process matching must precede destination DNS"
            );
        })
        .await
        .expect("provider process lookup must remain bounded");
    }
}
