use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const SKIP_PROXY: &str =
    "{name: proxy, type: http, server: 127.0.0.1, port: 9, tls: true, skip-cert-verify: true}";
const VERIFIED_PROXY: &str = "{name: proxy, type: socks5, server: 127.0.0.1, port: 9, tls: true}";
const REALITY_PROXY: &str = "{name: proxy, type: vless, server: 127.0.0.1, port: 9, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, servername: example.test, reality-opts: {public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo}}";

fn with_proxy(mut config: Config, proxy: &str) -> Config {
    config.proxies = parse_config_str(&format!("proxies: [{proxy}]"))
        .unwrap()
        .proxies;
    config
}

#[test]
fn active_dns_tls_roles_require_verified_trust_without_changing_inactive_proxy_policy() {
    for endpoint in ["tls://127.0.0.1:8853", "https://127.0.0.1:8843/dns-query"] {
        for role in [
            "main",
            "proxy",
            "direct",
            "fallback",
            "main-policy",
            "proxy-policy",
        ] {
            let extra = match role {
                "main" => String::new(),
                "proxy" => format!(", proxy-server-nameserver: ['{endpoint}']"),
                "direct" => format!(", direct-nameserver: ['{endpoint}']"),
                "fallback" => format!(", fallback: ['{endpoint}'], fallback-filter: {{geoip: false}}"),
                "main-policy" => format!(", nameserver-policy: {{selected.shared.test: '{endpoint}'}}"),
                "proxy-policy" => format!(", proxy-server-nameserver: ['127.0.0.1:9'], proxy-server-nameserver-policy: {{selected.shared.test: '{endpoint}'}}"),
                _ => unreachable!(),
            };
            let config = configuration(
                if role == "main" {
                    endpoint
                } else {
                    "127.0.0.1:9"
                },
                &extra,
            );
            for (proxy, expected) in [
                ("", None),
                (SKIP_PROXY, Some(false)),
                (VERIFIED_PROXY, Some(true)),
                (REALITY_PROXY, None),
            ] {
                let active = with_proxy(config.clone(), proxy);
                let snapshot = RuntimeSnapshot::from_config(&active).unwrap();
                assert!(snapshot.unsupported_proxies().is_empty(), "{role}");
                assert_eq!(
                    snapshot.tls_requirement(),
                    Some(true),
                    "{endpoint}/{role}/{proxy}"
                );
                assert!(snapshot.tls.get().is_none());

                let mut inactive = active;
                inactive.dns.enable = false;
                let snapshot = RuntimeSnapshot::from_config(&inactive).unwrap();
                assert_eq!(
                    snapshot.tls_requirement(),
                    expected,
                    "disabled/{role}/{proxy}"
                );
                assert!(snapshot.tls.get().is_none());
                let plain = RuntimeSnapshot::from_config(&with_proxy(
                    configuration("127.0.0.1:9", ""),
                    proxy,
                ))
                .unwrap();
                assert_eq!(plain.tls_requirement(), expected, "plain/{proxy}");
                assert!(plain.tls.get().is_none());
            }
        }
    }
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-shared-tls-core-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A rejected client certificate policy is a normal fixture result, not a
/// spawned task panic that could obscure which trust owner the runtime used.
struct OwnedTlsPeer {
    address: SocketAddr,
    task: Option<JoinHandle<io::Result<()>>>,
}
impl OwnedTlsPeer {
    async fn start(acceptor: TlsAcceptor) -> Self {
        Self::start_with(acceptor, |mut stream| async move {
            let length = usize::from(stream.read_u16().await?);
            if !(12..=4096).contains(&length) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "synthetic DoT request length invalid",
                ));
            }
            let mut bytes = vec![0; length];
            stream.read_exact(&mut bytes).await?;
            let request = Message::from_vec(&bytes).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "synthetic DoT request invalid")
            })?;
            let bytes = response(&request, ANSWER).to_vec().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "synthetic DoT response invalid")
            })?;
            let prefix = u16::try_from(bytes.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "synthetic DoT response length invalid",
                )
            })?;
            stream.write_all(&prefix.to_be_bytes()).await?;
            stream.write_all(&bytes).await?;
            stream.shutdown().await
        })
        .await
    }

    async fn start_doh(acceptor: TlsAcceptor, expected: Message) -> Self {
        Self::start_with(acceptor, move |mut stream| async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                if head.len() == 8192 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "synthetic DoH header limit exceeded"));
                }
                head.push(stream.read_u8().await?);
            }
            if !head.starts_with(b"GET /dns-query?dns=") || stream.get_ref().1.alpn_protocol().is_some() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "synthetic DoH HTTP/1 request invalid"));
            }
            let bytes = response(&expected, ANSWER).to_vec().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "synthetic DoH response invalid"))?;
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).as_bytes()).await?;
            stream.write_all(&bytes).await?;
            stream.shutdown().await
        }).await
    }

    async fn start_with<F, Fut>(acceptor: TlsAcceptor, serve: F) -> Self
    where
        F: FnOnce(tokio_rustls::server::TlsStream<TcpStream>) -> Fut + Send + 'static,
        Fut: Future<Output = io::Result<()>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await?;
            serve(acceptor.accept(socket).await?).await
        });
        Self {
            address,
            task: Some(task),
        }
    }
    async fn finish(mut self) -> io::Result<()> {
        self.task
            .take()
            .unwrap()
            .await
            .map_err(|_| io::Error::other("synthetic DoT owner failed"))?
    }
}
impl Drop for OwnedTlsPeer {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[tokio::test]
async fn dns_initialization_uses_the_snapshots_test_ca_for_real_dot_with_and_without_router() {
    bounded(async {
        for routed in [false, true] {
            let directory = Directory::new();
            let (tls, acceptor) = material();
            let peer = OwnedTlsPeer::start(acceptor).await;
            let mut config = with_proxy(
                configuration(&format!("tls://{}", peer.address), ""),
                SKIP_PROXY,
            );
            config.dns.respect_rules = routed;
            let bootstrap = if routed {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                config.dns.proxy_server_nameserver = vec![socket.local_addr().unwrap().to_string()];
                Some(socket)
            } else {
                None
            };
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            assert!(snapshot.tls.set(Ok(tls.as_ref().clone())).is_ok());
            if routed {
                snapshot.initialize_dns_with_router(&directory.0).unwrap();
            } else {
                snapshot.initialize_dns(&directory.0).unwrap();
            }
            let answer = snapshot
                .dns_runtime()
                .unwrap()
                .unwrap()
                .answer(request("owned.shared-tls.test.", 0x4477))
                .await;
            let served = peer.finish().await;
            snapshot.shutdown_resolver().await;
            assert_answer(
                answer.expect("DNS must trust the snapshot-owned synthetic CA"),
                0x4477,
                ANSWER,
            );
            served.unwrap();
            assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 0);
            if let Some(socket) = bootstrap {
                assert_eq!(
                    socket.try_recv(&mut [0; 1]).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn dns_initialization_preserves_cached_tls_failure_before_creating_persistence() {
    bounded(async {
        for routed in [false, true] {
            let directory = Directory::new();
            let mut config = configuration("tls://127.0.0.1:8853", "");
            config.dns.enhanced_mode = Some("fake-ip".into());
            config.profile.store_fake_ip = true;
            config.dns.respect_rules = routed;
            let bootstrap = if routed {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                config.dns.proxy_server_nameserver = vec![socket.local_addr().unwrap().to_string()];
                Some(socket)
            } else {
                None
            };
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            assert!(snapshot
                .tls
                .set(Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "synthetic-secret"
                )))
                .is_ok());
            let mut observed = Vec::new();
            for _ in 0..2 {
                let result = if routed {
                    snapshot.initialize_dns_with_router(&directory.0)
                } else {
                    snapshot.initialize_dns(&directory.0)
                };
                observed.push(result.err().map(|error| (error.kind(), error.to_string())));
            }
            let files = std::fs::read_dir(&directory.0).unwrap().count();
            snapshot.shutdown_resolver().await;
            for result in observed {
                let (kind, message) =
                    result.expect("DNS must reuse this generation's cached TLS failure");
                assert_eq!(kind, io::ErrorKind::PermissionDenied);
                assert!(!message.contains("synthetic-secret"));
            }
            assert_eq!(
                files, 0,
                "TLS preparation failure must precede Fake-IP cache creation"
            );
            if let Some(socket) = bootstrap {
                assert_eq!(
                    socket.try_recv(&mut [0; 1]).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    })
    .await;
}

#[test]
fn tls_factory_is_lazy_and_receives_the_exact_combined_verification_requirement() {
    for proxy in ["", REALITY_PROXY] {
        let snapshot =
            RuntimeSnapshot::from_config(&with_proxy(configuration("127.0.0.1:9", ""), proxy))
                .unwrap();
        for _ in 0..2 {
            snapshot
                .initialize_tls_with(|_| panic!("plain/Reality must not invoke TLS factory"))
                .unwrap();
        }
        assert!(snapshot.tls.get().is_none());
    }
    let template = TlsClient::from_roots(RootCertStore::empty()).unwrap();
    for (main, proxy, expected) in [
        ("127.0.0.1:9", SKIP_PROXY, false),
        ("127.0.0.1:9", VERIFIED_PROXY, true),
        ("tls://127.0.0.1:8853", SKIP_PROXY, true),
        ("https://127.0.0.1:8843/dns-query", REALITY_PROXY, true),
    ] {
        let snapshot =
            RuntimeSnapshot::from_config(&with_proxy(configuration(main, ""), proxy)).unwrap();
        let calls = AtomicUsize::new(0);
        for _ in 0..2 {
            snapshot
                .initialize_tls_with(|verified| {
                    assert_eq!(verified, expected);
                    calls.fetch_add(1, Ordering::Relaxed);
                    Ok(template.clone())
                })
                .unwrap();
        }
        snapshot.initialize_tls().unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn tls_factory_success_and_failure_are_single_flight_for_repeated_and_concurrent_callers() {
    let template = TlsClient::from_roots(RootCertStore::empty()).unwrap();
    for failing in [false, true] {
        for concurrent in [false, true] {
            let snapshot = RuntimeSnapshot::from_config(&with_proxy(
                configuration("127.0.0.1:9", ""),
                VERIFIED_PROXY,
            ))
            .unwrap();
            let calls = AtomicUsize::new(0);
            let initialize = || {
                snapshot
                    .initialize_tls_with(|verified| {
                        assert!(verified);
                        calls.fetch_add(1, Ordering::Relaxed);
                        if failing {
                            Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "synthetic-secret",
                            ))
                        } else {
                            Ok(template.clone())
                        }
                    })
                    .map_err(|error| (error.kind(), error.to_string()))
            };
            let results = if concurrent {
                let entered = std::sync::Barrier::new(8);
                std::thread::scope(|scope| {
                    let jobs = (0..8)
                        .map(|_| {
                            scope.spawn(|| {
                                entered.wait();
                                initialize()
                            })
                        })
                        .collect::<Vec<_>>();
                    jobs.into_iter()
                        .map(|job| job.join().unwrap())
                        .collect::<Vec<_>>()
                })
            } else {
                (0..8).map(|_| initialize()).collect()
            };
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            for result in results {
                if failing {
                    assert_eq!(
                        result,
                        Err((
                            io::ErrorKind::PermissionDenied,
                            "cannot initialize runtime TLS client".to_owned()
                        ))
                    );
                } else {
                    result.unwrap();
                }
            }
            let repeated =
                snapshot.initialize_tls_with(|_| panic!("cached TLS outcome must not be replaced"));
            assert_eq!(repeated.is_err(), failing);
            if let Err(error) = repeated {
                assert_eq!(error.to_string(), "cannot initialize runtime TLS client");
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
        }
    }
}

#[tokio::test]
async fn injected_ca_is_not_overwritten_by_tls_or_dns_initialization_in_either_order() {
    bounded(async {
        for dns_first in [false, true] {
            let directory = Directory::new();
            let (tls, acceptor) = material();
            let peer = OwnedTlsPeer::start(acceptor).await;
            let config = with_proxy(
                configuration(&format!("tls://{}", peer.address), ""),
                SKIP_PROXY,
            );
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            let calls = AtomicUsize::new(0);
            snapshot
                .initialize_tls_with(|verified| {
                    assert!(verified);
                    calls.fetch_add(1, Ordering::Relaxed);
                    Ok(tls.as_ref().clone())
                })
                .unwrap();
            if dns_first {
                snapshot.initialize_dns_with_router(&directory.0).unwrap();
                snapshot.initialize_tls().unwrap();
            } else {
                snapshot.initialize_tls().unwrap();
                snapshot.initialize_dns_with_router(&directory.0).unwrap();
            }
            snapshot
                .initialize_tls_with(|_| panic!("injected trust must remain authoritative"))
                .unwrap();
            let answer = snapshot
                .dns_runtime()
                .unwrap()
                .unwrap()
                .answer(request("ordered.shared-tls.test.", 0x5511))
                .await;
            let served = peer.finish().await;
            snapshot.shutdown_resolver().await;
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            assert_answer(answer.unwrap(), 0x5511, ANSWER);
            served.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn candidate_generations_initialize_independent_factories_and_dot_trust_stores() {
    bounded(async {
        for correct_candidate_ca in [false, true] {
            let directory = Directory::new();
            let (old_tls, old_acceptor) = material();
            let (new_tls, new_acceptor) = material();
            let old_peer = OwnedTlsPeer::start(old_acceptor).await;
            let new_peer = OwnedTlsPeer::start(new_acceptor).await;
            let old_config = configuration(&format!("tls://{}", old_peer.address), "");
            let generations = RuntimeGenerations::from_config(&old_config).unwrap();
            let old = generations.pin().unwrap();
            let old_calls = AtomicUsize::new(0);
            old.snapshot()
                .initialize_tls_with(|verified| {
                    assert!(verified);
                    old_calls.fetch_add(1, Ordering::Relaxed);
                    Ok(old_tls.as_ref().clone())
                })
                .unwrap();
            old.snapshot()
                .initialize_dns_with_router(&directory.0)
                .unwrap();
            let new_config = configuration(&format!("tls://{}", new_peer.address), "");
            let candidate = generations.compile_candidate(&new_config).unwrap();
            let new_calls = AtomicUsize::new(0);
            candidate
                .snapshot()
                .initialize_tls_with(|verified| {
                    assert!(verified);
                    new_calls.fetch_add(1, Ordering::Relaxed);
                    Ok(if correct_candidate_ca {
                        new_tls.as_ref().clone()
                    } else {
                        old_tls.as_ref().clone()
                    })
                })
                .unwrap();
            candidate
                .snapshot()
                .initialize_dns_with_router_from(old.snapshot(), &directory.0)
                .unwrap();
            let new_answer = candidate
                .snapshot()
                .dns_runtime()
                .unwrap()
                .unwrap()
                .answer(request("new-ca.shared-tls.test.", 0x5522))
                .await;
            let new_served = new_peer.finish().await;
            let old_answer = old
                .snapshot()
                .dns_runtime()
                .unwrap()
                .unwrap()
                .answer(request("old-ca.shared-tls.test.", 0x5533))
                .await;
            let old_served = old_peer.finish().await;
            candidate.snapshot().shutdown_resolver().await;
            old.snapshot().shutdown_resolver().await;
            assert_eq!(old_calls.load(Ordering::Relaxed), 1);
            assert_eq!(new_calls.load(Ordering::Relaxed), 1);
            assert!(Arc::ptr_eq(&generations.pin().unwrap(), &old));
            assert_answer(old_answer.unwrap(), 0x5533, ANSWER);
            old_served.unwrap();
            if correct_candidate_ca {
                assert_answer(new_answer.unwrap(), 0x5522, ANSWER);
                new_served.unwrap();
            } else {
                assert!(
                    new_answer.is_err(),
                    "old-generation CA must not trust the candidate's different CA"
                );
                assert!(new_served.is_err());
            }
        }
    })
    .await;
}

#[tokio::test]
async fn custom_ca_doh_keeps_dns_verification_after_the_shared_skip_proxy_profile_is_used() {
    bounded(async {
        for trusted in [false, true] {
            let directory = Directory::new();
            let (trusted_tls, acceptor) = material();
            let proxy_peer = OwnedTlsPeer::start_with(acceptor.clone(), |mut stream| async move {
                let mut marker = [0];
                stream.read_exact(&mut marker).await?;
                if marker != [0x71] {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "synthetic proxy TLS marker invalid",
                    ));
                }
                Ok(())
            })
            .await;
            // RFC 8484 exchanges use a zero wire ID; the runtime restores the caller ID.
            let doh_peer =
                OwnedTlsPeer::start_doh(acceptor, request("doh.shared-tls.test.", 0)).await;
            let mut config = with_proxy(
                configuration(&format!("https://{}/dns-query", doh_peer.address), ""),
                SKIP_PROXY,
            );
            config.proxies[0].port = Some(proxy_peer.address.port());
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            snapshot
                .initialize_tls_with(|verified| {
                    assert!(
                        verified,
                        "verified DNS demand must dominate the skip-only proxy"
                    );
                    if trusted {
                        Ok(trusted_tls.as_ref().clone())
                    } else {
                        TlsClient::from_roots(RootCertStore::empty())
                    }
                })
                .unwrap();
            snapshot.initialize_dns_with_router(&directory.0).unwrap();
            let crate::TcpAdapter::Http(settings) = &snapshot.adapters[0] else {
                panic!("synthetic HTTP TLS proxy must compile")
            };
            let mut stream = snapshot.connect_proxy(settings).await.unwrap();
            stream.write_all(&[0x71]).await.unwrap();
            stream.flush().await.unwrap();
            drop(stream);
            proxy_peer.finish().await.unwrap();
            let answer = snapshot
                .dns_runtime()
                .unwrap()
                .unwrap()
                .answer(request("doh.shared-tls.test.", 0x5544))
                .await;
            let served = doh_peer.finish().await;
            snapshot.shutdown_resolver().await;
            if trusted {
                assert_answer(answer.unwrap(), 0x5544, ANSWER);
                served.unwrap();
            } else {
                assert!(
                    answer.is_err(),
                    "proxy skip-cert-verify must never bypass DNS certificate verification"
                );
                assert!(served.is_err());
            }
        }
    })
    .await;
}
