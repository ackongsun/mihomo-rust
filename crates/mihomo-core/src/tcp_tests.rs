use super::*;
use mihomo_config::parse_config_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn snapshot(yaml: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap()
}

fn domain(host: &str) -> FlowMetadata {
    FlowMetadata::new(Network::Tcp, Destination::Domain(host.into()), 443)
}

#[test]
fn unknown_rule_target_fails_at_startup() {
    let config = parse_config_str("rules: ['MATCH,missing']").unwrap();
    assert!(matches!(
        RuntimeSnapshot::from_config(&config),
        Err(CoreError::UnknownRuleTarget(_))
    ));
}

#[test]
fn select_groups_share_registry_names_and_can_switch() {
    let state = snapshot(
        "proxy-groups:\n- {name: choice, type: select, proxies: [DIRECT, REJECT]}\nrules: ['MATCH,choice']",
    );
    assert!(state.known_outbound("choice"));
    assert_eq!(
        state.routes.resolve(state.routes.find("choice").unwrap()),
        DIRECT_ROUTE
    );
    assert!(state.select_group("choice", "REJECT"));
    assert_eq!(
        state.routes.resolve(state.routes.find("choice").unwrap()),
        REJECT_ROUTE
    );
    assert!(!state.select_group("choice", "missing"));
}

#[test]
fn invalid_group_edges_and_cycles_fail_at_startup() {
    for groups in [
        "- {name: a, type: select, proxies: [missing]}",
        "- {name: a, type: select, proxies: [b]}\n- {name: b, type: select, proxies: [a]}",
    ] {
        let config = parse_config_str(&format!("proxy-groups:\n{groups}")).unwrap();
        assert!(matches!(
            RuntimeSnapshot::from_config(&config),
            Err(CoreError::Routing(_))
        ));
    }
}

#[test]
fn unsupported_nodes_are_isolated_with_safe_fixed_reasons() {
    let state = snapshot(
        "proxies:\n- {name: ss, type: ss, server: localhost, port: 1234, password: secret}\n- {name: secure, type: http, server: localhost, port: 1234, tls: true, certificate: secret}\n- {name: extra, type: socks5, server: localhost, port: 1234, dialer-proxy: secret}\n- {name: valid, type: socks5, server: localhost, port: 1234}\nrules: ['MATCH,DIRECT']",
    );
    assert_eq!(state.unsupported_proxies().len(), 3);
    assert_eq!(state.unsupported_proxies()[0].index, 0);
    assert!(!format!("{state:?}").contains("secret"));
    assert!(state.known_outbound("valid"));
}

#[test]
fn reject_drop_identification_requires_the_policy_marker() {
    assert!(is_reject_drop(&rejected(true)));
    assert!(!is_reject_drop(&rejected(false)));
    for error in [
        io::Error::from(io::ErrorKind::ConnectionAborted),
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "connection rejected by routing policy",
        ),
        io::Error::new(io::ErrorKind::PermissionDenied, "access denied"),
    ] {
        assert!(!is_reject_drop(&error));
    }
}

#[test]
fn builtin_aliases_isolate_credentials_and_http_headers() {
    for kind in ["direct", "reject"] {
        for option in [
            "username: secret",
            "password: secret",
            "headers: {X-Test: secret}",
        ] {
            let state = snapshot(&format!(
                "proxies: [{{name: alias, type: {kind}, {option}}}]\nrules: ['MATCH,alias']"
            ));
            assert_eq!(state.unsupported_proxies().len(), 1);
            assert_eq!(
                state.unsupported_proxies()[0].reason,
                "built-in proxy alias has unsupported credentials or headers"
            );
            assert!(!format!("{state:?}").contains("secret"));
        }
    }
}

#[tokio::test]
async fn isolated_node_never_falls_back_to_direct() {
    let state = snapshot("proxies: [{name: isolated, type: ss, server: localhost, port: 1234}]\nrules: ['MATCH,isolated']");
    let error = state
        .connect_tcp(&domain("must-not-resolve.invalid"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(state.resolver.get().is_none());
}

#[tokio::test]
async fn rejection_never_resolves_target() {
    for target in ["REJECT", "REJECT-DROP"] {
        let state = snapshot(&format!("rules: ['MATCH,{target}']"));
        let error = state
            .connect_tcp(&domain("must-not-resolve.invalid"))
            .await
            .unwrap_err();
        assert_eq!(
            error.kind(),
            if target == "REJECT-DROP" {
                io::ErrorKind::ConnectionAborted
            } else {
                io::ErrorKind::PermissionDenied
            }
        );
        assert_eq!(is_reject_drop(&error), target == "REJECT-DROP");
        assert!(state.resolver.get().is_none());
    }
}

#[tokio::test]
async fn no_resolve_and_prior_domain_match_do_not_lookup_target() {
    for rules in [
        "['IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'MATCH,REJECT']",
        "['DOMAIN,must-not-resolve.invalid,REJECT', 'IP-CIDR,127.0.0.0/8,DIRECT']",
    ] {
        let state = snapshot(&format!("rules: {rules}"));
        assert_eq!(
            state
                .tcp_route(&domain("must-not-resolve.invalid"))
                .await
                .unwrap(),
            REJECT_ROUTE
        );
        assert!(state.resolver.get().is_none());
    }
}

#[tokio::test]
async fn ip_rules_resolve_local_domain_only_when_reached() {
    let state = snapshot(
        "rules: ['IP-CIDR,127.0.0.0/8,REJECT', 'IP-CIDR6,::1/128,REJECT', 'MATCH,DIRECT']",
    );
    assert_eq!(
        state.tcp_route(&domain("localhost")).await.unwrap(),
        REJECT_ROUTE
    );
}

#[tokio::test]
async fn builtin_localhost_is_available_to_ip_rules_without_dns() {
    for option in ["", ",no-resolve"] {
        let state = snapshot(&format!(
            "rules: ['IP-CIDR,127.0.0.0/8,DIRECT{option}', 'MATCH,REJECT']"
        ));
        for host in ["localhost", "LOCALHOST", "LocalHost"] {
            assert_eq!(
                state.tcp_decision(&domain(host)).await.unwrap(),
                (DIRECT_ROUTE, Some(Ipv4Addr::LOCALHOST.into()))
            );
            assert_eq!(
                state.resolve_route(&domain(host), None, None).unwrap(),
                Some("DIRECT")
            );
        }
    }
}

#[tokio::test]
async fn builtin_localhost_preserves_domain_matching_and_explicit_ipv6() {
    let state = snapshot(
        "rules: ['DOMAIN,localhost,REJECT', 'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'IP-CIDR6,::1/128,REJECT-DROP', 'MATCH,DIRECT']",
    );
    assert_eq!(
        state.tcp_route(&domain("LOCALHOST")).await.unwrap(),
        REJECT_ROUTE
    );
    assert_eq!(
        state
            .resolve_route(&domain("localhost"), None, None)
            .unwrap(),
        Some("REJECT")
    );
    let ipv6 = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip(std::net::Ipv6Addr::LOCALHOST.into()),
        443,
    );
    assert_eq!(
        state.tcp_decision(&ipv6).await.unwrap(),
        (REJECT_DROP_ROUTE, None)
    );
    assert_eq!(
        state.resolve_route(&ipv6, None, None).unwrap(),
        Some("REJECT-DROP")
    );
}

#[test]
fn builtin_localhost_follows_exact_hosts_name_and_sniff_override() {
    let state = snapshot("rules: ['IP-CIDR,127.0.0.0/8,REJECT,no-resolve', 'MATCH,DIRECT']");
    for host in [
        "sub.localhost",
        "localhost.",
        " localhost",
        "localhost ",
        "unresolved.invalid",
    ] {
        assert_eq!(
            state.resolve_route(&domain(host), None, None).unwrap(),
            Some("DIRECT")
        );
    }
    let flow = domain("unresolved.invalid");
    assert_eq!(
        state.resolve_route(&flow, Some("LOCALHOST"), None).unwrap(),
        Some("REJECT")
    );
    assert_eq!(
        state
            .resolve_route(
                &domain("localhost"),
                None,
                Some(std::net::Ipv6Addr::LOCALHOST.into())
            )
            .unwrap(),
        Some("REJECT")
    );
    assert_eq!(
        state
            .resolve_route(&domain("localhost"), Some("unresolved.invalid"), None)
            .unwrap(),
        Some("DIRECT")
    );
}

#[tokio::test]
async fn direct_mode_uses_builtin_localhost_without_rewriting_ip_literals() {
    let state = snapshot("mode: direct\nrules: ['MATCH,REJECT']");
    assert_eq!(
        state.tcp_decision(&domain("localhost")).await.unwrap(),
        (DIRECT_ROUTE, Some(Ipv4Addr::LOCALHOST.into()))
    );
    let ipv6 = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip(std::net::Ipv6Addr::LOCALHOST.into()),
        443,
    );
    assert_eq!(
        state.tcp_decision(&ipv6).await.unwrap(),
        (DIRECT_ROUTE, None)
    );
}

#[tokio::test]
async fn direct_mode_overrides_rules_and_empty_rules_default_to_direct() {
    for yaml in ["mode: direct\nrules: ['MATCH,REJECT']", "{}"] {
        let state = snapshot(yaml);
        assert_eq!(
            state
                .tcp_route(&domain("must-not-resolve.invalid"))
                .await
                .unwrap(),
            DIRECT_ROUTE
        );
    }
}

#[tokio::test]
async fn non_tcp_flow_and_zero_port_are_rejected_before_dial() {
    let state = snapshot("{}");
    let mut flow = domain("must-not-resolve.invalid");
    flow.network = Network::Udp;
    assert_eq!(
        state.connect_tcp(&flow).await.unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    flow.network = Network::Tcp;
    flow.destination_port = 0;
    assert_eq!(
        state.connect_tcp(&flow).await.unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[tokio::test]
async fn direct_connect_supports_bidirectional_data_and_half_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"request");
        stream.write_all(b"response").await.unwrap();
    });
    let state = snapshot("{}");
    let flow = FlowMetadata::new(Network::Tcp, Destination::Ip(address.ip()), address.port());
    let mut stream = state.connect_tcp(&flow).await.unwrap();
    stream.write_all(b"request").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"response");
    peer.await.unwrap();
}

#[tokio::test]
async fn http_proxy_preserves_remote_domain_credentials_and_early_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with("CONNECT must-not-resolve.invalid:443 HTTP/1.1\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        assert!(request.contains("X-Test: yes\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nearly")
            .await
            .unwrap();
    });
    let state = snapshot(&format!("proxies: [{{name: proxy, type: http, server: 127.0.0.1, port: {}, username: user, password: pass, headers: {{X-Test: yes}}}}]\nrules: ['MATCH,proxy']", address.port()));
    let mut stream = state
        .connect_tcp(&domain("must-not-resolve.invalid"))
        .await
        .unwrap();
    let mut payload = [0; 5];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"early");
    peer.await.unwrap();
}

#[tokio::test]
async fn socks_proxy_preserves_remote_domain_without_local_dns() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).await.unwrap();
        let mut head = [0; 5];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(&head[..4], &[5, 1, 0, 3]);
        let mut host = vec![0; usize::from(head[4])];
        stream.read_exact(&mut host).await.unwrap();
        assert_eq!(host, b"must-not-resolve.invalid");
        assert_eq!(stream.read_u16().await.unwrap(), 443);
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
            .await
            .unwrap();
        stream.write_all(b"ok").await.unwrap();
    });
    let state = snapshot(&format!("proxies: [{{name: proxy, type: socks5, server: 127.0.0.1, port: {}}}]\nrules: ['MATCH,proxy']", address.port()));
    let mut stream = state
        .connect_tcp(&domain("must-not-resolve.invalid"))
        .await
        .unwrap();
    let mut payload = [0; 2];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"ok");
    peer.await.unwrap();
}

struct LocalDns {
    address: std::net::SocketAddr,
    queries: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    observed: std::sync::Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl LocalDns {
    async fn start(answer: bool) -> Self {
        use hickory_resolver::proto::op::{Message, ResponseCode};
        use hickory_resolver::proto::rr::{RData, Record, RecordType};

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = std::sync::Arc::new(tokio::sync::Notify::new());
        let received = queries.clone();
        let ready = observed.clone();
        let task = tokio::spawn(async move {
            let mut packet = [0; 2048];
            loop {
                let (length, source) = socket.recv_from(&mut packet).await.unwrap();
                let request = Message::from_vec(&packet[..length]).unwrap();
                for query in &request.queries {
                    let mut received = received.lock().unwrap();
                    assert!(received.len() < 64, "fixture query budget exceeded");
                    received.push(query.name().to_ascii().to_ascii_lowercase());
                }
                ready.notify_one();
                if !answer {
                    continue;
                }
                let mut response = Message::response(request.id, request.op_code);
                response.metadata.recursion_desired = request.recursion_desired;
                response.metadata.recursion_available = true;
                response.metadata.response_code = ResponseCode::NoError;
                response.add_queries(request.queries.clone());
                for query in &request.queries {
                    if query.query_type() == RecordType::A {
                        response.add_answer(Record::from_rdata(
                            query.name().clone(),
                            0,
                            RData::A(Ipv4Addr::LOCALHOST.into()),
                        ));
                    }
                }
                socket
                    .send_to(&response.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            queries,
            observed,
            task,
        }
    }

    fn install(&self, state: &RuntimeSnapshot) {
        assert!(state
            .resolver
            .set(AddressResolver::from_nameserver(self.address))
            .is_ok());
    }
}

impl Drop for LocalDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[test]
fn resolver_initialization_is_explicit_and_failure_is_not_swallowed() {
    let state = snapshot("rules: ['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT']");
    assert!(state.resolver.get().is_none());
    assert!(state
        .resolver
        .set(Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "synthetic resolver init failure"
        )))
        .is_ok());
    let error = state.initialize_resolver().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "synthetic resolver init failure");
}

#[tokio::test]
async fn ip_rule_lookup_and_direct_dial_share_one_pinned_dns_result() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let dns = LocalDns::start(true).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = snapshot("rules: ['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT']");
        dns.install(&state);
        let flow = FlowMetadata::new(
            Network::Tcp,
            Destination::Domain("origin.integration.test".into()),
            listener.local_addr().unwrap().port(),
        );
        let connection = state.connect_tcp(&flow).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        assert_eq!(
            peer.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(*dns.queries.lock().unwrap(), ["origin.integration.test."]);
        drop((connection, peer));
        state.shutdown_resolver().await;
    })
    .await
    .expect("local DNS must feed both rule matching and direct dialing");
}

#[tokio::test]
async fn proxy_server_domain_uses_shared_dns_without_leaking_remote_target() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let dns = LocalDns::start(true).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = snapshot(&format!("proxies: [{{name: proxy, type: http, server: proxy.integration.test, port: {}}}]\nrules: ['MATCH,proxy']", listener.local_addr().unwrap().port()));
        dns.install(&state);
        let peer = tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(connection.read_u8().await.unwrap());
                assert!(head.len() <= 8192);
            }
            assert!(head.starts_with(b"CONNECT must-not-resolve.invalid:443 HTTP/1.1\r\n"));
            connection.write_all(b"HTTP/1.1 200 OK\r\n\r\nready").await.unwrap();
        });
        let mut connection = state.connect_tcp(&domain("must-not-resolve.invalid")).await.unwrap();
        let mut reply = [0; 5];
        connection.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ready");
        assert_eq!(*dns.queries.lock().unwrap(), ["proxy.integration.test."]);
        peer.await.unwrap();
        state.shutdown_resolver().await;
    }).await.expect("only the proxy endpoint may be resolved locally");
}

#[tokio::test]
async fn cancelling_rule_dns_then_shutdown_drains_the_shared_resolver() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let dns = LocalDns::start(false).await;
        let state = std::sync::Arc::new(snapshot(
            "rules: ['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT']",
        ));
        dns.install(&state);
        let pending_state = state.clone();
        let task = tokio::spawn(async move {
            pending_state
                .connect_tcp(&domain("slow.integration.test"))
                .await
        });
        dns.observed.notified().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        state.shutdown_resolver().await;
        assert!(state
            .resolver()
            .unwrap()
            .lookup_ip("after-shutdown.integration.invalid")
            .await
            .is_err());
    })
    .await
    .expect("snapshot shutdown must not wait for a stalled DNS server");
}

#[tokio::test]
async fn rule_dns_does_not_hide_resolver_initialization_failures() {
    let state = snapshot("rules: ['IP-CIDR,127.0.0.0/8,DIRECT', 'MATCH,REJECT']");
    assert!(state
        .resolver
        .set(Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "synthetic resolver init failure"
        )))
        .is_ok());
    assert_eq!(
        state
            .tcp_route(&domain("origin.integration.invalid"))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn geoip_resolves_only_when_reached_and_preserves_pin_and_no_resolve() {
    let dns = LocalDns::start(true).await;
    let bytes = include_bytes!("../../mihomo-geodata/tests/data/meta.mmdb");
    for (rules, expected, needs_dns) in [
        (
            "['DOMAIN,geoip.test,REJECT', 'GEOIP,zz,DIRECT']",
            REJECT_ROUTE,
            false,
        ),
        (
            "['GEOIP,zz,DIRECT,no-resolve', 'MATCH,REJECT']",
            REJECT_ROUTE,
            false,
        ),
        (
            "['GEOIP,missing,REJECT', 'GEOIP,zz,DIRECT,no-resolve', 'MATCH,REJECT']",
            DIRECT_ROUTE,
            true,
        ),
    ] {
        let state = snapshot(&format!("rules: {rules}"));
        dns.install(&state);
        assert!(state
            .geoip
            .set(
                mihomo_geodata::CountryMatcher::from_bytes(bytes.to_vec()).map(std::sync::Arc::new)
            )
            .is_ok());
        let before = dns.queries.lock().unwrap().len();
        let (route, pinned) = state.tcp_decision(&domain("geoip.test")).await.unwrap();
        assert_eq!(route, expected);
        assert_eq!(pinned, needs_dns.then_some(Ipv4Addr::LOCALHOST.into()));
        assert_eq!(dns.queries.lock().unwrap().len() > before, needs_dns);
    }
    let state = snapshot("rules: ['GEOIP,zz,DIRECT', 'MATCH,REJECT']");
    dns.install(&state);
    assert!(state
        .geoip
        .set(mihomo_geodata::CountryMatcher::from_bytes(bytes.to_vec()).map(std::sync::Arc::new))
        .is_ok());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut request = domain("geoip.test");
    request.destination_port = listener.local_addr().unwrap().port();
    let connected = state.connect_tcp(&request).await.unwrap();
    let (_accepted, _) = listener.accept().await.unwrap();
    drop(connected);
    assert!(dns
        .queries
        .lock()
        .unwrap()
        .iter()
        .all(|name| name == "geoip.test."));
}
