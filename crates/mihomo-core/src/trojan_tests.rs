use super::*;
use mihomo_config::parse_config_str;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PASSWORD: &str = "fixture-password";
const HASH: &[u8] = b"7709356154a2e710b68e732853bf5d0f6489c780a2fc53cfb773ab90";

fn state(port: u16, options: &str) -> RuntimeSnapshot {
    let yaml = format!("proxies: [{{name: proxy, type: trojan, server: 127.0.0.1, port: {port}, password: '{PASSWORD}'{options}}}]\nproxy-groups: [{{name: choice, type: select, proxies: [proxy,DIRECT,REJECT]}}]\nrules: ['MATCH,choice']");
    RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap()
}

#[test]
fn trojan_compiles_tls_by_default_with_explicit_udp_and_bounded_alpn() {
    for (options, name, protocols, udp, verified) in [
        (
            "",
            "127.0.0.1",
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            false,
            true,
        ),
        (
            ", tls: false, udp: true, sni: proxy.test",
            "proxy.test",
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            true,
            true,
        ),
        (
            ", network: ws, ws-opts: {headers: {Host: cdn.test}}",
            "127.0.0.1",
            vec![b"http/1.1".to_vec()],
            false,
            true,
        ),
        (
            ", network: ws, sni: proxy.test, alpn: [], skip-cert-verify: true",
            "proxy.test",
            vec![],
            false,
            false,
        ),
        (
            ", alpn: [custom, h2], client-fingerprint: private-profile",
            "127.0.0.1",
            vec![b"custom".to_vec(), b"h2".to_vec()],
            false,
            true,
        ),
    ] {
        let state = state(443, options);
        assert!(state.unsupported_proxies().is_empty(), "{options}");
        let route = state.registry.resolve_name("proxy").unwrap();
        assert_eq!(
            state.registry.describe(route).adapter_type,
            AdapterType::Trojan
        );
        assert_eq!(state.registry.describe(route).udp, udp);
        let TcpAdapter::Trojan(settings) = &state.adapters[0] else {
            panic!("Trojan settings");
        };
        assert_eq!(settings.endpoint.tls.as_ref().unwrap().server_name, name);
        assert_eq!(settings.alpn, protocols);
        assert_eq!(state.tls_requirement(), Some(verified));
        assert!(state.resolver.get().is_none());
        assert!(state.tls.get().is_none());
        assert!(!format!("{state:?}").contains(PASSWORD));
    }
    for password in ["".to_string(), "  raw 密码\r\n  ".into(), "x".repeat(4096)] {
        let yaml = format!(
            "proxies: [{{name: proxy, type: trojan, server: localhost, port: 443, password: {}}}]",
            serde_yaml::to_string(&password).unwrap().trim()
        );
        let state = RuntimeSnapshot::from_config(&parse_config_str(&yaml).unwrap()).unwrap();
        assert!(state.unsupported_proxies().is_empty());
    }
    let yaml = format!(
        "proxies: [{{name: proxy, type: trojan, server: localhost, port: 443, password: '{}'}}]",
        "x".repeat(4097)
    );
    assert!(parse_config_str(&yaml).is_err());
    let fallback = state(443, ", sni: '', certificate: '', private-key: '', fingerprint: '', client-fingerprint: unimplemented-profile");
    assert!(fallback.unsupported_proxies().is_empty());
    assert_eq!(fallback.tls_requirement(), Some(true));
}

#[tokio::test]
async fn trojan_unsupported_options_are_isolated_and_never_fall_back() {
    for options in [
        ", network: grpc",
        ", network: h2",
        ", network: false",
        ", udp: 'true'",
        ", sni: false",
        ", sni: 'bad:name'",
        ", servername: proxy.test",
        ", skip-cert-verify: 'true'",
        ", client-fingerprint: false",
        ", certificate: private-sentinel",
        ", private-key: private-sentinel",
        ", fingerprint: private-sentinel",
        ", username: private-sentinel",
        ", headers: {Authorization: private-sentinel}",
        ", smux: {enabled: true}",
        ", reality-opts: {}",
        ", grpc-opts: {}",
        ", ws-opts: {}",
        ", network: ws, ws-opts: {unknown: private-sentinel}",
        ", alpn: false",
        ", alpn: [false]",
        ", alpn: ['']",
    ] {
        let state = state(443, options);
        assert_eq!(state.unsupported_proxies().len(), 1, "{options}");
        for network in [Network::Tcp, Network::Udp] {
            let flow = FlowMetadata::new(network, Destination::Domain("target.invalid".into()), 53);
            let error = match network {
                Network::Tcp => state.connect_tcp(&flow).await.unwrap_err(),
                Network::Udp => state.udp_route(&flow).await.unwrap_err(),
            };
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{options}");
            assert!(!error.to_string().contains("private-sentinel"));
        }
        assert!(state.resolver.get().is_none());
        assert!(state.tls.get().is_none());
        assert!(!format!("{state:?}").contains("private-sentinel"));
    }
    for value in [
        format!("['{}']", "x".repeat(256)),
        format!("[{}]", vec!["'x'"; 17].join(",")),
    ] {
        assert_eq!(
            state(443, &format!(", alpn: {value}"))
                .unsupported_proxies()
                .len(),
            1
        );
    }
    let value = format!("[{}]", vec![format!("'{}'", "x".repeat(255)); 9].join(","));
    assert_eq!(
        state(443, &format!(", alpn: {value}"))
            .unsupported_proxies()
            .len(),
        1
    );
    let yaml = "proxies: [{name: proxy, type: trojan, server: localhost, port: 443}]";
    assert!(
        RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap())
            .unwrap()
            .unsupported_proxies()
            .is_empty()
    );
}

#[tokio::test]
async fn trojan_udp_capabilities_and_group_selection_do_not_initialize_resources() {
    let target: SocketAddr = "192.0.2.10:53".parse().unwrap();
    for options in ["", ", udp: false"] {
        let state = state(443, options);
        let route = state.registry.resolve_name("proxy").unwrap();
        let flow = FlowMetadata::new(Network::Udp, Destination::Ip(target.ip()), target.port());
        assert!(state.udp_route(&flow).await.is_err());
        assert!(state.connect_trojan_udp_proxy(route, target).await.is_err());
        assert!(state.resolver.get().is_none());
        assert!(state.tls.get().is_none());
    }
    let state = state(443, ", udp: true");
    let route = state.registry.resolve_name("proxy").unwrap();
    let flow = FlowMetadata::new(Network::Udp, Destination::Ip(target.ip()), target.port());
    assert_eq!(
        state.udp_route(&flow).await.unwrap(),
        UdpRoute::Trojan { route, target }
    );
    assert!(state.udp_destination(&flow).await.is_err());
    assert!(state.select_group("choice", "DIRECT"));
    assert_eq!(
        state.udp_route(&flow).await.unwrap(),
        UdpRoute::Direct(target)
    );
    assert!(state.select_group("choice", "REJECT"));
    assert_eq!(state.udp_route(&flow).await.unwrap(), UdpRoute::Drop);
    for invalid in [DIRECT_ROUTE, REJECT_ROUTE, u16::MAX] {
        assert!(state
            .connect_trojan_udp_proxy(invalid, target)
            .await
            .is_err());
    }
    assert!(state
        .connect_trojan_udp_proxy(route, "192.0.2.10:0".parse().unwrap())
        .await
        .is_err());
    assert!(state.resolver.get().is_none());
    assert!(state.tls.get().is_none());
}

fn tls_fixture() -> (tokio_rustls::TlsAcceptor, rustls::RootCertStore) {
    let generated = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    let certificate = generated.cert.der().clone();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    (tokio_rustls::TlsAcceptor::from(Arc::new(config)), roots)
}

async fn read_request(stream: &mut (impl AsyncRead + Unpin), command: u8, target: SocketAddr) {
    let mut auth = [0; 59];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(&auth[..56], HASH);
    assert_eq!(&auth[56..], &[b'\r', b'\n', command]);
    let address =
        mihomo_protocol::encode_socks5_udp_header(&Destination::Ip(target.ip()), target.port())
            .unwrap();
    let mut bytes = vec![0; address.as_bytes()[3..].len() + 2];
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(
        &bytes[..address.as_bytes()[3..].len()],
        &address.as_bytes()[3..]
    );
    assert_eq!(&bytes[address.as_bytes()[3..].len()..], b"\r\n");
}

#[tokio::test]
async fn trojan_tls_tcp_authentication_alpn_and_half_close_follow_the_rule_path() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (trusted, name, skip, accepted, alpn) in [
            (true, "proxy.test", false, true, Some(b"h2".as_slice())),
            (false, "proxy.test", false, false, Some(b"h2".as_slice())),
            (true, "wrong.test", false, false, Some(b"h2".as_slice())),
            (false, "proxy.test", true, true, Some(b"h2".as_slice())),
            (true, "proxy.test", false, true, None),
        ] {
            let (acceptor, roots) = tls_fixture();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let state = state(
                listener.local_addr().unwrap().port(),
                &format!(
                    ", sni: {name}, skip-cert-verify: {skip}{}",
                    if alpn.is_none() { ", alpn: []" } else { "" }
                ),
            );
            state
                .tls
                .set(Ok(TlsClient::from_roots(if trusted {
                    roots
                } else {
                    rustls::RootCertStore::empty()
                })
                .unwrap()))
                .unwrap();
            let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
            let client = async {
                let result = state
                    .connect_tcp(&FlowMetadata::new(
                        Network::Tcp,
                        Destination::Ip(target.ip()),
                        target.port(),
                    ))
                    .await;
                if !accepted {
                    assert!(result.is_err());
                    return;
                }
                let mut stream = result.unwrap();
                stream.write_all(b"request").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut output = Vec::new();
                stream.read_to_end(&mut output).await.unwrap();
                assert_eq!(&output, b"reply");
            };
            let server = async {
                let (socket, _) = listener.accept().await.unwrap();
                let result = acceptor.accept(socket).await;
                if !accepted {
                    assert!(result.is_err());
                    return;
                }
                let mut stream = result.unwrap();
                assert_eq!(stream.get_ref().1.server_name(), Some("proxy.test"));
                assert_eq!(stream.get_ref().1.alpn_protocol(), alpn);
                read_request(&mut stream, 1, target).await;
                let mut body = Vec::new();
                stream.read_to_end(&mut body).await.unwrap();
                assert_eq!(body, b"request");
                stream.write_all(b"reply").await.unwrap();
                stream.shutdown().await.unwrap();
            };
            tokio::join!(client, server);
        }
    })
    .await
    .expect("Trojan TLS TCP deadline");
}

#[tokio::test]
async fn trojan_udp_channel_reuses_tls_for_multiple_targets_and_records_rule_metadata() {
    use crate::udp_channel::UdpChannel;
    tokio::time::timeout(Duration::from_secs(5), async {
        let (acceptor, roots) = tls_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = state(
            listener.local_addr().unwrap().port(),
            ", sni: proxy.test, udp: true",
        );
        state
            .tls
            .set(Ok(TlsClient::from_roots(roots).unwrap()))
            .unwrap();
        let targets: [SocketAddr; 2] = [
            "192.0.2.1:53".parse().unwrap(),
            "[2001:db8::1]:5353".parse().unwrap(),
        ];
        let client = async {
            let flow = FlowMetadata::new(
                Network::Udp,
                Destination::Ip(targets[0].ip()),
                targets[0].port(),
            )
            .with_source_addr("127.0.0.1:20001".parse().unwrap());
            let plan = state
                .udp_route_tracked(&flow, ConnectionContext::new("Socks5", None))
                .await
                .unwrap();
            let route = plan.route;
            assert_eq!(route.proxy_route_id(), state.registry.resolve_name("proxy"));
            let mut channel = UdpChannel::open(&state, route).await.unwrap();
            let _guard = plan.register().unwrap();
            let view = state.connections().snapshot();
            assert_eq!(view.connections[0].chains, ["proxy", "choice"]);
            assert_eq!(view.connections[0].rule, "Match");
            assert_eq!(view.connections[0].metadata.remote_destination, "127.0.0.1");
            let mut buffer = vec![0; 65536];
            for (index, target) in targets.into_iter().enumerate() {
                let payload = if index == 0 {
                    b"hello".as_slice()
                } else {
                    b"".as_slice()
                };
                buffer[3..3 + payload.len()].copy_from_slice(payload);
                assert!(channel
                    .send(target, &mut buffer, 3..3 + payload.len())
                    .await
                    .unwrap());
                let length = channel.recv(&mut buffer).await.unwrap();
                let (source, range) = channel.decode(&mut buffer[..length]).unwrap();
                assert_eq!(source, target);
                assert_eq!(&buffer[range], payload);
            }
        };
        let server = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(socket).await.unwrap();
            read_request(&mut stream, 3, targets[0]).await;
            for target in targets {
                let address = mihomo_protocol::encode_socks5_udp_header(
                    &Destination::Ip(target.ip()),
                    target.port(),
                )
                .unwrap();
                let mut header = vec![0; address.as_bytes()[3..].len() + 4];
                stream.read_exact(&mut header).await.unwrap();
                assert_eq!(
                    &header[..address.as_bytes()[3..].len()],
                    &address.as_bytes()[3..]
                );
                let length = usize::from(u16::from_be_bytes([
                    header[address.as_bytes()[3..].len()],
                    header[address.as_bytes()[3..].len() + 1],
                ]));
                assert_eq!(&header[header.len() - 2..], b"\r\n");
                let mut payload = vec![0; length];
                stream.read_exact(&mut payload).await.unwrap();
                stream.write_all(&header).await.unwrap();
                stream.write_all(&payload).await.unwrap();
                stream.flush().await.unwrap();
            }
        };
        tokio::join!(client, server);
    })
    .await
    .expect("Trojan UDP deadline");
}

#[tokio::test]
async fn trojan_websocket_uses_tls_sni_host_and_http1_before_tcp_and_udp_authentication() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for udp in [false, true] {
            for (extra, host) in [("", "proxy.test"), (", headers: {Host: cdn.test}", "cdn.test")] {
                let (acceptor, roots) = tls_fixture();
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let state = state(listener.local_addr().unwrap().port(), &format!(", sni: proxy.test, network: ws, udp: true, ws-opts: {{path: /trojan{extra}}}"));
                state.tls.set(Ok(TlsClient::from_roots(roots).unwrap())).unwrap();
                let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
                let client = async {
                    let result = if udp {
                        state.connect_trojan_udp_proxy(state.registry.resolve_name("proxy").unwrap(), target).await.map(|_| ())
                    } else {
                        state.connect_tcp(&FlowMetadata::new(Network::Tcp, Destination::Ip(target.ip()), target.port())).await.map(|_| ())
                    };
                    assert!(result.is_err(), "a rejected upgrade must not enable the protocol");
                };
                let server = async {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut stream = acceptor.accept(socket).await.unwrap();
                    assert_eq!(stream.get_ref().1.server_name(), Some("proxy.test"));
                    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
                    let mut request = Vec::new();
                    loop {
                        let byte = stream.read_u8().await.unwrap();
                        request.push(byte);
                        assert!(request.len() < 8192);
                        if request.ends_with(b"\r\n\r\n") { break; }
                    }
                    let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
                    assert!(request.starts_with("get /trojan http/1.1\r\n"));
                    assert!(request.contains(&format!("\r\nhost: {host}")));
                    stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                    stream.shutdown().await.unwrap();
                };
                tokio::join!(client, server);
            }
        }
    }).await.expect("Trojan WebSocket deadline");
}

#[tokio::test]
async fn trojan_cancelled_tls_setup_closes_the_owned_tcp_socket() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for udp in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let state = state(
                listener.local_addr().unwrap().port(),
                ", udp: true, skip-cert-verify: true",
            );
            state
                .tls
                .set(Ok(
                    TlsClient::from_roots(rustls::RootCertStore::empty()).unwrap()
                ))
                .unwrap();
            let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
            let (accepted, ready) = tokio::sync::oneshot::channel();
            let client = async {
                let pending = async {
                    if udp {
                        state
                            .connect_trojan_udp_proxy(
                                state.registry.resolve_name("proxy").unwrap(),
                                target,
                            )
                            .await
                            .map(|_| ())
                    } else {
                        state
                            .connect_tcp(&FlowMetadata::new(
                                Network::Tcp,
                                Destination::Ip(target.ip()),
                                target.port(),
                            ))
                            .await
                            .map(|_| ())
                    }
                };
                tokio::pin!(pending);
                tokio::select! {
                    result = &mut pending => panic!("TLS must await a server response: {result:?}"),
                    _ = ready => {},
                }
            };
            let server = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = [0; 4096];
                assert_ne!(socket.read(&mut bytes).await.unwrap(), 0);
                accepted.send(()).unwrap();
                loop {
                    match socket.read(&mut bytes).await {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
                        Err(error) => panic!("unexpected socket error: {error}"),
                    }
                }
            };
            tokio::join!(client, server);
        }
    })
    .await
    .expect("cancelled Trojan setup must release sockets");
}

#[tokio::test]
async fn trojan_udp_tls_preserves_certificate_validation_and_explicit_bypass() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (trusted, name, skip, accepted) in [
            (false, "proxy.test", false, false),
            (true, "wrong.test", false, false),
            (false, "proxy.test", true, true),
        ] {
            let (acceptor, roots) = tls_fixture();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let state = state(
                listener.local_addr().unwrap().port(),
                &format!(", udp: true, sni: {name}, skip-cert-verify: {skip}"),
            );
            state
                .tls
                .set(Ok(TlsClient::from_roots(if trusted {
                    roots
                } else {
                    rustls::RootCertStore::empty()
                })
                .unwrap()))
                .unwrap();
            let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
            let client = async {
                let flow =
                    FlowMetadata::new(Network::Udp, Destination::Ip(target.ip()), target.port());
                let route = state.udp_route(&flow).await.unwrap();
                assert!(matches!(route, UdpRoute::Trojan { .. }));
                assert_eq!(
                    crate::udp_channel::UdpChannel::open(&state, route)
                        .await
                        .is_ok(),
                    accepted
                );
            };
            let server = async {
                let (socket, _) = listener.accept().await.unwrap();
                let result = acceptor.accept(socket).await;
                if accepted {
                    read_request(&mut result.unwrap(), 3, target).await;
                } else {
                    assert!(result.is_err());
                }
            };
            tokio::join!(client, server);
        }
    })
    .await
    .expect("Trojan UDP TLS validation deadline");
}
