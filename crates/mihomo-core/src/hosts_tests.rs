use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use mihomo_common::{Destination, FlowMetadata, Network};
use mihomo_config::parse_config_str;
use mihomo_outbound::{DIRECT_ROUTE, REJECT_ROUTE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{RuntimeSnapshot, UdpRoute};

fn snapshot(yaml: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap()
}

fn flow(host: &str, network: Network) -> FlowMetadata {
    FlowMetadata::new(network, Destination::Domain(host.into()), 443)
}

#[tokio::test]
async fn custom_hosts_fill_ip_rules_without_losing_domain_identity() {
    let state = snapshot("hosts: {mapped.test: 192.0.2.31}\nrules: ['IP-CIDR,192.0.2.0/24,DIRECT,no-resolve', 'MATCH,REJECT']");
    let request = flow("mapped.test", Network::Tcp);
    assert_eq!(
        state.tcp_decision(&request).await.unwrap(),
        (DIRECT_ROUTE, Some("192.0.2.31".parse().unwrap()))
    );
    assert_eq!(
        state.resolve_route(&request, None, None).unwrap(),
        Some("DIRECT")
    );
    let domains = snapshot("hosts: {mapped.test: 192.0.2.31}\nrules: ['DOMAIN,mapped.test,REJECT', 'IP-CIDR,192.0.2.0/24,DIRECT,no-resolve']");
    assert_eq!(domains.tcp_route(&request).await.unwrap(), REJECT_ROUTE);
    assert_eq!(
        domains.resolve_route(&request, None, None).unwrap(),
        Some("REJECT")
    );
}

#[tokio::test]
async fn aliases_rewrite_the_first_hop_for_domain_rules_and_resolve_final_ips() {
    let state=snapshot("hosts: {alias.test: middle.test, middle.test: final.test, final.test: 192.0.2.31}\nrules: ['DOMAIN,alias.test,REJECT', 'DOMAIN,middle.test,DIRECT', 'MATCH,REJECT']");
    let request = flow("alias.test", Network::Tcp);
    assert_eq!(
        state.tcp_decision(&request).await.unwrap(),
        (DIRECT_ROUTE, Some("192.0.2.31".parse().unwrap()))
    );
    assert_eq!(
        state.resolve_route(&request, None, None).unwrap(),
        Some("DIRECT")
    );
    assert_eq!(
        state
            .udp_route(&flow("alias.test", Network::Udp))
            .await
            .unwrap(),
        UdpRoute::Direct("192.0.2.31:443".parse().unwrap())
    );
}

#[tokio::test]
async fn dns_hosts_precede_fake_ip_and_ipv6_suppression_with_family_nodata() {
    use hickory_resolver::proto::op::{Message, Query};
    use hickory_resolver::proto::rr::{Name, RData, RecordType};
    for mode in ["normal", "fake-ip", "redir-host"] {
        let state=snapshot(&format!("hosts: {{mapped.test: ['192.0.2.31', '2001:db8::31'], alias.test: mapped.test, v4.test: 192.0.2.32, localhost: 192.0.2.33}}\nprofile: {{store-fake-ip: false}}\ndns: {{enable: true, enhanced-mode: {mode}, ipv6: false, nameserver: ['127.0.0.1:9'], use-hosts: true, use-system-hosts: false}}\nrules: ['MATCH,DIRECT']"));
        state.initialize_dns(std::path::Path::new(".")).unwrap();
        let runtime = state.dns_runtime().unwrap().unwrap();
        for (host, kind, expected) in [
            ("alias.test.", RecordType::A, Some("192.0.2.31")),
            ("alias.test.", RecordType::AAAA, Some("2001:db8::31")),
            ("v4.test.", RecordType::AAAA, None),
            ("localhost.", RecordType::A, Some("192.0.2.33")),
        ] {
            let mut request = Message::query();
            request
                .queries
                .push(Query::query(Name::from_ascii(host).unwrap(), kind));
            let response = runtime.answer(request.clone()).await.unwrap();
            assert_eq!(response.queries, request.queries);
            assert_eq!(response.answers.len(), usize::from(expected.is_some()));
            if let Some(expected) = expected {
                let ip = match response.answers[0].data {
                    RData::A(ip) => IpAddr::V4(ip.0),
                    RData::AAAA(ip) => IpAddr::V6(ip.0),
                    _ => panic!("unexpected hosts record"),
                };
                assert_eq!(ip, expected.parse::<IpAddr>().unwrap());
                assert_eq!(response.answers[0].ttl, 10);
                assert_eq!(&response.answers[0].name, request.queries[0].name());
            }
        }
        let mut request = Message::query();
        request.queries.push(Query::query(
            Name::from_ascii("alias.test.").unwrap(),
            RecordType::CNAME,
        ));
        let response = runtime.answer(request).await.unwrap();
        assert_eq!(response.answers.len(), 1);
        assert!(
            matches!(&response.answers[0].data,RData::CNAME(name) if name.0.to_ascii()=="mapped.test.")
        );
        if let Some(pool) = runtime.pool() {
            assert!(pool.allocate("unrelated.test").is_ok());
        }
        state.shutdown_resolver().await;
    }
}

#[tokio::test]
async fn dns_dangling_alias_uses_final_question_and_restores_cname_and_id() {
    use hickory_resolver::proto::op::{Message, Query};
    use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
    tokio::time::timeout(Duration::from_secs(5),async {
        let server=tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream=server.local_addr().unwrap();
        let job=tokio::spawn(async move {
            let mut buf=[0;4096];
            let (n,peer)=server.recv_from(&mut buf).await.unwrap();
            let request=Message::from_vec(&buf[..n]).unwrap();
            assert_eq!(request.queries[0].name().to_ascii(),"final.hosts.test.");
            let mut response=Message::response(request.id,request.op_code);
            response.queries=request.queries;
            response.add_answer(Record::from_rdata(response.queries[0].name().clone(),60,RData::A("192.0.2.31".parse::<Ipv4Addr>().unwrap().into())));
            server.send_to(&response.to_vec().unwrap(),peer).await.unwrap();
        });
        let state=snapshot(&format!("hosts: {{alias.test: middle.test, middle.test: final.hosts.test}}\ndns: {{enable: true, nameserver: ['{upstream}'], use-hosts: true, use-system-hosts: false}}\nrules: ['MATCH,DIRECT']"));
        state.initialize_dns(std::path::Path::new(".")).unwrap();
        let mut request=Message::query();request.metadata.id=1337;
        request.queries.push(Query::query(Name::from_ascii("alias.test.").unwrap(),RecordType::A));
        let response=state.dns_runtime().unwrap().unwrap().answer(request.clone()).await.unwrap();
        assert_eq!(response.id,1337);
        assert_eq!(response.queries,request.queries);
        assert_eq!(response.answers.len(),2);
        assert!(matches!(&response.answers[0].data,RData::CNAME(name) if name.0.to_ascii()=="final.hosts.test."));
        assert_eq!(response.answers[0].ttl,10);
        assert_eq!(&response.answers[0].name,request.queries[0].name());
        job.await.unwrap();state.shutdown_resolver().await;
    }).await.unwrap();
}

#[tokio::test]
async fn custom_localhost_overrides_builtin_and_does_not_rewrite_literals() {
    let state = snapshot("hosts: {localhost: 192.0.2.31}\nrules: ['IP-CIDR,192.0.2.0/24,DIRECT,no-resolve', 'MATCH,REJECT']");
    for host in ["localhost", "LOCALHOST"] {
        assert_eq!(
            state.tcp_decision(&flow(host, Network::Tcp)).await.unwrap(),
            (DIRECT_ROUTE, Some("192.0.2.31".parse().unwrap()))
        );
    }
    let literal = FlowMetadata::new(
        Network::Tcp,
        Destination::Ip(Ipv4Addr::LOCALHOST.into()),
        443,
    );
    assert_eq!(state.tcp_route(&literal).await.unwrap(), REJECT_ROUTE);
}

#[tokio::test]
async fn hosts_are_snapshot_owned_and_apply_to_udp_and_disabled_dns() {
    let first = snapshot("hosts: {mapped.test: 192.0.2.31}\nrules: ['MATCH,DIRECT']");
    let second = snapshot("hosts: {mapped.test: 192.0.2.32}\nrules: ['MATCH,DIRECT']");
    for (state, ip) in [
        (&first, "192.0.2.31"),
        (&second, "192.0.2.32"),
        (&first, "192.0.2.31"),
    ] {
        let expected: IpAddr = ip.parse().unwrap();
        assert_eq!(
            state
                .tcp_decision(&flow("mapped.test", Network::Tcp))
                .await
                .unwrap(),
            (DIRECT_ROUTE, Some(expected))
        );
        assert_eq!(
            state
                .udp_route(&flow("mapped.test", Network::Udp))
                .await
                .unwrap(),
            UdpRoute::Direct((expected, 443).into())
        );
    }
}

#[tokio::test]
async fn sniff_only_hosts_identity_does_not_override_a_literal_dial_target() {
    let state=snapshot("hosts: {mapped.test: 192.0.2.31, alias.test: mapped.test}\nrules: ['DOMAIN,mapped.test,DIRECT', 'MATCH,REJECT']");
    for host in ["mapped.test", "alias.test"] {
        let mut request = FlowMetadata::new(
            Network::Tcp,
            Destination::Ip("203.0.113.19".parse().unwrap()),
            443,
        );
        request.sniff_host = Some(host.into());
        assert_eq!(
            state.tcp_decision(&request).await.unwrap(),
            (DIRECT_ROUTE, None)
        );
        assert_eq!(
            state.hosts_target(&request).unwrap().destination,
            request.destination
        );
        request.network = Network::Udp;
        assert_eq!(
            state.udp_route(&request).await.unwrap(),
            UdpRoute::Direct("203.0.113.19:443".parse().unwrap())
        );
    }
}

#[tokio::test]
async fn redir_host_override_precedes_ip_rules_for_tcp_and_udp() {
    let state=snapshot("hosts: {mapped.test: 192.0.2.31, alias.test: mapped.test}\nrules: ['IP-CIDR,192.0.2.0/24,DIRECT,no-resolve', 'IP-CIDR,203.0.113.0/24,REJECT,no-resolve', 'MATCH,REJECT']");
    for host in ["mapped.test", "alias.test"] {
        let mut request = FlowMetadata::new(
            Network::Tcp,
            Destination::Ip("203.0.113.19".parse().unwrap()),
            443,
        );
        request.dns_host = Some(host.into());
        assert_eq!(
            crate::connection::dns_mode(&request, &request, &state.hosts),
            "hosts"
        );
        assert_eq!(
            state.tcp_decision(&request).await.unwrap(),
            (DIRECT_ROUTE, Some("192.0.2.31".parse().unwrap()))
        );
        assert_eq!(
            state.resolve_route(&request, None, None).unwrap(),
            Some("DIRECT")
        );
        request.network = Network::Udp;
        assert_eq!(
            state.udp_route(&request).await.unwrap(),
            UdpRoute::Direct("192.0.2.31:443".parse().unwrap())
        );
    }
}

#[tokio::test]
async fn disabling_dns_hosts_does_not_disable_internal_hosts_or_direct_role() {
    let state = snapshot("hosts: {mapped.test: 192.0.2.31}\ndns: {enable: true, nameserver: ['127.0.0.1:9'], direct-nameserver: ['127.0.0.1:10'], use-hosts: false, use-system-hosts: false}\nrules: ['MATCH,DIRECT']");
    state.initialize_dns(std::path::Path::new(".")).unwrap();
    assert_eq!(
        state
            .tcp_decision(&flow("mapped.test", Network::Tcp))
            .await
            .unwrap(),
        (DIRECT_ROUTE, Some("192.0.2.31".parse().unwrap()))
    );
    assert_eq!(
        state
            .udp_route(&flow("mapped.test", Network::Udp))
            .await
            .unwrap(),
        UdpRoute::Direct("192.0.2.31:443".parse().unwrap())
    );
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn custom_hosts_do_not_bypass_active_fake_ip_destination_protection() {
    let state=snapshot("hosts: {mapped.test: 198.18.0.7}\nprofile: {store-fake-ip: false}\ndns: {enable: true, enhanced-mode: fake-ip, nameserver: ['127.0.0.1:9'], use-system-hosts: false}\nrules: ['MATCH,DIRECT']");
    state.initialize_dns(std::path::Path::new(".")).unwrap();
    assert_eq!(
        state
            .connect_tcp(&flow("mapped.test", Network::Tcp))
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(
        state
            .udp_route(&flow("mapped.test", Network::Udp))
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    state.shutdown_resolver().await;
}

#[tokio::test]
async fn socks_and_http_use_hosts_for_proxy_server_and_final_target() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (kind, redir) in [("socks5",false),("http",false),("socks5",true),("http",true)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let peer = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                if kind == "socks5" {
                    let mut greeting = [0;3];
                    socket.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting,[5,1,0]);
                    socket.write_all(&[5,0]).await.unwrap();
                    let mut target = [0;10];
                    socket.read_exact(&mut target).await.unwrap();
                    assert_eq!(target,[5,1,0,1,192,0,2,31,1,187]);
                    socket.write_all(&[5,0,0,1,127,0,0,1,0,1]).await.unwrap();
                } else {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        assert!(head.len()<8192);
                        head.push(socket.read_u8().await.unwrap());
                    }
                    assert!(head.starts_with(b"CONNECT 192.0.2.31:443 HTTP/1.1\r\n"));
                    socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                }
                let mut body=Vec::new();
                socket.read_to_end(&mut body).await.unwrap();
                assert_eq!(body,b"synthetic\0payload");
                socket.write_all(b"tail-after-fin").await.unwrap();
                socket.shutdown().await.unwrap();
            });
            let dns = if redir {"dns: {enable: true, enhanced-mode: redir-host, nameserver: ['127.0.0.1:9'], use-system-hosts: false}\n"} else {""};
            let state=snapshot(&format!("hosts: {{proxy.hosts.test: 127.0.0.1, mapped.test: 192.0.2.31}}\n{dns}proxies: [{{name: p, type: {kind}, server: proxy.hosts.test, port: {port}}}]\nrules: ['MATCH,p']"));
            let request=if redir {
                use hickory_resolver::proto::op::{Message,Query};
                use hickory_resolver::proto::rr::{Name,RecordType};
                state.initialize_dns(std::path::Path::new(".")).unwrap();
                let mut question=Message::query();question.add_query(Query::query(Name::from_ascii("mapped.test.").unwrap(),RecordType::A));
                state.dns_runtime().unwrap().unwrap().answer(question).await.unwrap();
                let restored=FlowMetadata::new(Network::Tcp,Destination::Ip("192.0.2.31".parse().unwrap()),443);
                assert_eq!(state.restore_fake_destination(&restored).unwrap().dns_host.as_deref(),Some("mapped.test"));
                restored
            } else {flow("mapped.test",Network::Tcp)};
            let mut tunnel=state.connect_tcp(&request).await.unwrap();
            tunnel.write_all(b"synthetic\0payload").await.unwrap();
            tunnel.shutdown().await.unwrap();
            let mut tail=Vec::new();
            tunnel.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail,b"tail-after-fin");
            peer.await.unwrap();
            state.shutdown_resolver().await;
        }
    }).await.unwrap();
}
