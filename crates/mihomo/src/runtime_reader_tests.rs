use super::*;
use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{rdata::A, Name, RData, Record, RecordType};
use std::net::Ipv4Addr;
use tokio::net::UdpSocket;

async fn get(address: SocketAddr, path: &str) -> serde_json::Value {
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).await.unwrap();
    let end = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    assert!(bytes.starts_with(b"HTTP/1.1 200 "));
    serde_json::from_slice(&bytes[end + 4..]).unwrap()
}

async fn ask(address: SocketAddr) -> Ipv4Addr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = Message::query();
    query.metadata.id = 17;
    query.add_query(Query::query(
        Name::from_ascii("listener.synthetic.test.").unwrap(),
        RecordType::A,
    ));
    socket
        .send_to(&query.to_vec().unwrap(), address)
        .await
        .unwrap();
    let mut bytes = [0; 2048];
    let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
    assert_eq!(peer, address);
    let response = Message::from_vec(&bytes[..length]).unwrap();
    let RData::A(address) = &response.answers[0].data else {
        panic!("expected synthetic IPv4 answer")
    };
    address.0
}

#[tokio::test]
async fn serving_proxy_uses_current_generations_for_bound_dns_and_controller_listeners() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let directory = DnsDirectory::new();
        let [dns_address] = ui_runtime_ports().await;
        let mut origins = JoinSet::new();
        let mut upstreams = Vec::new();
        for last in [11, 22] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            upstreams.push(socket.local_addr().unwrap());
            origins.spawn(async move {
                let mut bytes = [0; 2048];
                let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
                let query = Message::from_vec(&bytes[..length]).unwrap();
                let mut response = Message::response(query.id, query.op_code);
                response.queries = query.queries.clone();
                response.add_answer(Record::from_rdata(query.queries[0].name().clone(), 0, RData::A(A(Ipv4Addr::new(192, 0, 2, last)))));
                socket.send_to(&response.to_vec().unwrap(), peer).await.unwrap();
            });
        }
        let config = |upstream, name, mode| parse_config_str(&format!(
            "external-controller: '127.0.0.1:0'\nprofile: {{store-selected: false}}\nmode: {mode}\ndns: {{enable: true, listen: '{dns_address}', enhanced-mode: redir-host, nameserver: ['{upstream}'], use-hosts: false, use-system-hosts: false}}\nproxy-groups: [{{name: {name}, type: select, proxies: [DIRECT, REJECT]}}]\nrules: ['MATCH,DIRECT']"
        )).unwrap();
        let initial = config(upstreams[0], "old-group", "rule");
        let server = ProxyServer::bind_in_dir(&initial, &directory.0).await.unwrap();
        let controller = server.controller_addr().unwrap().unwrap();
        assert_eq!(server.dns_addr().unwrap(), Some(dns_address));
        let generations = server.generations.clone();
        let previous = generations.pin().unwrap();
        let (stop, stopped) = oneshot::channel();
        let serving = tokio::spawn(server.serve(async { let _ = stopped.await; }));
        assert!(get(controller, "/proxies").await["proxies"].get("old-group").is_some());
        assert_eq!(ask(dns_address).await, Ipv4Addr::new(192, 0, 2, 11));
        let next = config(upstreams[1], "new-group", "global");
        let candidate = generations.compile_candidate(&next).unwrap();
        let resources = crate::generation_resources::GenerationResources::prepare(&next, &directory.0, candidate.snapshot().clone(), Some(previous.snapshot())).await.unwrap();
        let running = resources.start(Some(crate::generation_resources::GenerationCommit { generations: generations.clone(), previous: previous.clone(), candidate })).await.unwrap();
        let proxies = get(controller, "/proxies").await;
        assert!(proxies["proxies"].get("new-group").is_some());
        assert!(proxies["proxies"].get("old-group").is_none());
        assert_eq!(get(controller, "/configs").await["mode"], "global");
        assert_eq!(ask(dns_address).await, Ipv4Addr::new(192, 0, 2, 22));
        stop.send(()).unwrap();
        serving.await.unwrap().unwrap();
        running.finish().await.unwrap();
        while let Some(result) = origins.join_next().await { result.unwrap(); }
    }).await.expect("production listener generation fixture deadline");
}
