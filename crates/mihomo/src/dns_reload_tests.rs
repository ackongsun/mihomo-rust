//! Real application reload transactions for independently bound DNS sockets.
#![cfg(unix)]

use std::{
    fs, io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{rdata::A, Name, RData, Record, RecordType},
};
use mihomo_config::parse_config_str;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::JoinSet,
    time::{sleep, timeout},
};

use crate::{ProxyServer, ReloadError, ReloadHandle};

const WAIT: Duration = Duration::from_secs(5);
const SECRET: &str = "synthetic-dns-reload-controller";
const OLD: &str = "synthetic-dns-old";
const NEW: &str = "synthetic-dns-new";

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    timeout(WAIT, future)
        .await
        .expect("local DNS reload deadline")
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-dns-reload-XXXXXX")).unwrap())
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Allocation retries happen only before functional traffic. TCP and UDP both
// remain reserved until the caller is ready to bind the real DNS service.
async fn reserve_dns() -> (SocketAddr, TcpListener, UdpSocket) {
    for _ in 0..32 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        match UdpSocket::bind(address).await {
            Ok(udp) => return (address, tcp, udp),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
            Err(error) => panic!("synthetic DNS allocation failed: {error}"),
        }
    }
    panic!("synthetic DNS allocation exhausted")
}

fn config(mixed: u16, listen: &str, upstream: &str, fake: bool) -> Value {
    let mut value = json!({
        "mixed-port": mixed, "external-controller": "127.0.0.1:0", "secret": SECRET,
        "allow-lan": false, "bind-address": "127.0.0.1", "mode": "rule",
        "profile": {"store-selected": false, "store-fake-ip": false},
        "authentication": [format!("fixture:{OLD}")], "rules": ["MATCH,DIRECT"],
        "proxy-groups": [{"name": "dns-initial", "type": "select", "proxies": ["DIRECT", "REJECT"]}],
        "dns": {"enable": true, "listen": listen, "nameserver": [upstream],
                "use-hosts": false, "use-system-hosts": false}
    });
    if fake {
        value["dns"]["enhanced-mode"] = json!("fake-ip");
        value["dns"]["fake-ip-range"] = json!("198.18.0.1/16");
    }
    value
}

struct Fixture {
    directory: Directory,
    initial: Value,
    mixed: SocketAddr,
    controller: SocketAddr,
    handle: ReloadHandle,
    stop: Option<oneshot::Sender<()>>,
    jobs: JoinSet<io::Result<()>>,
}

impl Fixture {
    async fn new(listen: &str, upstream: &str, fake: bool) -> Self {
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed = reservation.local_addr().unwrap();
        let initial = config(mixed.port(), listen, upstream, fake);
        let directory = Directory::new();
        fs::write(directory.0.join("config.yaml"), initial.to_string()).unwrap();
        let configuration = parse_config_str(&initial.to_string()).unwrap();
        drop(reservation);
        let server = bounded(ProxyServer::bind_in_dir(&configuration, &directory.0))
            .await
            .unwrap();
        let controller = server.controller_addr().unwrap().unwrap();
        let handle = server.reload_handle();
        let (stop, stopped) = oneshot::channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            directory,
            initial,
            mixed,
            controller,
            handle,
            stop: Some(stop),
            jobs,
        }
    }

    async fn send(&self, method: &str, route: &str, body: Value) -> TcpStream {
        bounded(async {
            let body = body.to_string();
            let mut stream = TcpStream::connect(self.controller).await.unwrap();
            stream.write_all(format!(
                "{method} {route} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {SECRET}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
            ).as_bytes()).await.unwrap();
            stream
        })
        .await
    }

    async fn response(stream: TcpStream) -> (u16, Value) {
        bounded(async {
            let mut bytes = Vec::new();
            stream.take(65_537).read_to_end(&mut bytes).await.unwrap();
            assert!(bytes.len() <= 65_536);
            let end = bytes
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .unwrap()
                + 4;
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
            let value = if bytes.len() == end {
                Value::Null
            } else {
                serde_json::from_slice(&bytes[end..]).unwrap()
            };
            (status, value)
        })
        .await
    }

    async fn request(&self, method: &str, route: &str, body: Value) -> (u16, Value) {
        Self::response(self.send(method, route, body).await).await
    }

    async fn start_put(&self, value: &Value) -> TcpStream {
        self.send("PUT", "/configs", json!({"payload": value.to_string()}))
            .await
    }

    async fn wait_marker(&self, marker: &str) {
        bounded(async {
            loop {
                let (status, response) = self.request("GET", "/proxies", Value::Null).await;
                assert_eq!(status, 200);
                if response["proxies"].get(marker).is_some() {
                    return;
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    async fn put(&self, value: &Value, force: bool) -> u16 {
        self.request(
            "PUT",
            if force {
                "/configs?force=true"
            } else {
                "/configs?force=false"
            },
            json!({"payload": value.to_string()}),
        )
        .await
        .0
    }

    async fn stop(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        bounded(async {
            while let Some(result) = self.jobs.join_next().await {
                result.unwrap().unwrap();
            }
        })
        .await;
        assert!(matches!(
            self.handle.reload_from_file(),
            Err(ReloadError::Stopped)
        ));
    }
}

fn query(name: &str, id: u16) -> Vec<u8> {
    let mut request = Message::query();
    request.metadata.id = id;
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    request.to_vec().unwrap()
}

fn answer(request: &[u8], address: Ipv4Addr) -> Vec<u8> {
    let request = Message::from_vec(request).unwrap();
    let mut response = Message::response(request.id, request.op_code);
    response.queries = request.queries.clone();
    response.metadata.recursion_available = true;
    response.add_answer(Record::from_rdata(
        request.queries[0].name().clone(),
        0,
        RData::A(address.into()),
    ));
    response.to_vec().unwrap()
}

fn address(bytes: &[u8], id: u16) -> Ipv4Addr {
    let message = Message::from_vec(bytes).unwrap();
    assert_eq!(message.id, id);
    assert_eq!(message.answers.len(), 1);
    match &message.answers[0].data {
        RData::A(A(address)) => *address,
        _ => panic!("expected local A answer"),
    }
}

async fn udp_query(endpoint: SocketAddr, name: &str, id: u16) -> Ipv4Addr {
    bounded(async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.send_to(&query(name, id), endpoint).await.unwrap();
        let mut bytes = [0; 2048];
        let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
        assert_eq!(source, endpoint);
        address(&bytes[..length], id)
    })
    .await
}

async fn send_tcp(stream: &mut TcpStream, name: &str, id: u16) {
    let bytes = query(name, id);
    bounded(async {
        stream.write_u16(bytes.len() as u16).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    })
    .await;
}

async fn read_tcp(stream: &mut TcpStream, id: u16) -> Ipv4Addr {
    bounded(async {
        let length = usize::from(stream.read_u16().await.unwrap());
        assert!(length <= 2048);
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await.unwrap();
        address(&bytes, id)
    })
    .await
}

async fn receive_upstream(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    bounded(async {
        let mut bytes = [0; 2048];
        let (length, peer) = socket.recv_from(&mut bytes).await.unwrap();
        (bytes[..length].to_vec(), peer)
    })
    .await
}

async fn authenticate(endpoint: SocketAddr, password: &str) -> (TcpStream, u8) {
    bounded(async {
        let mut stream = TcpStream::connect(endpoint).await.unwrap();
        stream.write_all(&[5, 1, 2]).await.unwrap();
        let mut selected = [0; 2];
        stream.read_exact(&mut selected).await.unwrap();
        assert_eq!(selected, [5, 2]);
        let mut auth = vec![1, 7];
        auth.extend_from_slice(b"fixture");
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        stream.write_all(&auth).await.unwrap();
        let mut status = [0; 2];
        stream.read_exact(&mut status).await.unwrap();
        assert_eq!(status[0], 1);
        (stream, status[1])
    })
    .await
}

async fn assert_direct_route(fixture: &Fixture) {
    bounded(async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, status) = authenticate(fixture.mixed, OLD).await;
        assert_eq!(status, 0);
        let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
        connect.extend_from_slice(&origin.local_addr().unwrap().port().to_be_bytes());
        client.write_all(&connect).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        client.write_all(b"transaction-keeps-direct").await.unwrap();
        let (mut peer, _) = origin.accept().await.unwrap();
        let mut received = [0; 24];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"transaction-keeps-direct");
    })
    .await;
}

async fn wait_dns_released(endpoint: SocketAddr) {
    // A successful receipt/global join promises completed socket retirement.
    // Do not turn a late release into success by polling for another bind.
    let tcp = TcpListener::bind(endpoint).await.unwrap();
    let udp = UdpSocket::bind(endpoint).await.unwrap();
    drop((tcp, udp));
}

async fn assert_tcp_closed(stream: &mut TcpStream) {
    match bounded(stream.read(&mut [0])).await {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("retired DNS TCP client stayed usable: {other:?}"),
    }
}

#[tokio::test]
async fn http_dns_enable_move_disable_reenable_ignores_force_and_inherits_fakeip_pool() {
    for force in [false, true] {
        let fixture = Fixture::new("", "127.0.0.1:9", true).await;
        let mut candidate = fixture.initial.clone();
        let (first, tcp, udp) = reserve_dns().await;
        candidate["dns"]["listen"] = json!(first.to_string());
        drop((tcp, udp));
        assert_eq!(fixture.put(&candidate, force).await, 204);
        let fake = udp_query(first, "retained.dns.test.", 1).await;
        assert_eq!(fake.octets()[..2], [198, 18]);
        let mut old_tcp = bounded(TcpStream::connect(first)).await.unwrap();
        send_tcp(&mut old_tcp, "retained.dns.test.", 2).await;
        assert_eq!(read_tcp(&mut old_tcp, 2).await, fake);

        let (second, tcp, udp) = reserve_dns().await;
        candidate["dns"]["listen"] = json!(second.to_string());
        drop((tcp, udp));
        assert_eq!(fixture.put(&candidate, force).await, 204);
        assert_eq!(udp_query(second, "retained.dns.test.", 3).await, fake);
        assert_tcp_closed(&mut old_tcp).await;
        drop(old_tcp);
        wait_dns_released(first).await;

        for disabled in ["", "127.0.0.1:0"] {
            candidate["dns"]["listen"] = json!(disabled);
            assert_eq!(fixture.put(&candidate, force).await, 204);
            wait_dns_released(second).await;
            candidate["dns"]["listen"] = json!(second.to_string());
            assert_eq!(fixture.put(&candidate, force).await, 204);
            assert_eq!(udp_query(second, "retained.dns.test.", 5).await, fake);
        }
        fixture.stop().await;
        wait_dns_released(second).await;
    }
}

#[tokio::test]
async fn same_bind_tcp_uses_new_generation_then_migration_drains_admitted_tcp_and_udp() {
    let upstream_old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_new = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (first, tcp, udp) = reserve_dns().await;
    drop((tcp, udp));
    let fixture = Fixture::new(
        &first.to_string(),
        &upstream_old.local_addr().unwrap().to_string(),
        false,
    )
    .await;
    let mut old_tcp = bounded(TcpStream::connect(first)).await.unwrap();
    send_tcp(&mut old_tcp, "accepted-before-reload.test.", 10).await;
    let (request, peer) = receive_upstream(&upstream_old).await;
    upstream_old
        .send_to(&answer(&request, Ipv4Addr::new(192, 0, 2, 1)), peer)
        .await
        .unwrap();
    assert_eq!(
        read_tcp(&mut old_tcp, 10).await,
        Ipv4Addr::new(192, 0, 2, 1)
    );

    send_tcp(&mut old_tcp, "same-bind-in-flight-before-reload.test.", 15).await;
    let (same_bind_pending, same_bind_peer) = receive_upstream(&upstream_old).await;
    let mut candidate = fixture.initial.clone();
    candidate["dns"]["nameserver"] = json!([upstream_new.local_addr().unwrap().to_string()]);
    // An unchanged socket plan needs no retirement ACK, even with an admitted
    // old-generation query. Its lease still receives the old answer afterward.
    assert_eq!(fixture.put(&candidate, false).await, 204);
    upstream_old
        .send_to(
            &answer(&same_bind_pending, Ipv4Addr::new(192, 0, 2, 15)),
            same_bind_peer,
        )
        .await
        .unwrap();
    assert_eq!(
        read_tcp(&mut old_tcp, 15).await,
        Ipv4Addr::new(192, 0, 2, 15)
    );
    send_tcp(&mut old_tcp, "same-bind-new-generation.test.", 12).await;
    let (request, peer) = receive_upstream(&upstream_new).await;
    upstream_new
        .send_to(&answer(&request, Ipv4Addr::new(192, 0, 2, 3)), peer)
        .await
        .unwrap();
    assert_eq!(
        read_tcp(&mut old_tcp, 12).await,
        Ipv4Addr::new(192, 0, 2, 3)
    );

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(&query("in-flight-before-reload.test.", 11), first)
        .await
        .unwrap();
    let (pending_udp, udp_peer) = receive_upstream(&upstream_new).await;
    send_tcp(&mut old_tcp, "admitted-tcp-before-move.test.", 14).await;
    let (pending_tcp, tcp_peer) = receive_upstream(&upstream_new).await;
    let mut idle = bounded(TcpStream::connect(first)).await.unwrap();
    let mut partial = bounded(TcpStream::connect(first)).await.unwrap();
    bounded(partial.write_all(&[0])).await.unwrap();
    let (second, tcp, udp) = reserve_dns().await;
    candidate["dns"]["listen"] = json!(second.to_string());
    candidate["dns"]["nameserver"] = json!([upstream_old.local_addr().unwrap().to_string()]);
    candidate["proxy-groups"][0]["name"] = json!("dns-migrated");
    drop((tcp, udp));
    let receipt = fixture.start_put(&candidate).await;
    // Publication is an Apply-entered barrier, not a completed DNS retirement.
    // The PUT ACK waits for the held queries, so release them before reading it.
    fixture.wait_marker("dns-migrated").await;
    assert_tcp_closed(&mut idle).await;
    assert_tcp_closed(&mut partial).await;
    upstream_new
        .send_to(&answer(&pending_udp, Ipv4Addr::new(192, 0, 2, 2)), udp_peer)
        .await
        .unwrap();
    let mut bytes = [0; 2048];
    let (length, source) = bounded(client.recv_from(&mut bytes)).await.unwrap();
    assert_eq!(source, first);
    assert_eq!(address(&bytes[..length], 11), Ipv4Addr::new(192, 0, 2, 2));
    upstream_new
        .send_to(&answer(&pending_tcp, Ipv4Addr::new(192, 0, 2, 5)), tcp_peer)
        .await
        .unwrap();
    assert_eq!(
        read_tcp(&mut old_tcp, 14).await,
        Ipv4Addr::new(192, 0, 2, 5)
    );
    assert_tcp_closed(&mut old_tcp).await;
    assert_eq!(Fixture::response(receipt).await.0, 204);
    client
        .send_to(&query("new-listener-new-generation.test.", 13), second)
        .await
        .unwrap();
    let (request, peer) = receive_upstream(&upstream_old).await;
    upstream_old
        .send_to(&answer(&request, Ipv4Addr::new(192, 0, 2, 4)), peer)
        .await
        .unwrap();
    let (length, source) = bounded(client.recv_from(&mut bytes)).await.unwrap();
    assert_eq!(source, second);
    assert_eq!(address(&bytes[..length], 13), Ipv4Addr::new(192, 0, 2, 4));
    drop(old_tcp);
    fixture.stop().await;
    wait_dns_released(first).await;
    wait_dns_released(second).await;
}

#[tokio::test]
async fn dns_tcp_or_udp_bind_failure_keeps_old_auth_rules_dns_and_releases_partial_bind() {
    for occupied_tcp in [true, false] {
        let (old, tcp, udp) = reserve_dns().await;
        drop((tcp, udp));
        let fixture = Fixture::new(&old.to_string(), "127.0.0.1:9", true).await;
        let fake = udp_query(old, "rollback.dns.test.", 20).await;
        let (target, tcp, udp) = reserve_dns().await;
        let (tcp, udp) = if occupied_tcp {
            drop(udp);
            (Some(tcp), None)
        } else {
            drop(tcp);
            (None, Some(udp))
        };
        let mut candidate = fixture.initial.clone();
        candidate["dns"]["listen"] = json!(target.to_string());
        candidate["authentication"] = json!([format!("fixture:{NEW}")]);
        candidate["rules"] = json!(["MATCH,REJECT"]);
        assert_eq!(fixture.put(&candidate, true).await, 503);
        assert_eq!(authenticate(fixture.mixed, NEW).await.1, 1);
        assert_direct_route(&fixture).await;
        assert_eq!(udp_query(old, "rollback.dns.test.", 21).await, fake);
        let mut current_tcp = bounded(TcpStream::connect(old)).await.unwrap();
        send_tcp(&mut current_tcp, "rollback.dns.test.", 22).await;
        assert_eq!(read_tcp(&mut current_tcp, 22).await, fake);
        if occupied_tcp {
            drop(UdpSocket::bind(target).await.unwrap());
        } else {
            drop(TcpListener::bind(target).await.unwrap());
        }
        drop((tcp, udp, current_tcp));
        fixture.stop().await;
    }
}

#[tokio::test]
async fn force_false_updates_dns_while_preserving_traditional_listener_and_lan_settings() {
    let fixture = Fixture::new("", "127.0.0.1:9", true).await;
    let replacement = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (dns, tcp, udp) = reserve_dns().await;
    let mut candidate = fixture.initial.clone();
    candidate["mixed-port"] = json!(replacement.local_addr().unwrap().port());
    candidate["allow-lan"] = json!(true);
    candidate["bind-address"] = json!("127.0.0.2");
    candidate["authentication"] = json!([format!("fixture:{NEW}")]);
    candidate["dns"]["listen"] = json!(dns.to_string());
    drop((tcp, udp));
    assert_eq!(fixture.put(&candidate, false).await, 204);
    assert_eq!(
        udp_query(dns, "force-independent.test.", 30).await.octets()[..2],
        [198, 18]
    );
    let (status, current) = fixture.request("GET", "/configs", Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(current["mixed-port"], fixture.mixed.port());
    assert_eq!(current["allow-lan"], false);
    assert_eq!(current["bind-address"], "127.0.0.1");
    assert_eq!(authenticate(fixture.mixed, OLD).await.1, 1);
    assert_eq!(authenticate(fixture.mixed, NEW).await.1, 0);
    fixture.stop().await;
}

#[tokio::test]
async fn normal_dns_can_disable_then_enable_its_runtime_and_independent_listener() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (dns, tcp, udp) = reserve_dns().await;
    drop((tcp, udp));
    let fixture = Fixture::new(
        &dns.to_string(),
        &upstream.local_addr().unwrap().to_string(),
        false,
    )
    .await;
    let mut candidate = fixture.initial.clone();
    candidate["dns"]["enable"] = json!(false);
    assert_eq!(fixture.put(&candidate, false).await, 204);
    wait_dns_released(dns).await;
    candidate["dns"]["enable"] = json!(true);
    assert_eq!(fixture.put(&candidate, false).await, 204);
    let mut client = bounded(TcpStream::connect(dns)).await.unwrap();
    send_tcp(&mut client, "reenabled-normal-dns.test.", 35).await;
    let (request, peer) = receive_upstream(&upstream).await;
    upstream
        .send_to(&answer(&request, Ipv4Addr::new(192, 0, 2, 35)), peer)
        .await
        .unwrap();
    assert_eq!(
        read_tcp(&mut client, 35).await,
        Ipv4Addr::new(192, 0, 2, 35)
    );
    drop(client);
    fixture.stop().await;
}

#[tokio::test]
async fn file_reload_can_move_dns_but_still_rejects_traditional_listener_changes() {
    let (first, tcp, udp) = reserve_dns().await;
    drop((tcp, udp));
    let fixture = Fixture::new(&first.to_string(), "127.0.0.1:9", true).await;
    let fake = udp_query(first, "file-reload.test.", 40).await;
    let (second, tcp, udp) = reserve_dns().await;
    let mut candidate = fixture.initial.clone();
    candidate["dns"]["listen"] = json!(second.to_string());
    fs::write(
        fixture.directory.0.join("config.yaml"),
        candidate.to_string(),
    )
    .unwrap();
    drop((tcp, udp));
    bounded(fixture.handle.reload_from_file().unwrap())
        .await
        .unwrap();
    assert_eq!(udp_query(second, "file-reload.test.", 41).await, fake);
    wait_dns_released(first).await;
    let replacement = TcpListener::bind("127.0.0.1:0").await.unwrap();
    candidate["mixed-port"] = json!(replacement.local_addr().unwrap().port());
    fs::write(
        fixture.directory.0.join("config.yaml"),
        candidate.to_string(),
    )
    .unwrap();
    assert!(matches!(
        bounded(fixture.handle.reload_from_file().unwrap()).await,
        Err(ReloadError::RequiresRestart)
    ));
    assert_direct_route(&fixture).await;
    assert_eq!(udp_query(second, "file-reload.test.", 42).await, fake);
    fixture.stop().await;
}

#[test]
fn changing_dns_bindings_with_active_transparent_loop_guards_requires_restart() {
    let initial = config(17890, "127.0.0.1:1053", "127.0.0.1:9", true);
    for transparent in ["redir-port", "tproxy-port"] {
        let mut current = parse_config_str(&initial.to_string()).unwrap();
        if transparent == "redir-port" {
            current.general.redir_port = Some(17891);
        } else {
            current.general.tproxy_port = Some(17891);
        }
        for listen in ["127.0.0.1:2053", "", "127.0.0.1:0"] {
            let mut candidate = current.clone();
            candidate.dns.listen = listen.into();
            assert!(matches!(
                crate::http_reload::validate(
                    &current,
                    &candidate,
                    std::path::Path::new("/synthetic"),
                    true,
                    true,
                    None,
                    false
                ),
                Err(ReloadError::RequiresRestart)
            ));
            assert!(matches!(
                crate::reload_policy::validate(
                    &current,
                    &candidate,
                    std::path::Path::new("/synthetic")
                ),
                Err(ReloadError::RequiresRestart)
            ));
        }
    }
}

#[tokio::test]
async fn global_stop_cancels_pending_udp_and_tcp_queries_and_joins_dns_owners() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (dns, tcp, udp) = reserve_dns().await;
    drop((tcp, udp));
    let fixture = Fixture::new(
        &dns.to_string(),
        &upstream.local_addr().unwrap().to_string(),
        false,
    )
    .await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(&query("pending-udp-stop.test.", 50), dns)
        .await
        .unwrap();
    let _udp_request = receive_upstream(&upstream).await;
    let mut tcp_client = bounded(TcpStream::connect(dns)).await.unwrap();
    send_tcp(&mut tcp_client, "pending-tcp-stop.test.", 51).await;
    let _tcp_request = receive_upstream(&upstream).await;
    let (current_dns, tcp, udp) = reserve_dns().await;
    let mut candidate = fixture.initial.clone();
    candidate["dns"]["listen"] = json!(current_dns.to_string());
    candidate["proxy-groups"][0]["name"] = json!("dns-stop-migrated");
    drop((tcp, udp));
    let receipt = fixture.start_put(&candidate).await;
    fixture.wait_marker("dns-stop-migrated").await;
    client
        .send_to(&query("pending-current-udp-stop.test.", 52), current_dns)
        .await
        .unwrap();
    let _current_udp_request = receive_upstream(&upstream).await;
    let mut current_tcp = bounded(TcpStream::connect(current_dns)).await.unwrap();
    send_tcp(&mut current_tcp, "pending-current-tcp-stop.test.", 53).await;
    let _current_tcp_request = receive_upstream(&upstream).await;
    drop(receipt);
    // Both generations have admitted work awaiting our withheld answers.
    // Joining within two seconds proves cancellation rather than a DNS timeout.
    timeout(Duration::from_secs(2), fixture.stop())
        .await
        .unwrap();
    assert_tcp_closed(&mut tcp_client).await;
    assert_tcp_closed(&mut current_tcp).await;
    wait_dns_released(dns).await;
    wait_dns_released(current_dns).await;
}
