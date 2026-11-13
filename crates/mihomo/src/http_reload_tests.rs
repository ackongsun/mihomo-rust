//! Public HTTP reloads exercised through the real application supervisor.
#![cfg(unix)]

use std::{fs, io, net::SocketAddr, path::PathBuf, time::Duration};

use mihomo_config::parse_config_str;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinSet,
    time::{sleep, timeout, Instant},
};

use crate::ProxyServer;

const WAIT: Duration = Duration::from_secs(10);
const SECRET: &str = "synthetic-http-reload-controller";
const OLD: &str = "synthetic-old-password";
const NEW: &str = "synthetic-new-password";

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-http-reload-XXXXXX")).unwrap())
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, Debug)]
struct Ports {
    mixed: u16,
    http: u16,
    socks: u16,
}
impl Ports {
    async fn reserve() -> (Self, Vec<TcpListener>) {
        let mut listeners = Vec::new();
        for _ in 0..3 {
            listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
        }
        (
            Self {
                mixed: listeners[0].local_addr().unwrap().port(),
                http: listeners[1].local_addr().unwrap().port(),
                socks: listeners[2].local_addr().unwrap().port(),
            },
            listeners,
        )
    }
    fn address(self, port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }
}

fn configuration(ports: Ports, password: &str, mode: &str, route: &str) -> String {
    format!(
        "mixed-port: {}\nport: {}\nsocks-port: {}\nallow-lan: false\nbind-address: 127.0.0.1\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nexternal-controller-cors: {{allow-origins: ['https://old.synthetic.test']}}\nprofile: {{store-selected: false, store-fake-ip: false}}\nauthentication: ['fixture:{password}']\nmode: {mode}\nrules: ['MATCH,{route}']\n",
        ports.mixed, ports.http, ports.socks
    )
}

struct Response {
    status: u16,
    head: String,
    body: Vec<u8>,
}
impl Response {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

async fn send(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    secret: &str,
) -> TcpStream {
    let mut socket = timeout(WAIT, TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, socket.write_all(format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nOrigin: https://old.synthetic.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
    ).as_bytes())).await.unwrap().unwrap();
    socket
}

async fn response(socket: TcpStream) -> Response {
    timeout(WAIT, async {
        let mut bytes = Vec::new();
        socket.take(262_145).read_to_end(&mut bytes).await.unwrap();
        assert!(
            bytes.len() <= 262_144,
            "synthetic API reply exceeded its bound"
        );
        let end = bytes
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap()
            + 4;
        let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
        let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        Response {
            status,
            head,
            body: bytes[end..].to_vec(),
        }
    })
    .await
    .unwrap()
}

struct Fixture {
    directory: Directory,
    ports: Ports,
    controller: SocketAddr,
    initial: String,
    stop: Option<oneshot::Sender<()>>,
    jobs: JoinSet<io::Result<()>>,
}
impl Fixture {
    async fn new(extra: &str) -> Self {
        let (ports, reservations) = Ports::reserve().await;
        let initial = format!("{}{extra}", configuration(ports, OLD, "rule", "DIRECT"));
        let directory = Directory::new();
        fs::write(directory.0.join("config.yaml"), &initial).unwrap();
        let config = parse_config_str(&initial).unwrap();
        drop(reservations);
        let server = ProxyServer::bind_in_dir(&config, &directory.0)
            .await
            .unwrap();
        let controller = server.controller_addr().unwrap().unwrap();
        let (stop, stopped) = oneshot::channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Self {
            directory,
            ports,
            controller,
            initial,
            stop: Some(stop),
            jobs,
        }
    }
    async fn request(&self, method: &str, path: &str, body: Value) -> Response {
        response(send(self.controller, method, path, &body.to_string(), SECRET).await).await
    }
    async fn put(&self, path: &str, yaml: &str) -> Response {
        self.request("PUT", path, json!({"payload": yaml})).await
    }
    async fn view(&self) -> Value {
        let reply = self.request("GET", "/configs", Value::Null).await;
        assert_eq!(reply.status, 200);
        reply.json()
    }
    async fn stop(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        timeout(WAIT, async {
            while let Some(result) = self.jobs.join_next().await {
                result.unwrap().unwrap();
            }
        })
        .await
        .unwrap();
    }
}

async fn authenticate(address: SocketAddr, password: &str) -> (TcpStream, u8) {
    timeout(WAIT, async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(&[5, 1, 2]).await.unwrap();
        let mut selected = [0; 2];
        stream.read_exact(&mut selected).await.unwrap();
        assert_eq!(selected, [5, 2]);
        let mut credentials = vec![1, 7];
        credentials.extend_from_slice(b"fixture");
        credentials.push(password.len() as u8);
        credentials.extend_from_slice(password.as_bytes());
        stream.write_all(&credentials).await.unwrap();
        let mut result = [0; 2];
        stream.read_exact(&mut result).await.unwrap();
        assert_eq!(result[0], 1);
        (stream, result[1])
    })
    .await
    .unwrap()
}

async fn tunnel(address: SocketAddr, password: &str, target: SocketAddr) -> TcpStream {
    let (mut client, status) = authenticate(address, password).await;
    assert_eq!(status, 0);
    timeout(WAIT, async {
        let std::net::IpAddr::V4(ip) = target.ip() else {
            panic!("IPv4 fixture required");
        };
        let mut bytes = vec![5, 1, 0, 1];
        bytes.extend_from_slice(&ip.octets());
        bytes.extend_from_slice(&target.port().to_be_bytes());
        client.write_all(&bytes).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    })
    .await
    .unwrap();
    client
}

async fn direct(address: SocketAddr, password: &str) -> (TcpStream, TcpStream) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tunnel(address, password, origin.local_addr().unwrap()).await;
    let (mut peer, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
    exchange(&mut client, &mut peer, b"synthetic-direct").await;
    (client, peer)
}

async fn exchange(client: &mut TcpStream, peer: &mut TcpStream, bytes: &[u8]) {
    timeout(WAIT, async {
        client.write_all(bytes).await.unwrap();
        let mut incoming = vec![0; bytes.len()];
        peer.read_exact(&mut incoming).await.unwrap();
        assert_eq!(incoming, bytes);
        peer.write_all(bytes).await.unwrap();
        client.read_exact(&mut incoming).await.unwrap();
        assert_eq!(incoming, bytes);
    })
    .await
    .unwrap();
}

async fn rejected(address: SocketAddr, password: &str) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = tunnel(address, password, origin.local_addr().unwrap()).await;
    timeout(WAIT, async {
        match client.read(&mut [0]).await {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("REJECT did not close the synthetic tunnel: {other:?}"),
        }
        // A queued connection would be immediately ready; this is an origin
        // admission check, not a retried functional transaction.
        assert!(timeout(Duration::from_millis(20), origin.accept())
            .await
            .is_err());
    })
    .await
    .unwrap();
}

fn assert_ports(view: &Value, ports: Ports) {
    assert_eq!(view["mixed-port"], ports.mixed);
    assert_eq!(view["port"], ports.http);
    assert_eq!(view["socks-port"], ports.socks);
}

#[tokio::test]
async fn payload_wins_over_invalid_path_and_never_replaces_the_default_file() {
    let fixture = Fixture::new("").await;
    let payload = configuration(fixture.ports, NEW, "rule", "REJECT");
    let reply = fixture
        .request(
            "PUT",
            "/configs",
            json!({"path": "../invalid-relative.yaml", "payload": payload}),
        )
        .await;
    assert_eq!(reply.status, 204);
    assert!(reply.body.is_empty());
    assert_eq!(
        fs::read_to_string(fixture.directory.0.join("config.yaml")).unwrap(),
        fixture.initial
    );
    assert_eq!(
        authenticate(fixture.ports.address(fixture.ports.mixed), OLD)
            .await
            .1,
        1
    );
    rejected(fixture.ports.address(fixture.ports.mixed), NEW).await;
    assert_eq!(
        fixture.request("PUT", "/configs", json!({})).await.status,
        204
    );
    drop(direct(fixture.ports.address(fixture.ports.mixed), OLD).await);
    fixture.stop().await;
}

#[tokio::test]
async fn absolute_alternate_path_is_one_shot_and_empty_object_rereads_the_fixed_default() {
    let fixture = Fixture::new("").await;
    let alternate = fixture.directory.0.join("alternate.yaml");
    fs::write(
        &alternate,
        configuration(fixture.ports, NEW, "rule", "REJECT"),
    )
    .unwrap();
    assert_eq!(
        fixture
            .request("PUT", "/configs", json!({"path": alternate}))
            .await
            .status,
        204
    );
    rejected(fixture.ports.address(fixture.ports.mixed), NEW).await;
    let default = configuration(fixture.ports, OLD, "direct", "REJECT");
    fs::write(fixture.directory.0.join("config.yaml"), default).unwrap();
    assert_eq!(
        fixture
            .request("PUT", "/configs/", json!({"payload": ""}))
            .await
            .status,
        204
    );
    assert_eq!(fixture.view().await["mode"], "direct");
    drop(direct(fixture.ports.address(fixture.ports.mixed), OLD).await);
    fixture.stop().await;
}

#[tokio::test]
async fn non_true_force_retains_real_listeners_and_lan_policy_but_updates_auth_routes_and_mode() {
    let fixture = Fixture::new("").await;
    let (candidate_ports, reservations) = Ports::reserve().await;
    let candidate = configuration(candidate_ports, NEW, "rule", "REJECT")
        .replace("allow-lan: false", "allow-lan: true")
        .replace("bind-address: 127.0.0.1", "bind-address: 127.0.0.2");
    for path in [
        "/configs",
        "/configs?force=false",
        "/configs?force=True",
        "/configs?force=1",
    ] {
        assert_eq!(fixture.put(path, &candidate).await.status, 204);
        let view = fixture.view().await;
        assert_ports(&view, fixture.ports);
        assert_eq!(view["allow-lan"], false);
        assert_eq!(view["bind-address"], "127.0.0.1");
        assert_eq!(
            authenticate(fixture.ports.address(fixture.ports.socks), OLD)
                .await
                .1,
            1
        );
        rejected(fixture.ports.address(fixture.ports.mixed), NEW).await;
        let direct_mode = candidate.replace("mode: rule", "mode: direct");
        assert_eq!(fixture.put(path, &direct_mode).await.status, 204);
        assert_eq!(fixture.view().await["mode"], "direct");
        drop(direct(fixture.ports.address(fixture.ports.socks), NEW).await);
    }
    drop(reservations);
    fixture.stop().await;
}

#[tokio::test]
async fn put_retains_the_controller_address_secret_and_cors() {
    let fixture = Fixture::new("").await;
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let candidate_address = reservation.local_addr().unwrap();
    let candidate = configuration(fixture.ports, NEW, "direct", "REJECT")
        .replace(
            "external-controller: 127.0.0.1:0",
            &format!("external-controller: {candidate_address}"),
        )
        .replace(SECRET, "synthetic-replacement-secret")
        .replace("https://old.synthetic.test", "https://new.synthetic.test");
    assert_eq!(
        fixture.put("/configs?force=true", &candidate).await.status,
        204
    );
    let reply = fixture.request("GET", "/configs", Value::Null).await;
    assert_eq!(reply.status, 200);
    assert!(reply
        .head
        .to_ascii_lowercase()
        .contains("access-control-allow-origin: https://old.synthetic.test"));
    let denied = response(
        send(
            fixture.controller,
            "GET",
            "/configs",
            "",
            "synthetic-replacement-secret",
        )
        .await,
    )
    .await;
    assert_eq!(denied.status, 401);
    drop(reservation);
    assert!(TcpStream::connect(candidate_address).await.is_err());
    drop(direct(fixture.ports.address(fixture.ports.mixed), NEW).await);
    fixture.stop().await;
}

#[tokio::test]
async fn force_true_moves_disables_and_enables_all_three_traditional_listeners() {
    let fixture = Fixture::new("").await;
    let (mut old_client, mut old_peer) =
        direct(fixture.ports.address(fixture.ports.mixed), OLD).await;
    let (new_ports, reservations) = Ports::reserve().await;
    drop(reservations);
    assert_eq!(
        fixture
            .put(
                "/configs?force=true",
                &configuration(new_ports, NEW, "rule", "DIRECT")
            )
            .await
            .status,
        204
    );
    assert_ports(&fixture.view().await, new_ports);
    for port in [fixture.ports.mixed, fixture.ports.http, fixture.ports.socks] {
        assert!(TcpStream::connect(fixture.ports.address(port))
            .await
            .is_err());
    }
    drop(direct(new_ports.address(new_ports.mixed), NEW).await);
    drop(direct(new_ports.address(new_ports.socks), NEW).await);
    // HTTP-only listener must still handle its own protocol after migration.
    let reply = response(
        send(
            new_ports.address(new_ports.http),
            "GET",
            "http://127.0.0.1:9/",
            "",
            "unused",
        )
        .await,
    )
    .await;
    assert_eq!(reply.status, 407);
    exchange(&mut old_client, &mut old_peer, b"old-after-listener-move").await;

    let disabled = Ports {
        mixed: 0,
        http: 0,
        socks: 0,
    };
    assert_eq!(
        fixture
            .put(
                "/configs?force=true",
                &configuration(disabled, NEW, "rule", "REJECT")
            )
            .await
            .status,
        204
    );
    assert_ports(&fixture.view().await, disabled);
    for port in [new_ports.mixed, new_ports.http, new_ports.socks] {
        assert!(TcpStream::connect(new_ports.address(port)).await.is_err());
    }
    assert_eq!(
        fixture
            .put(
                "/configs?force=true",
                &configuration(new_ports, NEW, "rule", "DIRECT")
            )
            .await
            .status,
        204
    );
    drop(direct(new_ports.address(new_ports.mixed), NEW).await);
    timeout(WAIT, async {
        old_client.shutdown().await.unwrap();
        assert_eq!(old_peer.read(&mut [0]).await.unwrap(), 0);
        old_peer
            .write_all(b"tail-after-listener-reload")
            .await
            .unwrap();
        old_peer.shutdown().await.unwrap();
        let mut tail = Vec::new();
        old_client.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail-after-listener-reload");
    })
    .await
    .unwrap();
    fixture.stop().await;
}

#[tokio::test]
async fn force_true_can_reassign_a_bound_mixed_port_to_socks_without_breaking_old_flows() {
    let fixture = Fixture::new("").await;
    let (mut client, mut peer) = direct(fixture.ports.address(fixture.ports.mixed), OLD).await;
    let swapped = Ports {
        mixed: 0,
        http: fixture.ports.http,
        socks: fixture.ports.mixed,
    };
    assert_eq!(
        fixture
            .put(
                "/configs?force=true",
                &configuration(swapped, NEW, "rule", "DIRECT")
            )
            .await
            .status,
        204
    );
    assert_ports(&fixture.view().await, swapped);
    drop(direct(swapped.address(swapped.socks), NEW).await);
    // SOCKS success alone would also pass if the old mixed handler survived.
    // A fresh HTTP request must now be rejected rather than receive mixed's 407.
    let mut http = send(
        swapped.address(swapped.socks),
        "GET",
        "http://127.0.0.1:9/",
        "",
        "unused",
    )
    .await;
    match timeout(WAIT, http.read(&mut [0])).await.unwrap() {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("same-port SOCKS replacement retained the old HTTP handler: {other:?}"),
    }
    assert!(
        TcpStream::connect(fixture.ports.address(fixture.ports.socks))
            .await
            .is_err()
    );
    exchange(&mut client, &mut peer, b"mixed-to-socks-old-flow").await;
    fixture.stop().await;
}

#[tokio::test]
async fn occupied_candidate_port_preserves_old_listeners_rules_and_provider_cache() {
    let fixture = Fixture::new(
        "rule-providers: {p: {type: inline, behavior: domain, payload: [old.synthetic.test]}}\n",
    )
    .await;
    let cache = fixture.directory.0.join("provider-cache.txt");
    fs::write(&cache, b"old.synthetic.test\n").unwrap();
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let candidate_ports = Ports {
        mixed: occupied.local_addr().unwrap().port(),
        ..fixture.ports
    };
    let candidate = format!(
        "{}rule-providers: {{p: {{type: file, behavior: domain, format: text, path: provider-cache.txt}}}}\n",
        configuration(candidate_ports, NEW, "rule", "REJECT")
    );
    assert_eq!(
        fixture.put("/configs?force=true", &candidate).await.status,
        503
    );
    assert_ports(&fixture.view().await, fixture.ports);
    assert_eq!(fs::read(&cache).unwrap(), b"old.synthetic.test\n");
    assert_eq!(
        authenticate(fixture.ports.address(fixture.ports.mixed), NEW)
            .await
            .1,
        1
    );
    drop(direct(fixture.ports.address(fixture.ports.mixed), OLD).await);
    let providers = fixture
        .request("GET", "/providers/rules", Value::Null)
        .await;
    assert_eq!(providers.status, 200);
    assert_eq!(providers.json()["providers"]["p"]["vehicleType"], "Inline");
    fixture.stop().await;
}

#[tokio::test]
async fn changes_to_tun_and_unattached_logging_require_restart_even_when_forced() {
    let fixture = Fixture::new("").await;
    // Non-Linux parsing rejects enabled TUN before reload policy runs. Keep
    // that platform boundary rather than admitting an unsupported candidate.
    let tun_status = if cfg!(target_os = "linux") { 409 } else { 400 };
    for (extra, expected) in [
        ("tun: {enable: true}\n", tun_status),
        ("log: {log-level: debug}\n", 409),
        ("log: {log-file: alternate.log}\n", 409),
        ("log: {log-max-size: 65536}\n", 409),
        ("log: {log-max-backups: 0}\n", 409),
    ] {
        let candidate = format!(
            "{}{extra}",
            configuration(fixture.ports, NEW, "rule", "REJECT")
        );
        let reply = fixture.put("/configs?force=true", &candidate).await;
        assert_eq!(
            reply.status, expected,
            "restart resource change was accepted: {extra}"
        );
        assert!(!String::from_utf8_lossy(&reply.body).contains(NEW));
    }
    drop(direct(fixture.ports.address(fixture.ports.mixed), OLD).await);
    fixture.stop().await;
}

#[tokio::test]
async fn runtime_capacities_apply_without_force_and_get_reports_installed_limits() {
    let fixture = Fixture::new("").await;
    for limit in [2, 1, 3] {
        let candidate = format!("{}runtime: {{tcp-max-connections: {limit}, udp-max-connections: {limit}, health-check-concurrency: {limit}}}\n", configuration(fixture.ports, OLD, "rule", "DIRECT"));
        assert_eq!(fixture.put("/configs", &candidate).await.status, 204);
        let view = fixture.view().await;
        for field in [
            "tcp-max-connections",
            "udp-max-connections",
            "health-check-concurrency",
        ] {
            assert_eq!(view["runtime"][field], limit);
        }
        drop(direct(fixture.ports.address(fixture.ports.mixed), OLD).await);
    }
    fixture.stop().await;
}

#[test]
fn force_true_listener_changes_require_restart_with_an_active_transparent_self_loop_guard() {
    // Binding transparent UDP needs Linux privileges. Exercise the admission
    // policy here; this is not a device-level transparent forwarding claim.
    let ports = Ports {
        mixed: 17890,
        http: 17891,
        socks: 17892,
    };
    let directory = std::path::Path::new("/synthetic/http-reload");
    for redir in [true, false] {
        let mut current = parse_config_str(&configuration(ports, OLD, "rule", "DIRECT")).unwrap();
        if redir {
            current.general.redir_port = Some(17893);
        } else {
            current.general.tproxy_port = Some(17893);
        }
        let mut changed = current.clone();
        changed.general.mixed_port = Some(17894);
        assert_eq!(
            crate::http_reload::validate(&current, &changed, directory, true, false, None, false),
            Err(crate::ReloadError::RequiresRestart)
        );
        let mut routing_only = current.clone();
        routing_only.general.mode = "direct".into();
        assert!(crate::http_reload::validate(
            &current,
            &routing_only,
            directory,
            true,
            false,
            None,
            false
        )
        .is_ok());
    }
    // Pure admission still rejects active TUN changes on every host; enabled
    // TUN's parser and actual device construction keep their Linux boundary.
    let mut current = parse_config_str(&configuration(ports, OLD, "rule", "DIRECT")).unwrap();
    current.tun.enable = true;
    let mut changed = current.clone();
    changed.tun.mtu = current.tun.mtu + 1;
    assert_eq!(
        crate::http_reload::validate(&current, &changed, directory, true, false, None, false),
        Err(crate::ReloadError::RequiresRestart)
    );
}

#[tokio::test]
async fn explicit_paths_reject_relative_outside_traversal_symlinks_and_fifo_without_opening_them() {
    let fixture = Fixture::new("").await;
    let outside = Directory::new();
    let alternate = fixture.directory.0.join("alternate.yaml");
    fs::write(&alternate, &fixture.initial).unwrap();
    fs::write(outside.0.join("outside.yaml"), &fixture.initial).unwrap();
    fs::create_dir(fixture.directory.0.join("inside")).unwrap();
    let symlink = fixture.directory.0.join("linked.yaml");
    std::os::unix::fs::symlink(&alternate, &symlink).unwrap();
    let linked_directory = fixture.directory.0.join("linked-directory");
    std::os::unix::fs::symlink(&outside.0, &linked_directory).unwrap();
    let fifo = fixture.directory.0.join("fifo.yaml");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    for path in [
        PathBuf::from("alternate.yaml"),
        outside.0.join("outside.yaml"),
        fixture.directory.0.join("inside/../alternate.yaml"),
        symlink,
        linked_directory.join("outside.yaml"),
        fifo,
    ] {
        let reply = fixture
            .request("PUT", "/configs", json!({"path": path}))
            .await;
        assert_eq!(
            reply.status,
            400,
            "unsafe path accepted: {}",
            path.display()
        );
        assert!(!String::from_utf8_lossy(&reply.body).contains(&path.display().to_string()));
    }
    drop(direct(fixture.ports.address(fixture.ports.mixed), OLD).await);
    fixture.stop().await;
}

#[tokio::test]
async fn default_file_uses_the_same_secure_reader_and_bad_yaml_is_redacted() {
    let fixture = Fixture::new("").await;
    let default = fixture.directory.0.join("config.yaml");
    let alternate = fixture.directory.0.join("alternate.yaml");
    fs::rename(&default, &alternate).unwrap();
    std::os::unix::fs::symlink(&alternate, &default).unwrap();
    assert_eq!(
        fixture.request("PUT", "/configs", json!({})).await.status,
        400
    );
    fs::remove_file(&default).unwrap();
    nix::unistd::mkfifo(
        &default,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    assert_eq!(
        fixture.request("PUT", "/configs", json!({})).await.status,
        400
    );
    fs::remove_file(&default).unwrap();
    fs::write(&default, &fixture.initial).unwrap();
    let invalid = format!("authentication: ['fixture:{NEW}']\nrules: [");
    let reply = fixture.put("/configs", &invalid).await;
    assert_eq!(reply.status, 400);
    assert!(!String::from_utf8_lossy(&reply.body).contains(NEW));
    assert!(!String::from_utf8_lossy(&reply.body).contains("authentication"));
    drop(direct(fixture.ports.address(fixture.ports.mixed), OLD).await);
    fixture.stop().await;
}

#[tokio::test]
async fn disconnected_accepted_http_reload_remains_single_flight_and_finishes_its_provider() {
    let fixture = Fixture::new("").await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let candidate = format!(
        "{}rule-providers: {{p: {{type: http, behavior: domain, format: text, path: downloaded.txt, url: 'http://{}/rules', interval: 0, proxy: DIRECT}}}}\n",
        configuration(fixture.ports, NEW, "rule", "REJECT"),
        origin.local_addr().unwrap()
    );
    let request = send(
        fixture.controller,
        "PUT",
        "/configs",
        &json!({"payload": candidate}).to_string(),
        SECRET,
    )
    .await;
    let (mut peer, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
    timeout(WAIT, async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 8192);
            head.push(peer.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"GET /rules HTTP/1.1\r\n"));
    })
    .await
    .unwrap();
    drop(request);
    assert_eq!(fixture.put("/configs", &fixture.initial).await.status, 409);
    assert!(!fixture.directory.0.join("downloaded.txt").exists());
    let body = b"new.synthetic.test\n";
    timeout(WAIT, async {
        peer.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        peer.write_all(body).await.unwrap();
        peer.shutdown().await.unwrap();
    })
    .await
    .unwrap();
    // Metadata readiness is separate from the one-shot functional assertions.
    let deadline = Instant::now() + WAIT;
    loop {
        let providers = fixture
            .request("GET", "/providers/rules", Value::Null)
            .await;
        assert_eq!(providers.status, 200);
        if providers.json()["providers"].get("p").is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "accepted disconnected reload was cancelled"
        );
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        fs::read(fixture.directory.0.join("downloaded.txt")).unwrap(),
        body
    );
    rejected(fixture.ports.address(fixture.ports.mixed), NEW).await;
    fixture.stop().await;
}
