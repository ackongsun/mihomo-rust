#![cfg(unix)]

use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);
const IO_WAIT: Duration = Duration::from_secs(2);
const SUCCESS: &str = "runtime configuration reloaded";
const REJECTED: &str = "runtime configuration reload rejected";
const OLD: (&str, &str) = ("reload-old", "old-synthetic-password");
const NEW: (&str, &str) = ("reload-new", "new-synthetic-password");
const FINAL: (&str, &str) = ("reload-final", "final-synthetic-password");
const CONTROL_SECRET: &str = "reload-synthetic-controller-secret";
const INVALID_SECRET: &str = "reload-synthetic-malformed-secret";

struct RunDirectory(PathBuf);

impl RunDirectory {
    fn new(config: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "mihomo-process-reload-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("config.yaml"), config).unwrap();
        // Both startup and HUP must use -d/config.yaml, independently of cwd.
        fs::create_dir(root.join("unrelated-cwd")).unwrap();
        fs::write(root.join("unrelated-cwd/config.yaml"), "rules: [").unwrap();
        Self(root)
    }
}

impl Drop for RunDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn configuration(
    mixed: SocketAddr,
    controller: SocketAddr,
    level: &str,
    route: &str,
    authentication: (&str, &str),
    marker: &str,
) -> String {
    format!(
        "mixed-port: {}\nexternal-controller: '{controller}'\nsecret: {CONTROL_SECRET}\nallow-lan: false\nbind-address: 127.0.0.1\nprofile: {{store-selected: false, store-fake-ip: false}}\nlog: {{log-file: logs/core.log, log-level: {level}, log-max-size: 65536, log-max-backups: 0}}\nauthentication: ['{}:{}']\nproxy-groups: [{{name: {marker}, type: select, proxies: [DIRECT, REJECT]}}]\nrules: ['MATCH,{route}']\n",
        mixed.port(), authentication.0, authentication.1
    )
}

fn socket(address: SocketAddr) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&address, IO_WAIT)?;
    stream.set_read_timeout(Some(IO_WAIT))?;
    stream.set_write_timeout(Some(IO_WAIT))?;
    Ok(stream)
}

struct Process {
    child: Child,
    directory: RunDirectory,
    mixed: SocketAddr,
    controller: SocketAddr,
    pid: u32,
}

impl Process {
    fn start(level: &str) -> Self {
        // Keep both ports reserved until the complete synthetic configuration
        // exists. No functional connection or datagram is ever retransmitted.
        let mixed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let controller = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mixed_address = mixed.local_addr().unwrap();
        let controller_address = controller.local_addr().unwrap();
        let directory = RunDirectory::new(&configuration(
            mixed_address,
            controller_address,
            level,
            "DIRECT",
            OLD,
            "initial-generation",
        ));
        let stdout = fs::File::create(directory.0.join("stdout.capture")).unwrap();
        let stderr = fs::File::create(directory.0.join("stderr.capture")).unwrap();
        drop((mixed, controller));
        let child = Command::new(env!("CARGO_BIN_EXE_mihomo"))
            .arg("-d")
            .arg(&directory.0)
            .current_dir(directory.0.join("unrelated-cwd"))
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut process = Self {
            child,
            directory,
            mixed: mixed_address,
            controller: controller_address,
            pid,
        };
        process.wait_marker("initial-generation");
        process
    }

    fn diagnostics(&self) -> String {
        let mut evidence = String::new();
        for name in ["stdout.capture", "stderr.capture", "logs/core.log"] {
            let text = fs::read_to_string(self.directory.0.join(name)).unwrap_or_default();
            evidence.push_str(&format!(" {name}={:?}", text.escape_debug().to_string()));
        }
        for value in [
            OLD.0,
            OLD.1,
            NEW.0,
            NEW.1,
            FINAL.0,
            FINAL.1,
            CONTROL_SECRET,
            INVALID_SECRET,
        ] {
            evidence = evidence.replace(value, "[redacted synthetic credential]");
        }
        evidence
    }

    fn fail(&mut self, reason: &str) -> ! {
        let killed = self.child.kill();
        let status = self.child.wait();
        panic!(
            "{reason}; kill={killed:?}; status={status:?};{}",
            self.diagnostics()
        );
    }

    fn wait_for(&mut self, reason: &str, mut ready: impl FnMut(&Self) -> bool) {
        let deadline = Instant::now() + WAIT;
        loop {
            if self.child.try_wait().unwrap().is_some() {
                self.fail("reload fixture process exited unexpectedly");
            }
            assert_eq!(self.child.id(), self.pid);
            if ready(self) {
                return;
            }
            if Instant::now() >= deadline {
                self.fail(reason);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn api(&self, method: &str, path: &str) -> io::Result<(u16, serde_json::Value)> {
        let mut stream = socket(self.controller)?;
        stream.write_all(format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {CONTROL_SECRET}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ).as_bytes())?;
        let mut bytes = Vec::new();
        (&mut stream).take(128 * 1024).read_to_end(&mut bytes)?;
        let end = bytes
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .ok_or_else(|| io::Error::other("incomplete synthetic controller headers"))?;
        let code = std::str::from_utf8(&bytes[..end])
            .ok()
            .and_then(|head| head.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| io::Error::other("invalid synthetic controller status"))?;
        let json = serde_json::from_slice(&bytes[end + 4..])
            .map_err(|_| io::Error::other("invalid synthetic controller JSON"))?;
        Ok((code, json))
    }

    fn wait_marker(&mut self, marker: &str) {
        // Controller metadata is a readiness observation, not a retry of any
        // functional proxy transfer or authentication assertion below.
        self.wait_for("HUP did not publish the expected generation", |process| {
            process
                .api("GET", "/proxies")
                .is_ok_and(|(code, json)| code == 200 && json["proxies"].get(marker).is_some())
        });
    }

    fn log(&self) -> String {
        fs::read_to_string(self.directory.0.join("logs/core.log")).unwrap_or_default()
    }

    fn wait_records(&mut self, message: &str, count: usize) {
        self.wait_for("expected HUP log record was not written", |process| {
            process.log().matches(message).count() >= count
        });
    }

    fn write_config(&self, text: &str) {
        fs::write(self.directory.0.join("config.yaml"), text).unwrap();
    }

    fn signal(&mut self, signal: &str) {
        if self.child.try_wait().unwrap().is_some() {
            self.fail("cannot signal an exited process");
        }
        assert!(Command::new("kill")
            .arg(signal)
            .arg(self.pid.to_string())
            .status()
            .unwrap()
            .success());
    }

    fn assert_no_credentials(&self) {
        let stderr = fs::read_to_string(self.directory.0.join("stderr.capture")).unwrap();
        let log = self.log();
        for secret in [
            OLD.0,
            OLD.1,
            NEW.0,
            NEW.1,
            FINAL.0,
            FINAL.1,
            CONTROL_SECRET,
            INVALID_SECRET,
        ] {
            assert!(!stderr.contains(secret), "credential reached stderr");
            assert!(!log.contains(secret), "credential reached runtime log");
        }
        assert!(stderr.is_empty(), "{}", self.diagnostics());
        assert!(fs::read(self.directory.0.join("stdout.capture"))
            .unwrap()
            .is_empty());
    }

    fn terminate(&mut self) {
        self.signal("-TERM");
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                if status.code() != Some(0) {
                    self.fail("TERM did not exit normally");
                }
                break;
            }
            if Instant::now() >= deadline {
                self.fail("TERM did not drain the reload supervisor");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.assert_no_credentials();
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("reload fixture diagnostics:{}", self.diagnostics());
        }
    }
}

fn authenticate(address: SocketAddr, credentials: (&str, &str)) -> (TcpStream, u8) {
    let mut stream = socket(address).unwrap();
    stream.write_all(&[5, 1, 2]).unwrap();
    let mut selected = [0; 2];
    stream.read_exact(&mut selected).unwrap();
    assert_eq!(selected, [5, 2]);
    let mut request = vec![1, credentials.0.len() as u8];
    request.extend_from_slice(credentials.0.as_bytes());
    request.push(credentials.1.len() as u8);
    request.extend_from_slice(credentials.1.as_bytes());
    stream.write_all(&request).unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 1);
    (stream, reply[1])
}

fn connect(address: SocketAddr, credentials: (&str, &str), destination: SocketAddr) -> TcpStream {
    let (mut stream, status) = authenticate(address, credentials);
    assert_eq!(status, 0);
    let SocketAddr::V4(destination) = destination else {
        panic!("fixture target must be IPv4")
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&destination.ip().octets());
    request.extend_from_slice(&destination.port().to_be_bytes());
    stream.write_all(&request).unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).unwrap();
    // Go-compatible SOCKS success acknowledges the accepted request before
    // dialing, so REJECT is asserted via EOF and zero origin admissions.
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    stream
}

fn origin() -> TcpListener {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + WAIT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(IO_WAIT)).unwrap();
                stream.set_write_timeout(Some(IO_WAIT)).unwrap();
                return stream;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("synthetic origin accept failed: {error}"),
        }
        assert!(
            Instant::now() < deadline,
            "DIRECT request did not reach its synthetic origin"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn direct(
    process: &Process,
    credentials: (&str, &str),
    listener: &TcpListener,
) -> (TcpStream, TcpStream) {
    let mut client = connect(process.mixed, credentials, listener.local_addr().unwrap());
    let mut upstream = accept(listener);
    client.write_all(b"direct-request").unwrap();
    let mut request = [0; 14];
    upstream.read_exact(&mut request).unwrap();
    assert_eq!(&request, b"direct-request");
    upstream.write_all(b"direct-response").unwrap();
    let mut reply = [0; 15];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"direct-response");
    (client, upstream)
}

fn rejected(process: &Process, credentials: (&str, &str), listener: &TcpListener) {
    let mut client = connect(process.mixed, credentials, listener.local_addr().unwrap());
    match client.write_all(b"must-not-forward") {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) => {}
        Err(error) => panic!("unexpected rejected SOCKS write result: {error}"),
    }
    match client.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("REJECT must close the new tunnel: {other:?}"),
    }
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "REJECT admitted a connection to the synthetic origin"
    );
}

#[test]
fn hup_reloads_the_fixed_run_directory_without_restarting_or_breaking_old_tunnels() {
    for level in ["info", "silent"] {
        let mut process = Process::start(level);
        let origin = origin();
        let (mut old_tunnel, mut old_origin) = direct(&process, OLD, &origin);
        assert_eq!(process.api("PUT", "/configs").unwrap().0, 501);

        process.write_config(&configuration(
            process.mixed,
            process.controller,
            level,
            "REJECT",
            NEW,
            "rejected-generation",
        ));
        process.signal("-HUP");
        if level == "info" {
            process.wait_records(SUCCESS, 1);
        }
        process.wait_marker("rejected-generation");
        assert_eq!(authenticate(process.mixed, OLD).1, 1);
        rejected(&process, NEW, &origin);

        // A second read of the same config.yaml must replace the first HUP's
        // configuration, rather than reusing startup or the previous payload.
        process.write_config(&configuration(
            process.mixed,
            process.controller,
            level,
            "DIRECT",
            FINAL,
            "restored-generation",
        ));
        process.signal("-HUP");
        if level == "info" {
            process.wait_records(SUCCESS, 2);
        }
        process.wait_marker("restored-generation");
        assert_eq!(authenticate(process.mixed, NEW).1, 1);
        drop(direct(&process, FINAL, &origin));

        old_tunnel.write_all(b"old-after-reloads").unwrap();
        let mut request = [0; 17];
        old_origin.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"old-after-reloads");
        old_tunnel.shutdown(Shutdown::Write).unwrap();
        assert_eq!(old_origin.read(&mut [0; 1]).unwrap(), 0);
        old_origin.write_all(b"tail-after-half-close").unwrap();
        old_origin.shutdown(Shutdown::Write).unwrap();
        let mut tail = Vec::new();
        old_tunnel.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, b"tail-after-half-close");
        drop((old_tunnel, old_origin));
        assert_eq!(process.api("PUT", "/configs").unwrap().0, 501);
        if level == "silent" {
            assert!(process.log().is_empty());
        }
        process.terminate();
    }
}

#[test]
fn hup_rejects_bad_yaml_and_listener_changes_then_accepts_the_next_valid_file() {
    let mut process = Process::start("info");
    let origin = origin();
    process.write_config(&format!(
        "authentication: ['fixture:{INVALID_SECRET}']\nrules: ["
    ));
    process.signal("-HUP");
    process.wait_records(REJECTED, 1);
    process.wait_marker("initial-generation");
    drop(direct(&process, OLD, &origin));

    let reserved = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let changed = reserved.local_addr().unwrap();
    process.write_config(&configuration(
        changed,
        process.controller,
        "info",
        "REJECT",
        NEW,
        "must-restart",
    ));
    process.signal("-HUP");
    process.wait_records(REJECTED, 2);
    assert!(
        process.log().lines().any(|line| {
            line.contains(REJECTED) && line.to_ascii_lowercase().contains("restart")
        }),
        "listener changes must be classified as requiring restart"
    );
    process.wait_marker("initial-generation");
    drop(direct(&process, OLD, &origin));

    process.write_config(&configuration(
        process.mixed,
        process.controller,
        "info",
        "REJECT",
        NEW,
        "accepted-after-rejection",
    ));
    process.signal("-HUP");
    process.wait_records(SUCCESS, 1);
    process.wait_marker("accepted-after-rejection");
    rejected(&process, NEW, &origin);
    assert_eq!(process.api("PUT", "/configs").unwrap().0, 501);
    process.terminate();
}

#[test]
fn term_drains_a_hup_waiting_for_required_provider_download() {
    let mut process = Process::start("info");
    let origin = origin();
    let mut pending = configuration(
        process.mixed,
        process.controller,
        "info",
        "DIRECT",
        OLD,
        "pending-provider-generation",
    );
    pending.push_str(&format!(
        "rule-providers: {{pending: {{type: http, behavior: domain, format: text, path: downloaded.txt, url: 'http://{}/pending', interval: 0}}}}\n",
        origin.local_addr().unwrap()
    ));
    process.write_config(&pending);
    process.signal("-HUP");
    let mut peer = accept(&origin);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"GET /pending HTTP/1.1\r\n"));
    assert!(!process.directory.0.join("downloaded.txt").exists());
    assert!(fs::read_dir(&process.directory.0).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".mihomo-provider-candidate-")
    }));

    // Retain the directory after process exit so fixture Drop cannot conceal
    // a leaked candidate directory. The origin never sends a response.
    process.terminate();
    match peer.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("TERM retained a pending reload download socket: {other:?}"),
    }
    assert!(!process.directory.0.join("downloaded.txt").exists());
    assert!(fs::read_dir(&process.directory.0).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".mihomo-provider-")
    }));
    assert!(!process.log().contains(SUCCESS));
}
