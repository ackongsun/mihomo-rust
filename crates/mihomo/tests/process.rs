use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct RunDirectory(PathBuf);

impl RunDirectory {
    fn new(config: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mihomo-rust-process-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("config.yaml"), config).unwrap();
        Self(path)
    }

    fn test_config(&self) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_mihomo"))
            .arg("-d")
            .arg(&self.0)
            .arg("-t")
            .output()
            .unwrap()
    }
}

impl Drop for RunDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// A timeout must retain evidence: killing and then discarding the child's
// output hides both startup failures and sanitizer reports. The original
// three-second deadlines remain at the call sites.
fn fail_with_child_diagnostics(mut child: std::process::Child, reason: &str) -> ! {
    use std::io::Read;
    let killed = child.kill();
    let status = child.wait();
    let mut bytes = Vec::new();
    let captured = match child.stderr.take() {
        Some(stderr) => stderr.take(4096).read_to_end(&mut bytes).map(|_| ()),
        None => Ok(()),
    };
    let stderr = String::from_utf8_lossy(&bytes).escape_debug().to_string();
    panic!("{reason}; kill={killed:?}; status={status:?}; captured={captured:?}; stderr(first 4096 bytes)={stderr}");
}

#[test]
fn test_mode_compiles_rules_without_binding_ports() {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config = RunDirectory::new(&format!(
        "mixed-port: {}\nrules: ['MATCH,DIRECT']",
        reserved.local_addr().unwrap().port()
    ));
    let output = config.test_config();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"configuration OK\n");
    assert!(!std::fs::read_dir(&config.0).unwrap().any(|entry| {
        entry
            .unwrap()
            .path()
            .extension()
            .is_some_and(|extension| extension == "log")
    }));
}

#[test]
fn test_mode_rejects_invalid_routes_and_unwired_services() {
    for text in [
        "rules: ['MATCH,missing']",
        "rules: ['BOGUS,x,DIRECT']",
        "dns: {enable: true}",
        "authentication: [private-secret-without-colon]",
    ] {
        let config = RunDirectory::new(text);
        let output = config.test_config();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-secret"));
    }
}

#[test]
fn tls_test_mode_does_not_load_system_trust_resources() {
    let directory = RunDirectory::new(
        "proxies: [{name: proxy, type: http, server: 127.0.0.1, port: 9, tls: true}]\nrules: ['MATCH,proxy']",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_mihomo"))
        .args(["-d", directory.0.to_str().unwrap(), "-t"])
        .env("SSL_CERT_FILE", directory.0.join("absent-root.pem"))
        .env("SSL_CERT_DIR", directory.0.join("absent-root-directory"))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"configuration OK\n");
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn required_tls_trust_failure_propagates_before_listening_or_logging() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let directory = RunDirectory::new(
        "proxies: [{name: proxy, type: socks5, server: 127.0.0.1, port: 9, tls: true}]\nrules: ['MATCH,proxy']",
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_mihomo"))
        .args(["-d", directory.0.to_str().unwrap()])
        .env("SSL_CERT_FILE", directory.0.join("private-absent-root.pem"))
        .env("SSL_CERT_DIR", directory.0.join("absent-root-directory"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            fail_with_child_diagnostics(child, "TLS trust initialization must fail before serving");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("initializing TLS trust resources"));
    assert!(!error.contains("private-absent-root"));
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn dns_fallback_test_mode_is_pure_and_required_database_precedes_process_listeners() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let directory = RunDirectory::new(&format!(
        "mixed-port: {}\ndns: {{enable: true, nameserver: ['127.0.0.1:9'], fallback: ['127.0.0.1:10'], use-hosts: false, use-system-hosts: false}}\nrules: ['MATCH,DIRECT']",
        occupied.local_addr().unwrap().port()
    ));
    let checked = directory.test_config();
    assert!(checked.status.success());
    assert_eq!(checked.stdout, b"configuration OK\n");
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
    let mut child = Command::new(env!("CARGO_BIN_EXE_mihomo"))
        .args(["-d", directory.0.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            fail_with_child_diagnostics(child, "fallback GeoIP must fail before process listeners");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(diagnostic.contains("initializing GEOIP resources"));
    assert!(!diagnostic.contains(&directory.0.to_string_lossy().to_string()));
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn geoip_test_mode_is_pure_but_missing_database_fails_before_listening() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let directory = RunDirectory::new(&format!(
        "mixed-port: {}\nrules: ['GEOIP,zz,DIRECT', 'MATCH,REJECT']",
        reserved.local_addr().unwrap().port()
    ));
    assert!(directory.test_config().status.success());
    let mut child = Command::new(env!("CARGO_BIN_EXE_mihomo"))
        .args(["-d", directory.0.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("required GEOIP database failure must precede listening");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("initializing GEOIP resources"));
    assert!(!error.contains("binding a required TCP listener"));
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn geoip_database_paths_follow_run_directory_and_bad_metadata_is_rejected() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let directory = RunDirectory::new("rules: ['GEOIP,zz,REJECT', 'MATCH,DIRECT']");
    std::fs::write(directory.0.join("geoip.metadb"), b"bad database").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mihomo"))
        .args(["-d", directory.0.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            fail_with_child_diagnostics(child, "bad GEOIP database must fail before serving");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("initializing GEOIP resources"));
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 2);
}

// Keep ownership until wait succeeds, including when an assertion panics.
struct LogProcess(std::process::Child);

impl LogProcess {
    fn start(directory: &RunDirectory) -> Self {
        use std::process::Stdio;
        Self(
            Command::new(env!("CARGO_BIN_EXE_mihomo"))
                .arg("-d")
                .arg(&directory.0)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    fn wait(&mut self) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            if std::time::Instant::now() >= deadline {
                self.fail("log process did not exit");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    fn output(&mut self) -> (String, String) {
        use std::io::Read;
        let mut stdout = String::new();
        let mut stderr = String::new();
        self.0
            .stdout
            .take()
            .unwrap()
            .take(4096)
            .read_to_string(&mut stdout)
            .unwrap();
        self.0
            .stderr
            .take()
            .unwrap()
            .take(4096)
            .read_to_string(&mut stderr)
            .unwrap();
        (stdout, stderr)
    }

    fn fail(&mut self, reason: &str) -> ! {
        let killed = self.0.kill();
        let status = self.0.wait();
        let (stdout, stderr) = self.output();
        panic!("{reason}; kill={killed:?}; status={status:?}; stdout(first 4096 bytes)={:?}; stderr(first 4096 bytes)={:?}", stdout.escape_debug().to_string(), stderr.escape_debug().to_string());
    }
}

impl Drop for LogProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
#[test]
fn startup_signals_cancel_a_pending_provider_before_logging_or_listener_start() {
    use std::io::Read;
    use std::time::{Duration, Instant};

    for signal in ["-TERM", "-INT"] {
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let address = origin.local_addr().unwrap();
        let directory = RunDirectory::new(&format!(
            "external-controller: '127.0.0.1:0'\nprofile: {{store-selected: true}}\nlog: {{log-file: logs/core.log}}\nrule-providers: {{pending: {{type: http, behavior: domain, format: text, path: pending.txt, url: 'http://{address}/rules'}}}}\nrules: ['MATCH,DIRECT']"
        ));
        let mut child = LogProcess::start(&directory);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut peer = loop {
            match origin.accept() {
                Ok((peer, _)) => break peer,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("provider fixture accept failed: {error}"),
            }
            if child.0.try_wait().unwrap().is_some() {
                child.fail("process exited before its provider request");
            }
            if Instant::now() >= deadline {
                child.fail("startup never reached the pending provider");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        // Accepted sockets inherit O_NONBLOCK on Darwin. The fixture waits
        // for complete headers using the existing blocking read deadline.
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 8192);
            let mut byte = [0];
            peer.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        assert!(Command::new("kill")
            .arg(signal)
            .arg(child.0.id().to_string())
            .status()
            .unwrap()
            .success());
        assert!(
            child.wait().success(),
            "startup cancellation must exit normally"
        );
        let (stdout, stderr) = child.output();
        assert!(
            stdout.is_empty() && stderr.is_empty(),
            "{stdout:?} {stderr:?}"
        );
        match peer.read(&mut [0; 1]) {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("startup signal retained its download socket: {other:?}"),
        }
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
    }
}

#[test]
fn logging_test_mode_validates_without_touching_the_log_path() {
    let directory = RunDirectory::new(
        "log:\n  log-file: logs/core.log\n  log-max-size: 65536\n  log-max-backups: 0",
    );
    assert!(directory.test_config().status.success());
    assert!(!directory.0.join("logs").exists());
    for invalid in [
        "log: {log-max-size: 65535}",
        "log: {log-max-backups: 33}",
        "log: {log-file: [private-log-secret]}",
    ] {
        std::fs::write(directory.0.join("config.yaml"), invalid).unwrap();
        let result = directory.test_config();
        assert_eq!(result.status.code(), Some(1));
        assert!(!String::from_utf8_lossy(&result.stderr).contains("private-log-secret"));
    }
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn logging_paths_and_term_shutdown_flush_are_wired_in_the_real_process() {
    for file in [None, Some("logs/core.log"), Some("absolute")] {
        let directory = RunDirectory::new("rules: ['MATCH,DIRECT']");
        let path = match file {
            None => directory.0.join("mihomo.log"),
            Some("absolute") => directory.0.join("absolute.log"),
            Some(path) => directory.0.join(path),
        };
        if let Some(file) = file {
            let configured = if file == "absolute" {
                path.to_str().unwrap()
            } else {
                file
            };
            std::fs::write(
                directory.0.join("config.yaml"),
                format!("log:\n  log-file: {configured}\nrules: ['MATCH,DIRECT']"),
            )
            .unwrap();
        }
        let mut child = LogProcess::start(&directory);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let log = std::fs::read_to_string(&path).unwrap_or_default();
            if log.contains("mihomo proxy runtime started") {
                break;
            }
            if child.0.try_wait().unwrap().is_some() {
                child.fail("process exited before logging startup");
            }
            if std::time::Instant::now() >= deadline {
                child.fail("startup log was not written");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(Command::new("kill")
            .args(["-TERM", &child.0.id().to_string()])
            .status()
            .unwrap()
            .success());
        if !child.wait().success() {
            child.fail("log process failed during TERM shutdown");
        }
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("mihomo shutting down"));
        assert_eq!(child.output(), (String::new(), String::new()));
    }
}

#[test]
fn logging_open_failure_is_a_redacted_startup_error() {
    let directory = RunDirectory::new("log: {log-file: private-log-path/core.log}");
    std::fs::write(directory.0.join("private-log-path"), b"not a directory").unwrap();
    let mut child = LogProcess::start(&directory);
    assert_eq!(child.wait().code(), Some(1));
    let (stdout, stderr) = child.output();
    assert!(stdout.is_empty());
    assert!(stderr.contains("validating log and runtime resource paths"));
    assert!(stderr.contains("logging resource validation failed"));
    assert!(!stderr.contains("private-log-path"));
}

#[test]
fn nested_silent_log_level_suppresses_startup_and_shutdown_records() {
    let directory = RunDirectory::new("log: {log-file: silent.log, log-level: silent}");
    let path = directory.0.join("silent.log");
    let mut child = LogProcess::start(&directory);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !path.exists() {
        if child.0.try_wait().unwrap().is_some() || std::time::Instant::now() >= deadline {
            child.fail("silent logging did not initialize its configured file");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(Command::new("kill")
        .args(["-TERM", &child.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    if !child.wait().success() {
        child.fail("silent log process failed during TERM shutdown");
    }
    assert!(std::fs::read(path).unwrap().is_empty());
    assert_eq!(child.output(), (String::new(), String::new()));
}

#[test]
fn logging_existing_file_rolls_using_the_configured_size_and_backup_count() {
    let directory = RunDirectory::new("log: {log-max-size: 65536, log-max-backups: 1}");
    std::fs::write(directory.0.join("mihomo.log"), vec![b'x'; 65536]).unwrap();
    let mut child = LogProcess::start(&directory);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        if std::fs::read_to_string(directory.0.join("mihomo.log"))
            .unwrap_or_default()
            .contains("mihomo proxy runtime started")
        {
            break;
        }
        if child.0.try_wait().unwrap().is_some() || std::time::Instant::now() >= deadline {
            child.fail("size rotation did not publish the startup record");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(Command::new("kill")
        .args(["-TERM", &child.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    if !child.wait().success() {
        child.fail("log process failed after size rotation");
    }
    assert_eq!(child.output(), (String::new(), String::new()));
    assert_eq!(
        std::fs::read(directory.0.join("mihomo.log.1")).unwrap(),
        vec![b'x'; 65536]
    );
    assert!(
        std::fs::metadata(directory.0.join("mihomo.log"))
            .unwrap()
            .len()
            <= 65536
    );
    assert!(!directory.0.join("mihomo.log.2").exists());
}
