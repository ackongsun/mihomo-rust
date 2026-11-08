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
