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
