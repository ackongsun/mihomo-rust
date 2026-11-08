//! Restricted target-side timeout for disposable TUN acceptance fixtures.
//! This is an acceptance helper, not a general-purpose command executor.

#[cfg(any(target_os = "linux", test))]
mod fixture {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const MAX_ARGUMENTS: usize = 64;
    const MAX_ARGUMENT_BYTES: usize = 4096;
    const MAX_TOTAL_BYTES: usize = 16384;

    struct Options {
        duration: Duration,
        command: Vec<String>,
    }

    fn refused() -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, "fixture timeout refused")
    }

    fn parse(arguments: impl IntoIterator<Item = String>) -> io::Result<Options> {
        let mut arguments = arguments.into_iter();
        if arguments.next().as_deref() != Some("-k") || arguments.next().as_deref() != Some("2") {
            return Err(refused());
        }
        let seconds = arguments
            .next()
            .ok_or_else(refused)?
            .parse::<u64>()
            .map_err(|_| refused())?;
        if !(1..=30).contains(&seconds) {
            return Err(refused());
        }
        let mut total = 0usize;
        let mut command = Vec::new();
        for value in arguments {
            total = total.checked_add(value.len() + 1).ok_or_else(refused)?;
            if command.len() == MAX_ARGUMENTS
                || value.len() > MAX_ARGUMENT_BYTES
                || value.contains('\0')
                || total > MAX_TOTAL_BYTES
            {
                return Err(refused());
            }
            command.push(value);
        }
        if command.first().is_none_or(|value| value.is_empty()) {
            return Err(refused());
        }
        Ok(Options {
            duration: Duration::from_secs(seconds),
            command,
        })
    }

    fn fixture_directory(executable: &Path) -> io::Result<&Path> {
        let directory = executable.parent().ok_or_else(refused)?;
        let suffix = directory
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("mihomo-rust-tproxy."))
            .ok_or_else(refused)?;
        if directory.parent() != Some(Path::new("/tmp"))
            || suffix.is_empty()
            || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(refused());
        }
        Ok(directory)
    }

    fn target_path(directory: &Path, target: &Path) -> io::Result<PathBuf> {
        let name = target
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(refused)?;
        let expected = directory.join(name);
        if !matches!(
            name,
            "go" | "rust" | "probe" | "packet-probe" | "tun-unit" | "packet-unit" | "timer-unit"
        ) || target.as_os_str() != expected.as_os_str()
        {
            return Err(refused());
        }
        Ok(expected)
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Child, Command, ExitStatus, Stdio};

        use nix::sys::signal::{kill, Signal};
        use nix::unistd::Pid;
        use tokio::signal::unix::{signal, SignalKind};
        use tokio::time::{Instant, MissedTickBehavior};

        const KILL_AFTER: Duration = Duration::from_secs(2);
        const POLL_INTERVAL: Duration = Duration::from_millis(10);

        fn validate_owned(path: &Path, directory: bool) -> io::Result<()> {
            let metadata = std::fs::symlink_metadata(path)?;
            if metadata.uid() != 0
                || metadata.mode() & 0o6022 != 0
                || if directory {
                    !metadata.file_type().is_dir()
                } else {
                    !metadata.file_type().is_file()
                        || metadata.nlink() != 1
                        || metadata.mode() & 0o111 == 0
                        || !(4..=64 * 1024 * 1024).contains(&metadata.len())
                }
            {
                return Err(refused());
            }
            if !directory {
                let mut magic = [0; 4];
                std::fs::File::open(path)?.read_exact(&mut magic)?;
                if magic != *b"\x7fELF" {
                    return Err(refused());
                }
            }
            Ok(())
        }

        fn validate(options: &Options) -> io::Result<(PathBuf, PathBuf)> {
            let current = std::fs::metadata("/proc/self/ns/net")?;
            let initial = std::fs::metadata("/proc/1/ns/net")?;
            if (current.dev(), current.ino()) == (initial.dev(), initial.ino()) {
                return Err(refused());
            }
            let status = std::fs::read_to_string("/proc/self/status")?;
            let uid = status
                .lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .ok_or_else(refused)?;
            if uid.split_whitespace().collect::<Vec<_>>() != ["0", "0", "0", "0"] {
                return Err(refused());
            }
            let executable = std::env::current_exe()?;
            let directory = fixture_directory(&executable)?;
            validate_owned(directory, true)?;
            validate_owned(&executable, false)?;
            let target = target_path(directory, Path::new(&options.command[0]))?;
            validate_owned(&target, false)?;
            Ok((directory.to_owned(), target))
        }

        struct OwnedChild {
            child: Child,
            reaped: bool,
        }
        impl OwnedChild {
            fn new(child: Child) -> Self {
                Self {
                    child,
                    reaped: false,
                }
            }
            fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
                let status = self.child.try_wait()?;
                if status.is_some() {
                    self.reaped = true;
                }
                Ok(status)
            }
            fn terminate(&mut self) -> io::Result<()> {
                if self.try_wait()?.is_some() {
                    return Ok(());
                }
                let pid = i32::try_from(self.child.id()).map_err(|_| refused())?;
                // An exited but unreaped child retains its PID. No kill occurs
                // after try_wait has reaped it, even if the PID is later reused.
                match kill(Pid::from_raw(pid), Signal::SIGTERM) {
                    Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
                    Err(error) => Err(io::Error::from_raw_os_error(error as i32)),
                }
            }
            fn kill_and_wait(&mut self) -> io::Result<()> {
                if self.try_wait()?.is_some() {
                    return Ok(());
                }
                let killed = self.child.kill();
                let waited = self.child.wait();
                if waited.is_ok() {
                    self.reaped = true;
                }
                waited?;
                killed
            }
        }
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                if !self.reaped {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                }
            }
        }

        fn exit_code(status: ExitStatus) -> i32 {
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(1))
        }

        async fn monitor(
            mut child: OwnedChild,
            deadline: Instant,
            terminated: impl std::future::Future<Output = ()>,
        ) -> io::Result<i32> {
            let mut polling = tokio::time::interval(POLL_INTERVAL);
            polling.set_missed_tick_behavior(MissedTickBehavior::Skip);
            tokio::pin!(terminated);
            let code = loop {
                tokio::select! {
                    biased;
                    _ = &mut terminated => break 143,
                    _ = tokio::time::sleep_until(deadline) => break 124,
                    _ = polling.tick() => {
                        if let Some(status) = child.try_wait()? { return Ok(exit_code(status)); }
                    }
                }
            };
            child.terminate()?;
            let grace = Instant::now() + KILL_AFTER;
            loop {
                if child.try_wait()?.is_some() {
                    return Ok(code);
                }
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(grace) => { child.kill_and_wait()?; return Ok(code); }
                    _ = polling.tick() => {}
                }
            }
        }

        pub(super) async fn run(options: Options) -> io::Result<i32> {
            let (directory, executable) = validate(&options)?;
            // Register before spawn: a TERM during exec cannot leave a child
            // behind without an installed owner-side cancellation handler.
            let mut term = signal(SignalKind::terminate())?;
            let deadline = Instant::now() + options.duration;
            let child = Command::new(executable)
                .args(&options.command[1..])
                .current_dir(directory)
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()?;
            monitor(OwnedChild::new(child), deadline, async {
                let _ = term.recv().await;
            })
            .await
        }

        #[cfg(test)]
        mod tests {
            use super::*;
            use std::sync::atomic::{AtomicU64, Ordering};

            static NEXT: AtomicU64 = AtomicU64::new(0);
            struct Fixture {
                directory: PathBuf,
            }
            impl Fixture {
                fn new() -> Self {
                    let directory = std::env::temp_dir().join(format!(
                        "fixture-timeout-unit-{}-{}",
                        std::process::id(),
                        NEXT.fetch_add(1, Ordering::Relaxed)
                    ));
                    std::fs::create_dir(&directory).unwrap();
                    Self { directory }
                }
                async fn child(&self, mode: &str) -> OwnedChild {
                    let child = Command::new(std::env::current_exe().unwrap())
                        .args([
                            "--exact",
                            "fixture::linux::tests::child_fixture",
                            "--test-threads=1",
                        ])
                        .env("FIXTURE_TIMEOUT_CHILD_MODE", mode)
                        .env("FIXTURE_TIMEOUT_CHILD_DIR", &self.directory)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap();
                    let mut child = OwnedChild::new(child);
                    tokio::time::timeout(Duration::from_secs(3), async {
                        loop {
                            if std::fs::read(self.directory.join("ready"))
                                .is_ok_and(|bytes| bytes == b"ready")
                            {
                                break;
                            }
                            if child.try_wait().unwrap().is_some() {
                                assert_eq!(
                                    std::fs::read(self.directory.join("ready")).unwrap(),
                                    b"ready",
                                    "child fixture exited before readiness"
                                );
                                break;
                            }
                            tokio::time::sleep(POLL_INTERVAL).await;
                        }
                    })
                    .await
                    .expect("child fixture readiness deadline");
                    child
                }
            }
            impl Drop for Fixture {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.directory);
                }
            }
            fn assert_gone(pid: u32) {
                assert_eq!(
                    kill(Pid::from_raw(pid as i32), None),
                    Err(nix::errno::Errno::ESRCH)
                );
            }

            #[test]
            fn child_fixture() {
                let Ok(mode) = std::env::var("FIXTURE_TIMEOUT_CHILD_MODE") else {
                    return;
                };
                let directory =
                    PathBuf::from(std::env::var_os("FIXTURE_TIMEOUT_CHILD_DIR").unwrap());
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                    let mut term = signal(SignalKind::terminate()).unwrap();
                    std::fs::write(directory.join("ready"), b"ready").unwrap();
                    if mode == "exit" { std::process::exit(7); }
                    let lifetime = tokio::time::sleep(Duration::from_secs(30));
                    tokio::pin!(lifetime);
                    loop {
                        tokio::select! {
                            _ = &mut lifetime => std::process::exit(99),
                            _ = term.recv() => {
                                if mode == "graceful" {
                                    std::fs::write(directory.join("terminated"), b"terminated").unwrap();
                                    std::process::exit(0);
                                }
                            }
                        }
                    }
                });
            }

            #[tokio::test]
            async fn normal_exit_is_forwarded_and_child_is_reaped() {
                let fixture = Fixture::new();
                let child = fixture.child("exit").await;
                let pid = child.child.id();
                let code = monitor(
                    child,
                    Instant::now() + Duration::from_secs(3),
                    std::future::pending(),
                )
                .await
                .unwrap();
                assert_eq!(code, 7);
                assert_gone(pid);
            }

            #[tokio::test]
            async fn reaped_child_keeps_cached_status_without_later_signals() {
                let fixture = Fixture::new();
                let mut child = fixture.child("exit").await;
                let pid = child.child.id();
                tokio::time::timeout(Duration::from_secs(3), async {
                    while child.try_wait().unwrap().is_none() {
                        tokio::time::sleep(POLL_INTERVAL).await;
                    }
                })
                .await
                .unwrap();
                child.terminate().unwrap();
                child.kill_and_wait().unwrap();
                let code = monitor(
                    child,
                    Instant::now() + Duration::from_secs(3),
                    std::future::pending(),
                )
                .await
                .unwrap();
                assert_eq!(code, 7);
                assert_gone(pid);
            }

            #[tokio::test]
            async fn deadline_sends_graceful_term_and_returns_124_after_wait() {
                let fixture = Fixture::new();
                let child = fixture.child("graceful").await;
                let pid = child.child.id();
                let code = monitor(
                    child,
                    Instant::now() + Duration::from_millis(50),
                    std::future::pending(),
                )
                .await
                .unwrap();
                assert_eq!(code, 124);
                assert_eq!(
                    std::fs::read(fixture.directory.join("terminated")).unwrap(),
                    b"terminated"
                );
                assert_gone(pid);
            }

            #[tokio::test]
            async fn owner_term_sends_graceful_term_and_returns_143_after_wait() {
                let fixture = Fixture::new();
                let child = fixture.child("graceful").await;
                let pid = child.child.id();
                let code = monitor(
                    child,
                    Instant::now() + Duration::from_secs(3),
                    std::future::ready(()),
                )
                .await
                .unwrap();
                assert_eq!(code, 143);
                assert_eq!(
                    std::fs::read(fixture.directory.join("terminated")).unwrap(),
                    b"terminated"
                );
                assert_gone(pid);
            }

            #[tokio::test]
            async fn ignored_term_is_killed_after_two_seconds_and_reaped() {
                let fixture = Fixture::new();
                let child = fixture.child("ignore").await;
                let pid = child.child.id();
                let started = Instant::now();
                let code = tokio::time::timeout(
                    Duration::from_secs(5),
                    monitor(
                        child,
                        started + Duration::from_millis(50),
                        std::future::pending(),
                    ),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(code, 124);
                assert!(started.elapsed() >= KILL_AFTER);
                assert_gone(pid);
            }

            #[tokio::test]
            async fn dropping_owner_kills_and_reaps_its_unfinished_child() {
                let fixture = Fixture::new();
                let child = fixture.child("ignore").await;
                let pid = child.child.id();
                drop(child);
                assert_gone(pid);
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn main_code() -> i32 {
        let result = parse(std::env::args().skip(1)).and_then(|options| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(linux::run(options))
        });
        match result {
            Ok(code) => code,
            Err(_) => {
                eprintln!("fixture timeout refused or failed");
                125
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn arguments() -> Vec<String> {
            [
                "-k",
                "2",
                "1",
                "/tmp/mihomo-rust-tproxy.Test123/probe",
                "client",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        }

        #[test]
        fn restricted_timeout_arguments_have_strict_time_and_allocation_bounds() {
            let options = parse(arguments()).unwrap();
            assert_eq!(options.duration, Duration::from_secs(1));
            assert_eq!(options.command.len(), 2);
            for (index, value) in [
                (0, "--kill-after"),
                (1, "1"),
                (1, "2.0"),
                (2, "0"),
                (2, "31"),
                (2, "1.5"),
            ] {
                let mut values = arguments();
                values[index] = value.into();
                assert!(parse(values).is_err());
            }
            assert!(parse(Vec::<String>::new()).is_err());
            assert!(parse(vec!["-k".into(), "2".into(), "1".into()]).is_err());
            let mut too_many = arguments();
            too_many.extend((0..MAX_ARGUMENTS).map(|_| "x".to_owned()));
            assert!(parse(too_many).is_err());
            let mut long = arguments();
            long.push("x".repeat(MAX_ARGUMENT_BYTES + 1));
            assert!(parse(long).is_err());
            let mut total = arguments();
            total.extend((0..5).map(|_| "x".repeat(MAX_ARGUMENT_BYTES)));
            assert!(parse(total).is_err());
        }

        #[test]
        fn target_must_be_an_allowed_name_in_the_helpers_exact_fixture_directory() {
            let helper = Path::new("/tmp/mihomo-rust-tproxy.Test123/fixture-timeout");
            let root = fixture_directory(helper).unwrap();
            for name in [
                "go",
                "rust",
                "probe",
                "packet-probe",
                "tun-unit",
                "packet-unit",
                "timer-unit",
            ] {
                assert!(target_path(root, &root.join(name)).is_ok());
            }
            for target in [
                "/bin/sh",
                "/tmp/mihomo-rust-tproxy.Other/probe",
                "/tmp/mihomo-rust-tproxy.Test123/other",
                "/tmp/mihomo-rust-tproxy.Test123/../probe",
                "probe",
            ] {
                assert!(target_path(root, Path::new(target)).is_err());
            }
            for helper in [
                "/tmp/foreign/fixture-timeout",
                "/tmp/mihomo-rust-tproxy./fixture-timeout",
                "/var/tmp/mihomo-rust-tproxy.Test123/fixture-timeout",
            ] {
                assert!(fixture_directory(Path::new(helper)).is_err());
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(fixture::main_code());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("fixture timeout requires Linux");
    std::process::exit(125);
}
