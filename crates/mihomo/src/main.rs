//! mihomo process entry point.
//!
//! TCP proxy entry: validated configuration, bounded logging, required
//! listeners, and cancellation of all connection tasks on SIGINT/SIGTERM.
//!
//! Startup errors that occur before logging is installed are reported on stderr
//! by the process entry, mirroring the mihomo-cpp convention.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use mihomo::ProxyServer;
use mihomo_config::load_config_file;

mod logging;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("mihomo startup error: {err:?}");
            ExitCode::FAILURE
        }
    }
}

struct Args {
    dir: PathBuf,
    test: bool,
    version: bool,
}

fn parse_args() -> Result<Args> {
    let mut argv = std::env::args().skip(1);
    let mut dir = PathBuf::from(".");
    let mut test = false;
    let mut version = false;
    while let Some(arg) = argv.next() {
        match arg.as_str() {
            "-t" | "--test" => test = true,
            "-v" | "--version" => version = true,
            "-d" | "--dir" => {
                let value = argv.next().context("-d requires a directory argument")?;
                dir = PathBuf::from(value);
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }
    Ok(Args { dir, test, version })
}

async fn run() -> Result<ExitCode> {
    let args = parse_args()?;
    if args.version {
        println!(
            "Mihomo Rust v{}-rust {} {}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        return Ok(ExitCode::SUCCESS);
    }
    let config_path = args.dir.join("config.yaml");

    let config = load_config_file(&config_path)
        .with_context(|| format!("loading config {}", config_path.display()))?;

    if args.test {
        ProxyServer::validate(&config).context("compiling the TCP runtime plan")?;
        println!("configuration OK");
        return Ok(ExitCode::SUCCESS);
    }

    // Initialize required resources before entering the long-lived service.
    // Errors here still belong to the process startup reporting boundary.
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT watcher")?;
    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM watcher")?;
    let mut sighup = signal(SignalKind::hangup()).context("installing SIGHUP watcher")?;
    let shutdown = async move {
        tokio::select! {
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
        }
    };
    tokio::pin!(shutdown);
    let server = ProxyServer::bind_in_dir_with_shutdown(&config, &args.dir, &mut shutdown)
        .await
        .context("initializing the TCP proxy")?;
    let Some(server) = server else {
        return Ok(ExitCode::SUCCESS);
    };
    let listener_count = server.local_addrs()?.len();
    let dns_listening = server.dns_addr()?.is_some();
    let _logging = logging::init(
        config.resolved_log_file(&args.dir),
        config.log.log_max_size(),
        config.log.log_max_backups(),
        log_filter(config.log.log_level.as_deref()),
    )
    .context("initializing logging")?;
    tracing::info!(
        proxies = config.proxies.len(),
        rules = config.rules.len(),
        listeners = listener_count,
        dns_listening,
        tcp_max_connections = config.runtime.tcp_max_connections,
        udp_max_connections = config.runtime.udp_max_connections,
        health_check_concurrency = config.runtime.health_check_concurrency,
        health_check_interval = ?config.runtime.health_check_interval,
        "mihomo proxy runtime started"
    );
    for proxy in server.unsupported_proxies() {
        tracing::warn!(
            proxy_index = proxy.index,
            reason = proxy.reason,
            "unsupported proxy node isolated from the TCP data path"
        );
    }
    let reload = server.reload_handle();
    let serving = server.serve(shutdown);
    tokio::pin!(serving);
    let mut pending: Option<mihomo::ReloadReceipt> = None;
    let result = loop {
        tokio::select! {
            biased;
            result = &mut serving => break result,
            result = async { pending.as_mut().expect("guarded reload receipt").await }, if pending.is_some() => {
                pending = None;
                match result {
                    Ok(()) => tracing::info!("runtime configuration reloaded"),
                    Err(error) => tracing::warn!(reason = %error, "runtime configuration reload rejected"),
                }
            }
            Some(()) = sighup.recv() => {
                let request = if pending.is_some() {
                    Err(mihomo::ReloadError::Busy)
                } else {
                    reload.reload_from_file()
                };
                match request {
                    Ok(receipt) => pending = Some(receipt),
                    Err(error) => tracing::warn!(reason = %error, "runtime configuration reload rejected"),
                }
            }
        }
    };
    if let Err(error) = result {
        if let Some(reason) = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<mihomo::ReloadError>())
        {
            tracing::error!(kind = ?error.kind(), reason = %reason, "proxy runtime stopped after a subsystem failure");
        } else {
            tracing::error!(kind = ?error.kind(), "proxy runtime stopped after a subsystem failure");
        }
        return Ok(ExitCode::FAILURE);
    }
    tracing::info!("mihomo shutting down");
    Ok(ExitCode::SUCCESS)
}

fn log_filter(level: Option<&str>) -> tracing_subscriber::EnvFilter {
    let level = match level.unwrap_or("info") {
        "debug" => tracing::level_filters::LevelFilter::DEBUG,
        "warning" => tracing::level_filters::LevelFilter::WARN,
        "error" => tracing::level_filters::LevelFilter::ERROR,
        "silent" => tracing::level_filters::LevelFilter::OFF,
        _ => tracing::level_filters::LevelFilter::INFO,
    };
    // Vendor diagnostics can include malformed DNS packets or cipher salts.
    // Errors return through bounded application owners; wire traffic must not
    // amplify logs or bypass these boundaries, even at debug level.
    tracing_subscriber::EnvFilter::new(format!(
        "{level},hickory_proto=off,hickory_net=off,hickory_resolver=off,shadowsocks=off,shadowsocks_crypto=off,tungstenite=off,maxminddb=off,smoltcp=off,tun_rs=off,etherparse=off"
    ))
}

#[cfg(test)]
mod tests {
    use super::log_filter;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn vendor_wire_logs_are_suppressed_while_application_levels_are_preserved() {
        for (level, info, warn, error) in [
            (None, true, true, true),
            (Some("debug"), true, true, true),
            (Some("warning"), false, true, true),
            (Some("error"), false, false, true),
            (Some("silent"), false, false, false),
        ] {
            let output = Arc::new(Mutex::new(Vec::new()));
            let writer = output.clone();
            let subscriber = tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_writer(move || Capture(writer.clone()))
                .with_env_filter(log_filter(level))
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!("application-info");
                tracing::warn!("application-warn");
                tracing::error!("application-error");
                tracing::warn!(target: "hickory_proto::udp::udp_client_stream", "dns-wire-packet");
                tracing::error!(target: "hickory_resolver::name_server", "dns-wire-packet");
                tracing::warn!(target: "hickory_net::udp::udp_client_stream", "dns-wire-packet");
                tracing::trace!(target: "shadowsocks::relay::tcprelay::aead", "ss-wire-packet");
                tracing::debug!(target: "shadowsocks::security::replay", "ss-wire-packet");
                tracing::warn!(target: "shadowsocks_crypto", "ss-wire-packet");
                tracing::warn!(target: "tungstenite::protocol::frame", "ws-wire-packet");
                tracing::debug!(target: "maxminddb::decoder", "geoip-record");
            });
            let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
            assert_eq!(text.contains("application-info"), info);
            assert_eq!(text.contains("application-warn"), warn);
            assert_eq!(text.contains("application-error"), error);
            assert!(!text.contains("dns-wire-packet"));
            assert!(!text.contains("ss-wire-packet"));
            assert!(!text.contains("ws-wire-packet"));
            assert!(!text.contains("geoip-record"));
        }
    }
}
