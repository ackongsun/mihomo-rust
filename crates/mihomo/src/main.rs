//! mihomo process entry point.
//!
//! This batch wires the app-entry vertical only: CLI argument parsing
//! (`-d <run-dir>`, `-t` config test), configuration load + validation, bounded
//! rolling-file logging via `tracing`, a tokio runtime, and clean shutdown on
//! SIGINT/SIGTERM. The data plane (inbounds, routing, outbound registry, DNS,
//! controller) is not wired yet and lands in later batches.
//!
//! Startup errors that occur before logging is installed are reported on stderr
//! by the process entry, mirroring the mihomo-cpp convention.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use mihomo_config::load_config_file;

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
}

fn parse_args() -> Result<Args> {
    let mut argv = std::env::args().skip(1);
    let mut dir = PathBuf::from(".");
    let mut test = false;
    while let Some(arg) = argv.next() {
        match arg.as_str() {
            "-t" | "--test" => test = true,
            "-d" | "--dir" => {
                let value = argv.next().context("-d requires a directory argument")?;
                dir = PathBuf::from(value);
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }
    Ok(Args { dir, test })
}

async fn run() -> Result<ExitCode> {
    let args = parse_args()?;
    let config_path = args.dir.join("config.yaml");

    let config = load_config_file(&config_path)
        .with_context(|| format!("loading config {}", config_path.display()))?;

    if args.test {
        println!("configuration OK");
        return Ok(ExitCode::SUCCESS);
    }

    init_tracing(&args.dir).context("initializing logging")?;
    tracing::info!(
        proxies = config.proxies.len(),
        rules = config.rules.len(),
        mixed_port = config.general.mixed_port,
        "mihomo config loaded and validated"
    );
    tracing::warn!(
        "data-plane runtime is not wired in this batch; the process validates config, \
         logs, and shuts down cleanly on signal"
    );

    wait_for_shutdown().await;
    tracing::info!("mihomo shutting down");
    Ok(ExitCode::SUCCESS)
}

fn init_tracing(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating run dir {}", dir.display()))?;
    let appender = tracing_appender::rolling::daily(dir, "mihomo.log");
    let subscriber = tracing_subscriber::fmt()
        .with_writer(appender)
        .with_ansi(false)
        .with_target(true)
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::set_global_default(subscriber).context("installing tracing subscriber")?;
    Ok(())
}

async fn wait_for_shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigint = signal(SignalKind::interrupt()).expect("SIGINT watcher installs");
    let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM watcher installs");
    tokio::select! {
        _ = sigint.recv() => {}
        _ = sigterm.recv() => {}
    }
}
