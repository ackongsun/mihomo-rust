#!/usr/bin/env bash
# mihomo-rust build/test entry, mirroring the mihomo-cpp batch-verification flow.
# Basic tooling reuses the stable Rust ecosystem (cargo/rustfmt/clippy); no custom
# build system. OpenWrt cross builds reuse an installed musl toolchain.
set -euo pipefail

cd "$(dirname "$0")"

usage() {
  cat <<'EOF'
Usage: ./build.sh <command>

Commands:
  build        cargo build --workspace (debug)
  release      cargo build --workspace --release
  test         cargo test --workspace
  clippy       cargo clippy --workspace --all-targets -- -D warnings
  fmt          cargo fmt --all
  fmt-check    cargo fmt --all --check
  check        fmt-check + clippy + test  (batch verification gate)
  cross [target]  musl release build (default: aarch64-unknown-linux-musl)
  deploy [host] [binary]  deploy an existing ARM64 musl binary to Nikki
  deploy --status [host]  query the last deployment without changing services
  deploy --wait [host]  reconnect and await the last deployment without switching
EOF
}

cmd="${1:-}"
case "$cmd" in
  build)     cargo build --workspace ;;
  release)   cargo build --workspace --release ;;
  test)      cargo test --workspace ;;
  clippy)    cargo clippy --workspace --all-targets -- -D warnings ;;
  fmt)       cargo fmt --all ;;
  fmt-check) cargo fmt --all --check ;;
  check)
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    ;;
  cross)
    shift
    exec ./tools/openwrt-cross.sh "$@"
    ;;
  deploy)
    shift
    exec bash ./deploy/openwrt/deploy-miwifi.sh "$@"
    ;;
  ""|-h|--help|help) usage ;;
  *) echo "unknown command: $cmd" >&2; usage >&2; exit 2 ;;
esac
