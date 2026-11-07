#!/usr/bin/env bash
# mihomo-rust build/test entry, mirroring the mihomo-cpp batch-verification flow.
# Basic tooling reuses the stable Rust ecosystem (cargo/rustfmt/clippy); no custom
# build system. Cross-compilation for OpenWrt is documented but not yet wired.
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
  cross        OpenWrt musl cross build (placeholder; lands with the device batch)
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
    echo "OpenWrt cross build is not wired yet." >&2
    echo "Planned: rustup target add aarch64-unknown-linux-musl && cargo build --release --target aarch64-unknown-linux-musl" >&2
    exit 3
    ;;
  ""|-h|--help|help) usage ;;
  *) echo "unknown command: $cmd" >&2; usage >&2; exit 2 ;;
esac
