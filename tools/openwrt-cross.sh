#!/usr/bin/env bash
# Use existing tools only; never install an SDK or connect to a device.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
  printf 'OpenWrt cross: %s\n' "$1" >&2
  exit 2
}
[[ $# -le 1 ]] || fail "usage: ./build.sh cross [Rust Linux musl target]"
cross_target="${1:-aarch64-unknown-linux-musl}"
[[ "$cross_target" =~ ^[a-zA-Z0-9_-]+$ ]] || fail "invalid target"
case "$cross_target" in
  *-unknown-linux-musl|*-unknown-linux-musleabi|*-unknown-linux-musleabihf) ;;
  *) fail "target must be a Rust Linux musl target" ;;
esac
command -v cargo >/dev/null 2>&1 || fail "Cargo is unavailable"
command -v rustup >/dev/null 2>&1 || fail "rustup is required to check the Rust target"
installed="$(rustup target list --installed)" || fail "cannot query installed Rust targets"
case $'\n'"$installed"$'\n' in
  *$'\n'"$cross_target"$'\n'*) ;;
  *) fail "Rust target is not installed; install it with rustup target add before building" ;;
esac

target_key="${cross_target//-/_}"
upper_key="$(printf '%s' "$target_key" | tr '[:lower:]' '[:upper:]')"
linker_key="CARGO_TARGET_${upper_key}_LINKER"
cc_key="CC_${target_key}"
ar_key="AR_${target_key}"
linker="${!linker_key-}"
cross_cc="${!cc_key-}"
cross_ar="${!ar_key-}"
if [[ -z "$linker" ]]; then
  if [[ -n "$cross_cc" ]]; then
    linker="$cross_cc"
  elif [[ "$cross_target" == aarch64-unknown-linux-musl ]]; then
    cache="${MIHOMO_OPENWRT_CACHE:-${XDG_CACHE_HOME:-${HOME}/.cache}/mihomo-cpp-openwrt}"
    [[ -x "$cache/clang-cc" ]] || fail "set the target CARGO_TARGET linker and CC/AR variables; no existing OpenWrt wrapper was found"
    linker="$cache/clang-cc"
  else
    fail "set the target CARGO_TARGET linker and CC/AR variables"
  fi
fi
cross_cc="${cross_cc:-$linker}"
command -v "$linker" >/dev/null 2>&1 || fail "target linker is not an executable; use a compiler wrapper for flags"
command -v "$cross_cc" >/dev/null 2>&1 || fail "target C compiler is not an executable"
"$linker" --version >/dev/null 2>&1 || fail "target linker cannot execute on this build host"
machine="$("$cross_cc" -dumpmachine 2>/dev/null)" || fail "cannot execute or query the target C compiler"
arch="${cross_target%%-*}"
case "$arch" in arm*) arch=arm ;; esac
case "$machine" in "$arch"*musl*) ;; *) fail "C compiler target must match the requested Linux musl architecture" ;; esac
if [[ -z "$cross_ar" ]]; then
  if [[ "$cross_cc" == *gcc ]] && command -v "${cross_cc%gcc}ar" >/dev/null 2>&1; then
    cross_ar="${cross_cc%gcc}ar"
  elif command -v llvm-ar >/dev/null 2>&1; then
    cross_ar=llvm-ar
  else
    fail "set the target AR variable to a target-compatible archiver"
  fi
fi
command -v "$cross_ar" >/dev/null 2>&1 || fail "target archiver is not executable"
"$cross_ar" --version >/dev/null 2>&1 || fail "target archiver cannot execute on this build host"
export "$linker_key=$linker" "$cc_key=$cross_cc" "$ar_key=$cross_ar"
printf 'Building OpenWrt release for %s with an installed musl toolchain\n' "$cross_target"
exec cargo build --locked --release --package mihomo --bin mihomo --target "$cross_target"
