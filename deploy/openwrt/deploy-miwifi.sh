#!/usr/bin/env bash
# Back up first; a detached router worker owns activation and rollback.
set -euo pipefail

readonly SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly REPOSITORY="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd -P)"
readonly WORKER="$SCRIPT_DIR/deploy-miwifi-remote.sh"
readonly REMOTE=/tmp/mihomo-rust-deploy
readonly SHA_PATTERN='^[0-9a-f]{64}$'
readonly HOST_PATTERN='^[][A-Za-z0-9_.@:%-]+$'
readonly STATE_PATTERN='^(success|failed|rolled-back|rollback-failed|preparing|running|unknown)$'
readonly PHASE_PATTERN='^[a-z-]{1,32}$'
readonly NUMBER_PATTERN='^[0-9]+$'
readonly INODE_PATTERN='^[1-9][0-9]*$'
ssh_options=(-o BatchMode=yes -o ConnectTimeout=5 -o ConnectionAttempts=1
  -o ServerAliveInterval=5 -o ServerAliveCountMax=2)

fail() { printf 'mihomo deploy: %s\n' "$*" >&2; exit 1; }
usage() {
  cat <<'HELP'
Usage: ./build.sh deploy [host] [binary]
       ./build.sh deploy --status [host]
       ./build.sh deploy --help

No implicit build. Host defaults to MIHOMO_ROUTER_HOST or miwifi.
The default artifact is CARGO_TARGET_DIR (or repository target) followed by
aarch64-unknown-linux-musl/release/mihomo.
HELP
}

# This branch only observes bounded status; it never needs an artifact/worker.
remote_status() {
  ssh "${ssh_options[@]}" -- "$router" sh -s <<'STATUS'
set -eu
work=/tmp/mihomo-rust-deploy
if [ ! -e "$work" ] && [ ! -L "$work" ]; then
  printf 'unknown unknown unknown\n'
  exit 0
fi
[ -d "$work" ] && [ ! -L "$work" ] || exit 1
metadata=$(LC_ALL=C ls -nd "$work")
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ]
if [ ! -e "$work/status" ] && [ ! -L "$work/status" ]; then
  printf 'unknown unknown unknown\n'
  exit 0
fi
[ -f "$work/status" ] && [ ! -L "$work/status" ] || exit 1
size=$(LC_ALL=C ls -ln "$work/status" | awk '{print $5}')
case "$size" in ''|*[!0-9]*) exit 1 ;; esac
[ "$size" -gt 0 ] && [ "$size" -le 160 ] || exit 1
[ "$(wc -l <"$work/status" | tr -d '[:space:]')" = 1 ]
reply=$(dd if="$work/status" bs=161 count=1 2>/dev/null)
[ "$(printf '%s\n' "$reply" | wc -c | tr -d '[:space:]')" = "$size" ]
printf '%s\n' "$reply"
STATUS
}

status_sha=''
query_status() {
  local reply state phase observed_sha extra expected="${1:-}"
  status_sha=''
  reply=$(remote_status) || { printf '%s\n' '状态暂不可确认；远端任务可能仍在执行' >&2; return 3; }
  [[ "${#reply}" -le 159 && "$reply" != *$'\n'* ]] || return 3
  IFS=' ' read -r state phase observed_sha extra <<<"$reply"
  [[ -z "${extra:-}" && "$reply" == "$state $phase $observed_sha" &&
     "$state" =~ $STATE_PATTERN &&
     "$phase" =~ $PHASE_PATTERN &&
     ( "$observed_sha" == unknown || "$observed_sha" =~ $SHA_PATTERN ) ]] || return 3
  status_sha=$observed_sha
  printf 'state=%s phase=%s sha256=%s\n' "$state" "$phase" "$observed_sha"
  if [[ -n "$expected" && "$observed_sha" != unknown && "$observed_sha" != "$expected" ]]; then
    return 3
  fi
  case "$state" in
    success) [[ "$phase" == done && "$observed_sha" != unknown ]] || return 3; return 0 ;;
    failed|rolled-back|rollback-failed) return 1 ;;
    preparing|running|unknown) return 2 ;;
    *) return 3 ;;
  esac
}

case "${1:-}" in
  --help|-h) [[ $# -eq 1 ]] || fail '用法：--help'; usage; exit 0 ;;
  --status)
    [[ $# -le 2 ]] || fail '用法：--status [主机]'
    router="${2:-${MIHOMO_ROUTER_HOST:-miwifi}}"
    mode=status
    ;;
  *)
    [[ $# -le 2 && "${1:-}" != --* ]] || fail '用法：[主机] [二进制]'
    router="${1:-${MIHOMO_ROUTER_HOST:-miwifi}}"
    mode=deploy
    ;;
esac
[[ "$router" != -* && "$router" =~ $HOST_PATTERN ]] || fail 'SSH 主机不合法'
if [[ "$mode" == status ]]; then
  result=0
  query_status || result=$?
  exit "$result"
fi

target_base="${CARGO_TARGET_DIR:-$REPOSITORY/target}"
artifact_input="${2:-$target_base/aarch64-unknown-linux-musl/release/mihomo}"
[[ -f "$artifact_input" && ! -L "$artifact_input" && -x "$artifact_input" ]] || fail '二进制必须是可执行普通文件'
# An absolute source keeps a colon in a local filename out of scp's host syntax.
case "$artifact_input" in
  /*) artifact_path=$artifact_input ;;
  *) artifact_path="$PWD/$artifact_input" ;;
esac
artifact_parent="${artifact_path%/*}"
artifact_directory=$(CDPATH= cd -- "${artifact_parent:-/}" && pwd -P) || fail '无法确定二进制本地路径'
readonly artifact="${artifact_directory%/}/${artifact_path##*/}"
[[ -f "$WORKER" && ! -L "$WORKER" ]] || fail '缺少远端执行脚本'
if command -v sha256sum >/dev/null 2>&1; then
  sha_command=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  sha_command=(shasum -a 256)
else
  fail '缺少 SHA-256 工具'
fi
hash_file() {
  local value
  value=$("${sha_command[@]}" <"$1") || return 1
  value="${value%% *}"
  [[ "$value" =~ $SHA_PATTERN ]] || return 1
  printf '%s' "$value"
}
readonly sha="$(hash_file "$artifact")"
[[ "$sha" =~ $SHA_PATTERN ]] || fail '二进制校验失败'
artifact_bytes=$(wc -c <"$artifact" | tr -d '[:space:]')
[[ "$artifact_bytes" =~ $NUMBER_PATTERN && "$artifact_bytes" -gt 0 ]] || fail '二进制大小无效'
readonly artifact_kib=$(((artifact_bytes + 1023) / 1024))
prepared=0
launched=0
work_inode=''
backup_temp=''

# After a launch request, even an SSH failure must not cancel a live worker.
cleanup() {
  local original_result=$?
  if [[ -n "$backup_temp" ]]; then rm -f -- "$backup_temp" || true; fi
  if [[ "$prepared" -eq 1 && "$launched" -eq 0 ]]; then
    ssh "${ssh_options[@]}" -- "$router" sh -s -- "$sha" "$work_inode" <<'CLEANUP' || true
set -eu
umask 077
work=/tmp/mihomo-rust-deploy
[ "$(id -u)" = 0 ]
[ -d "$work" ] && [ ! -L "$work" ] || exit 1
metadata=$(LC_ALL=C ls -nd "$work")
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ]
[ "$(ls -id "$work" | awk '{print $1}')" = "$2" ]
[ -d "$work/lock" ] && [ ! -L "$work/lock" ] || exit 1
[ ! -e "$work/running" ] && [ ! -L "$work/running" ] || exit 0
[ -f "$work/status" ] && [ ! -L "$work/status" ] || exit 1
expected="preparing upload $1"
size=$(LC_ALL=C ls -ln "$work/status" | awk '{print $5}')
[ "$size" = "$((${#expected} + 1))" ]
[ "$(wc -l <"$work/status" | tr -d '[:space:]')" = 1 ]
[ "$(dd if="$work/status" bs=161 count=1 2>/dev/null)" = "$expected" ]
next="$work/status.local.$$"
[ ! -e "$next" ] && [ ! -L "$next" ] || exit 1
printf 'failed upload %s\n' "$1" >"$next"
mv -f "$next" "$work/status"
rm -f "$work/artifact" "$work/worker.sh"
rmdir "$work/lock"
CLEANUP
  fi
  return "$original_result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

prepare_remote() {
  ssh "${ssh_options[@]}" -- "$router" sh -s -- "$sha" "$artifact_kib" <<'PREPARE'
set -eu
umask 077
work=/tmp/mihomo-rust-deploy
link=/usr/libexec/mihomo
[ "$(id -u)" = 0 ] && [ "$(uname -m)" = aarch64 ] || exit 1
for tool in setsid sha256sum readlink df awk ls wc tr dd mkdir chmod rm rmdir mv ln cp head pidof curl netstat uci ip grep; do
  command -v "$tool" >/dev/null 2>&1
done
[ -x /etc/init.d/nikki ] && [ -d /etc/nikki/run ] || exit 1
# Missing, dangling and nonsymlink layouts have no authoritative rollback base.
[ -L "$link" ] && [ -f "$link" ] && [ -x "$link" ] || exit 1
[ ! -e /tmp/mihomo-cpp-deploy/lock ] && [ ! -L /tmp/mihomo-cpp-deploy/lock ] || {
  printf '%s\n' '检测到 CPP 部署锁；未开始 Rust 部署' >&2
  exit 1
}
if [ ! -e "$work" ] && [ ! -L "$work" ]; then mkdir -m 700 "$work"; fi
[ -d "$work" ] && [ ! -L "$work" ] || exit 1
metadata=$(LC_ALL=C ls -nd "$work")
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ]
inode=$(ls -id "$work" | awk '{print $1}')
case "$inode" in ''|*[!0-9]*|0) exit 1 ;; esac
[ ! -e "$work/running" ] && [ ! -L "$work/running" ] || exit 1
for name in artifact worker.sh status job.log job.pid; do
  if [ -e "$work/$name" ] || [ -L "$work/$name" ]; then
    [ -f "$work/$name" ] && [ ! -L "$work/$name" ] || exit 1
  fi
done
available=$(df -k /tmp | awk 'NR == 2 {print $4}')
case "$available" in ''|*[!0-9]*) exit 1 ;; esac
[ "$available" -ge "$(($2 + 2048))" ]
mkdir "$work/lock" 2>/dev/null || {
  printf '%s\n' '已有 Rust 部署任务，请先查询 --status' >&2
  exit 1
}
trap 'rmdir "$work/lock" 2>/dev/null || true' 0
old_sha=$(sha256sum "$link" | awk '{print $1}')
case "$old_sha" in ''|*[!0-9a-f]*) exit 1 ;; esac
[ "${#old_sha}" -eq 64 ]
next="$work/status.local.$$"
[ ! -e "$next" ] && [ ! -L "$next" ] || exit 1
printf 'preparing upload %s\n' "$1" >"$next"
mv -f "$next" "$work/status"
: >"$work/job.log"
printf '%s %s\n' "$old_sha" "$inode"
trap - 0
PREPARE
}
prepare_reply=$(prepare_remote) || fail '设备准备失败，未请求切换；可用 --status 查询'
[[ "$prepare_reply" != *$'\n'* ]] || fail '设备准备响应无效'
IFS=' ' read -r old_sha work_inode extra <<<"$prepare_reply"
[[ "$old_sha" =~ $SHA_PATTERN && "$work_inode" =~ $INODE_PATTERN &&
   -z "${extra:-}" && "$prepare_reply" == "$old_sha $work_inode" ]] || fail '设备准备身份无效'
prepared=1

readonly backup_dir="$REPOSITORY/dist/router-backups"
readonly backup="$backup_dir/mihomo-router-${old_sha:0:12}"
mkdir -p -- "$backup_dir"
[[ -d "$backup_dir" && ! -L "$backup_dir" ]] || fail '备份目录异常'
if [[ ! -e "$backup" && ! -L "$backup" ]]; then
  backup_temp=$(mktemp "$backup_dir/.mihomo-router.XXXXXX")
  scp -O -q "${ssh_options[@]}" -- "$router:/usr/libexec/mihomo" "$backup_temp"
  [[ "$(hash_file "$backup_temp")" == "$old_sha" ]] || fail '下载备份校验失败'
  chmod 0755 "$backup_temp"
  mv -n -- "$backup_temp" "$backup"
fi
[[ -f "$backup" && ! -L "$backup" && "$(hash_file "$backup")" == "$old_sha" ]] || fail '已有备份异常，未覆盖'
printf '已校验旧版备份：%s\n' "$backup"
scp -O -q "${ssh_options[@]}" -- "$artifact" "$router:$REMOTE/artifact"
scp -O -q "${ssh_options[@]}" -- "$WORKER" "$router:$REMOTE/worker.sh"

launched=1
printf '远端独立执行；后续查询：./build.sh deploy --status %s\n' "$router"
if ! ssh "${ssh_options[@]}" -- "$router" sh -s -- "$sha" "$old_sha" "$work_inode" <<'LAUNCH'
set -eu
work=/tmp/mihomo-rust-deploy
[ "$(id -u)" = 0 ]
[ -d "$work" ] && [ ! -L "$work" ] || exit 1
metadata=$(LC_ALL=C ls -nd "$work")
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ]
[ "$(ls -id "$work" | awk '{print $1}')" = "$3" ]
[ -d "$work/lock" ] && [ ! -L "$work/lock" ] || exit 1
[ ! -e "$work/running" ] && [ ! -L "$work/running" ] || exit 1
for name in artifact worker.sh status job.log; do
  [ -f "$work/$name" ] && [ ! -L "$work/$name" ] || exit 1
done
expected="preparing upload $1"
size=$(LC_ALL=C ls -ln "$work/status" | awk '{print $5}')
[ "$size" = "$((${#expected} + 1))" ]
[ "$(wc -l <"$work/status" | tr -d '[:space:]')" = 1 ]
[ "$(dd if="$work/status" bs=161 count=1 2>/dev/null)" = "$expected" ]
(trap '' HUP; exec setsid /bin/sh "$work/worker.sh" "$1" "$2") \
  </dev/null >"$work/job.log" 2>&1 &
LAUNCH
then
  printf '%s\n' '启动回包丢失，不能据此判断失败；不会重复请求部署' >&2
fi
result=2
for ((attempt = 0; attempt < 20; attempt++)); do
  result=0
  query_status "$sha" || result=$?
  case "$result" in 0|1) exit "$result" ;; esac
  if [[ "$attempt" -lt 19 ]]; then sleep 2; fi
done
printf '%s\n' '尚未确认结果；远端自行继续，请稍后使用 --status' >&2
exit "$result"
