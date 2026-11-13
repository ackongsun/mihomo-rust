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
  -o ServerAliveInterval=5 -o ServerAliveCountMax=2
  -o ControlMaster=no -o ControlPath=none)

# SSH keepalives cannot bound a stalled remote command or SCP transfer. Use
# a local process group so a timed-out SCP cannot leave its SSH child holding
# the reply pipe open. No signal is sent to the detached router worker.
bounded_transport() (
  local limit=$1 remaining result=0 client_pid='' watchdog_pid=''
  shift
  if [[ -n "${transport_deadline:-}" ]]; then
    remaining=$((transport_deadline - SECONDS))
    [[ "$remaining" -gt 0 ]] || return 255
    [[ "$remaining" -ge "$limit" ]] || limit=$remaining
  fi
  stop_transport() {
    if [[ -n "$watchdog_pid" ]]; then
      kill -TERM "$watchdog_pid" 2>/dev/null || true
      wait "$watchdog_pid" 2>/dev/null || true
    fi
    [[ -z "$client_pid" ]] || kill -KILL -- "-$client_pid" 2>/dev/null || true
  }
  trap stop_transport EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  # Bash 3 (macOS) has no wait -n or bundled timeout. Job control assigns the
  # local client its own group. Explicit stdin preserves sh -s heredocs.
  set -m
  "$@" <&0 &
  client_pid=$!
  set +m
  (
    timer_pid=''
    trap 'if [[ -n "$timer_pid" ]]; then kill "$timer_pid" 2>/dev/null || true; wait "$timer_pid" 2>/dev/null || true; fi; exit 0' TERM INT HUP
    sleep "$limit" &
    timer_pid=$!
    wait "$timer_pid" || exit 0
    kill -KILL -- "-$client_pid" 2>/dev/null || true
  ) </dev/null >/dev/null 2>&1 &
  watchdog_pid=$!
  wait "$client_pid" 2>/dev/null || result=$?
  # Treat a watchdog kill like an SSH disconnect; remote validation failures
  # retain their exit status and must never become retryable.
  [[ "$result" -ne 137 ]] || result=255
  return "$result"
)

fail() { printf 'mihomo deploy: %s\n' "$*" >&2; exit 1; }
usage() {
  cat <<'HELP'
Usage: ./build.sh deploy [host] [binary]
       ./build.sh deploy --status [host]
       ./build.sh deploy --wait [host]
       ./build.sh deploy --help

No implicit build. Host defaults to MIHOMO_ROUTER_HOST or miwifi.
The default artifact is CARGO_TARGET_DIR (or repository target) followed by
aarch64-unknown-linux-musl/release/mihomo.
Preparation and transfers retry after temporary network loss. Service switching
also reconnects for up to 600 seconds; MIHOMO_DEPLOY_WAIT_SECONDS sets 1..3600
seconds for each of these two stages.
Individual SSH commands and SCP transfers also have bounded local timeouts.
Restarts use the router's cached profile without changing its saved UCI policy.
Missing cache is rejected before stopping the service.
--wait resumes observation without uploading or switching the core.
If an unstarted preparation outlasts the network wait, rerun the recovery
command printed by the script. MIHOMO_DEPLOY_REQUEST_TOKEN must match the
original request; it never adopts another client's lock.
HELP
}

# This branch only observes bounded status; it never needs an artifact/worker.
remote_status() {
  bounded_transport 15 ssh "${ssh_options[@]}" -- "$router" sh -s <<'STATUS'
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
status_state=''
status_phase=''
status_job=''
last_status=''
query_status() {
  local reply state phase observed_sha observed_job extra expected="${1:-}" expected_job="${2:-}"
  status_sha=''
  status_state=''
  status_phase=''
  status_job=''
  reply=$(remote_status 2>/dev/null) || return 3
  [[ "${#reply}" -le 159 && "$reply" != *$'\n'* ]] || return 3
  IFS=' ' read -r state phase observed_sha observed_job extra <<<"$reply"
  [[ -z "${extra:-}" && "$reply" == "$state $phase $observed_sha${observed_job:+ $observed_job}" &&
     "$state" =~ $STATE_PATTERN &&
     "$phase" =~ $PHASE_PATTERN &&
     ( "$observed_sha" == unknown || "$observed_sha" =~ $SHA_PATTERN ) &&
     ( -z "$observed_job" || "$observed_job" =~ $INODE_PATTERN ) ]] || return 3
  status_sha=$observed_sha
  status_state=$state
  status_phase=$phase
  status_job=$observed_job
  if [[ ( -n "$expected" && "$observed_sha" != unknown && "$observed_sha" != "$expected" ) ||
        ( -n "$expected_job" && -n "$observed_job" && "$observed_job" != "$expected_job" ) ]]; then
    return 4
  fi
  if [[ -n "$expected_job" && -z "$observed_job" && "$observed_sha" != unknown ]]; then
    return 3
  fi
  if [[ "$reply" != "$last_status" ]]; then
    printf 'state=%s phase=%s sha256=%s%s\n' "$state" "$phase" "$observed_sha" "${observed_job:+ job=$observed_job}"
    last_status=$reply
  fi
  case "$state" in
    success) [[ "$phase" == done && "$observed_sha" != unknown ]] || return 3; return 0 ;;
    failed|rolled-back|rollback-failed) return 1 ;;
    preparing|running|unknown) return 2 ;;
    *) return 3 ;;
  esac
}

wait_for_result() {
  local expected="${1:-}" allow_launch="${2:-0}" expected_job="${3:-}" result=2 disconnected=0
  local deadline next_launch transport_deadline
  deadline=${4:-$((SECONDS + deployment_wait_seconds))}
  transport_deadline=$deadline
  next_launch=$((SECONDS + 5))
  while :; do
    result=0
    query_status "$expected" "$expected_job" || result=$?
    case "$result" in
      0|1) return "$result" ;;
      4)
        printf '%s\n' '设备上已是另一部署任务；未将其结果当作本次结果，也未重复切换' >&2
        return 3
        ;;
      3)
        if [[ "$disconnected" -eq 0 ]]; then
          printf '%s\n' '设备连接暂不可用，正在等待网络恢复；远端部署继续，不因 SSH 断开回滚' >&2
          disconnected=1
        fi
        ;;
      2)
        if [[ "$disconnected" -eq 1 ]]; then
          printf '%s\n' '设备连接已恢复，继续确认原部署任务'
          disconnected=0
        fi
        if [[ -z "$expected" && "$status_sha" != unknown ]]; then
          expected=$status_sha
          expected_job=$status_job
        fi
        if [[ -z "$expected" && "$status_state" == unknown ]]; then
          printf '%s\n' '当前没有可确认的部署任务' >&2
          return 2
        fi
        # Retry only a confirmed, identical unstarted transaction. Unknown
        # transport state never authorizes another upload or service switch.
        if [[ "$allow_launch" -eq 1 && "$status_state" == preparing &&
              "$status_phase" == upload && "$SECONDS" -ge "$next_launch" &&
              "$SECONDS" -lt "$deadline" ]]; then
          launch_remote >/dev/null 2>&1 || true
          next_launch=$((SECONDS + 5))
        fi
        ;;
    esac
    if [[ "$SECONDS" -ge "$deadline" ]]; then
      printf '等待 %s 秒后仍未确认结果；这不表示部署失败。恢复连接后执行：./build.sh deploy --wait %s\n' "$deployment_wait_seconds" "$router" >&2
      if [[ "$status_state" == preparing ]]; then
        printf '%s\n' '准备任务尚未启动；--wait 只观察。请使用最初输出的原请求恢复命令继续准备和启动。' >&2
      fi
      return "$result"
    fi
    sleep "$((deadline - SECONDS < 2 ? 1 : 2))"
  done
}

case "${1:-}" in
  --help|-h) [[ $# -eq 1 ]] || fail '用法：--help'; usage; exit 0 ;;
  --status|--wait)
    [[ $# -le 2 ]] || fail '用法：--status/--wait [主机]'
    router="${2:-${MIHOMO_ROUTER_HOST:-miwifi}}"
    mode="${1#--}"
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
  [[ "$result" -ne 3 ]] || printf '%s\n' '状态暂不可确认；可使用 --wait 等待网络恢复' >&2
  exit "$result"
fi
deployment_wait_seconds="${MIHOMO_DEPLOY_WAIT_SECONDS:-600}"
[[ "$deployment_wait_seconds" =~ ^[1-9][0-9]{0,3}$ && "$deployment_wait_seconds" -le 3600 ]] ||
  fail 'MIHOMO_DEPLOY_WAIT_SECONDS 必须为 1..3600 秒'
if [[ "$mode" == wait ]]; then
  result=0
  wait_for_result || result=$?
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
readonly worker_sha="$(hash_file "$WORKER")"
[[ "$worker_sha" =~ $SHA_PATTERN ]] || fail '部署脚本校验失败'
artifact_bytes=$(wc -c <"$artifact" | tr -d '[:space:]')
[[ "$artifact_bytes" =~ $NUMBER_PATTERN && "$artifact_bytes" -gt 0 ]] || fail '二进制大小无效'
readonly artifact_kib=$(((artifact_bytes + 1023) / 1024))
readonly prepare_token="${MIHOMO_DEPLOY_REQUEST_TOKEN:-$$-$RANDOM-$RANDOM}"
[[ "$prepare_token" =~ ^[0-9-]{1,32}$ ]] || fail 'MIHOMO_DEPLOY_REQUEST_TOKEN 格式无效'
# Deploying a host build (Mach-O) or a script bricks the router, so require a
# Linux AArch64 ELF: magic 0x7f454c46 and e_machine 0xB7 (little-endian).
elf_head="$(od -An -tx1 -N20 "$artifact" 2>/dev/null | tr -d ' \n')"
[[ "$elf_head" == 7f454c46* && "${elf_head:36:4}" == b700 ]] ||
  fail '二进制不是 Linux aarch64 ELF（拒绝部署宿主机或其他架构产物）'
readonly backup_dir="$REPOSITORY/dist/router-backups"
prepared=0
launched=0
work_inode=''
backup_temp=''

# Mutating remote bodies use a function so SSH must deliver the whole body
# before any lock is acquired or file changed.
# After a launch request, even an SSH failure must not cancel a live worker.
cleanup() {
  local original_result=$?
  if [[ -n "$backup_temp" ]]; then rm -f -- "$backup_temp" || true; fi
  if [[ "$prepared" -eq 1 && "$launched" -eq 0 ]]; then
    bounded_transport 10 ssh "${ssh_options[@]}" -- "$router" sh -s -- "$sha" "$work_inode" <<'CLEANUP' || true
remote_main() {
set -eu
umask 077
trap '' HUP
work=/tmp/mihomo-rust-deploy
[ "$(id -u)" = 0 ]
[ -d "$work" ] && [ ! -L "$work" ] || exit 1
metadata=$(LC_ALL=C ls -nd "$work")
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ]
[ -d "$work/lock" ] && [ ! -L "$work/lock" ] || exit 1
[ "$(ls -id "$work/lock" | awk '{print $1}')" = "$2" ]
[ ! -e "$work/running" ] && [ ! -L "$work/running" ] || exit 0
[ -f "$work/status" ] && [ ! -L "$work/status" ] || exit 1
expected="preparing upload $1 $2"
size=$(LC_ALL=C ls -ln "$work/status" | awk '{print $5}')
[ "$size" = "$((${#expected} + 1))" ]
[ "$(wc -l <"$work/status" | tr -d '[:space:]')" = 1 ]
[ "$(dd if="$work/status" bs=161 count=1 2>/dev/null)" = "$expected" ]
next="$work/status.local.$$"
[ ! -e "$next" ] && [ ! -L "$next" ] || exit 1
printf 'failed upload %s %s\n' "$1" "$2" >"$next"
mv -f "$next" "$work/status"
rm -f "$work/artifact" "$work/worker.sh" "$work/lock/request"
for stage in "$work"/upload-*; do
  [ -d "$stage" ] && [ ! -L "$stage" ] || continue
  metadata=$(LC_ALL=C ls -nd "$stage")
  [ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ] || continue
  if [ -f "$stage/payload" ] && [ ! -L "$stage/payload" ]; then rm -f "$stage/payload"; fi
  rmdir "$stage" 2>/dev/null || true
done
rmdir "$work/lock"
}
remote_main "$@"
CLEANUP
  fi
  return "$original_result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# The newest hash-verified local backup is the last known-good active binary.
newest_verified_backup() {
  local file candidate value
  candidate=''
  for file in "$backup_dir"/mihomo-router-????????????; do
    [[ -e "$file" && -f "$file" && ! -L "$file" ]] || continue
    [[ "${file##*-}" =~ ^[0-9a-f]{12}$ ]] || continue
    value=$(hash_file "$file") || continue
    [[ "${value:0:12}" == "${file##*-}" ]] || continue
    [[ -z "$candidate" || "$file" -nt "$candidate" ]] && candidate=$file
  done
  [[ -n "$candidate" ]] || fail '本地没有可用的已校验路由器备份'
  printf '%s' "$candidate"
}

remote_link_state() {
  bounded_transport 30 ssh "${ssh_options[@]}" -- "$router" sh -s <<'LINKSTATE'
set -eu
link=/usr/libexec/mihomo
work=/tmp/mihomo-rust-deploy
if [ -e "$work/lock" ] || [ -L "$work/lock" ] ||
    [ -e "$work/running" ] || [ -L "$work/running" ]; then
  printf 'busy\n'
  exit 0
fi
if [ -e "$work/rollback.bin" ] || [ -L "$work/rollback.bin" ]; then
  printf 'recovery\n'
  exit 0
fi
if [ -f "$work/status" ]; then
  case "$(head -c 160 "$work/status")" in rollback-failed\ *) printf 'recovery\n'; exit 0 ;; esac
fi
if [ -L "$link" ] && [ -f "$link" ] && [ -x "$link" ]; then
  printf 'ok\n'
else
  printf 'broken\n'
fi
LINKSTATE
}

# A missing, dangling or nonexecutable link has no authoritative rollback base
# on the device. Restore the newest hash-verified backup first so the deploy
# keeps a real rollback target, mirroring manual recovery.
repair_remote_link() {
  local reply backup repair_sha repair_last_upload_id=none
  reply=$(retry_transport '设备链接检查' 0 remote_link_state) || fail '无法确认设备链接状态'
  case "$reply" in
    busy)
      # Explicit recovery still has to pass PREPARE's request-token, SHA and
      # lock-generation checks before any upload. Never adopt by SHA alone.
      [[ -z "${MIHOMO_DEPLOY_REQUEST_TOKEN:-}" ]] || return 0
      fail '设备有未结束的部署；运行中请用 deploy --wait，未启动任务请用原请求恢复命令'
      ;;
    recovery) fail '设备保留着未确认恢复的任务；请先处理回滚现场' ;;
    ok|broken) ;;
    *) fail '设备链接状态响应无效' ;;
  esac
  [[ "$reply" == ok ]] && return 0
  mkdir -p -- "$backup_dir"
  [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || fail '备份目录异常'
  backup=$(newest_verified_backup)
  repair_sha=$(hash_file "$backup")
  printf '设备链接损坏，先用已校验备份 mihomo-router-%s 恢复：\n' "${repair_sha:0:12}"
  retry_transport '设备链接恢复' 2 repair_remote_attempt
  printf '已恢复设备链接指向 mihomo-rust-%s，随后部署会重启服务\n' "${repair_sha:0:12}"
}

# The private upload survives a lost repair acknowledgement. Every retry
# checks whether the exact target is already installed before sending bytes.
repair_remote_step() {
  bounded_transport 30 ssh "${ssh_options[@]}" -- "$router" sh -s -- "$1" "$repair_sha" "$prepare_token" "$upload_id" "$previous_id" <<'REPAIR'
remote_main() {
set -eu
umask 077
trap '' HUP
action=$1
sha=$2
sha12=$(printf '%.12s' "$sha")
link=/usr/libexec/mihomo
target="/usr/libexec/mihomo-rust-$sha12"
work=/tmp/mihomo-rust-deploy
stage="/tmp/mihomo-rust-repair-$3"
upload="$stage/upload-$4"
case "$4" in ''|*[!0-9-]*) exit 1 ;; esac
[ "${#4}" -le 64 ] || exit 1
case "$5" in none) ;; ''|*[!0-9-]*) exit 1 ;; esac
[ "${#5}" -le 64 ] && [ "$5" != "$4" ] || exit 1
[ "$(id -u)" = 0 ] && [ "$(uname -m)" = aarch64 ] || exit 1
# A network retry must not overwrite a deployment or a link repaired by
# someone else while we were disconnected. Serialize publication with PREPARE.
if [ ! -e "$work" ] && [ ! -L "$work" ]; then mkdir -m 700 "$work"; fi
[ -d "$work" ] && [ ! -L "$work" ] || exit 1
metadata=$(LC_ALL=C ls -nd "$work")
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ] || exit 1
[ ! -L "$work/lock" ] || exit 1
mkdir "$work/lock" 2>/dev/null || exit 75
repair_inode=$(ls -id "$work/lock" | awk '{print $1}')
release_repair_lock() {
  [ "$(ls -id "$work/lock" 2>/dev/null | awk '{print $1}')" = "$repair_inode" ] || return 0
  rmdir "$work/lock"
}
trap release_repair_lock 0
trap 'exit 1' INT TERM PIPE
repair_reply() {
  # Publish no SSH output while holding the lock: a lost channel can deliver
  # SIGPIPE without running the shell's EXIT trap.
  release_repair_lock
  trap - 0
  printf '%s\n' "$1"
}
for marker in "$work/running" "$work/rollback.bin" /tmp/mihomo-cpp-deploy/lock; do
  [ ! -e "$marker" ] && [ ! -L "$marker" ] || exit 1
done
if [ -f "$work/status" ]; then
  case "$(head -c 160 "$work/status")" in rollback-failed\ *) exit 1 ;; esac
fi
if [ -e "$stage" ] || [ -L "$stage" ]; then
  [ -d "$stage" ] && [ ! -L "$stage" ] || exit 1
  metadata=$(LC_ALL=C ls -nd "$stage")
  [ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ] || exit 1
else
  mkdir -m 700 "$stage"
fi
if [ -L "$link" ] && [ -f "$link" ] && [ -x "$link" ]; then
  [ "$(readlink -f "$link")" = "$target" ] &&
    [ "$(sha256sum "$target" | awk '{print $1}')" = "$sha" ] || exit 1
  rm -f "$stage/artifact" "$stage"/upload-*
  rmdir "$stage"
  repair_reply done
  exit 0
fi
[ ! -d "$link" ] || exit 1
for file in "$stage/artifact" "$upload"; do
  if [ -e "$file" ] || [ -L "$file" ]; then
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
  fi
done
if [ "$action" = check ]; then
  # A delayed check may arrive while the next attempt is uploading. Retire
  # only this attempt's predecessor, never paths created by later retries.
  if [ "$5" != none ]; then
    previous="$stage/upload-$5"
    if [ -e "$previous" ] || [ -L "$previous" ]; then
      [ -f "$previous" ] && [ ! -L "$previous" ] || exit 1
      rm -f "$previous"
    fi
  fi
  repair_reply upload
  exit 0
fi
[ "$action" = apply ] || exit 1
[ -f "$upload" ] && [ ! -L "$upload" ] || exit 1
mv -f "$upload" "$stage/artifact"
[ -f "$stage/artifact" ] && [ ! -L "$stage/artifact" ] || exit 1
[ "$(sha256sum "$stage/artifact" | awk '{print $1}')" = "$sha" ] || exit 1
chmod 0755 "$stage/artifact"
if [ -e "$target" ] || [ -L "$target" ]; then
  [ -f "$target" ] && [ ! -L "$target" ] &&
    [ "$(sha256sum "$target" | awk '{print $1}')" = "$sha" ] || exit 1
else
  # cp can be interrupted before publishing; retry only our own temp path.
  temporary="$target.repair.$3"
  if [ -e "$temporary" ] || [ -L "$temporary" ]; then
    [ -f "$temporary" ] && [ ! -L "$temporary" ] || exit 1
  fi
  cp "$stage/artifact" "$temporary"
  [ "$(sha256sum "$temporary" | awk '{print $1}')" = "$sha" ] || exit 1
  mv -f "$temporary" "$target"
fi
chmod 0755 "$target"
next="$link.repair.$3"
if [ -L "$next" ]; then
  [ "$(readlink "$next")" = "mihomo-rust-$sha12" ] || exit 1
else
  [ ! -e "$next" ] || exit 1
  ln -s "mihomo-rust-$sha12" "$next"
fi
mv -f "$next" "$link"
[ "$(readlink -f "$link")" = "$target" ] && [ -x "$target" ]
rm -f "$stage/artifact" "$stage"/upload-*
rmdir "$stage"
repair_reply done
}
remote_main "$@"
REPAIR
}

repair_remote_attempt() {
  local reply result=0 upload_id="$RANDOM-$RANDOM" previous_id=$repair_last_upload_id
  repair_last_upload_id=$upload_id
  reply=$(repair_remote_step check) || return $?
  case "$reply" in done) return 0 ;; upload) ;; *) return 1 ;; esac
  bounded_transport 120 scp -O -q "${ssh_options[@]}" -- "$backup" \
    "$router:/tmp/mihomo-rust-repair-$prepare_token/upload-$upload_id" || result=$?
  # Legacy SCP reports some interrupted transfers as exit 1. Only transfer
  # failure is mapped to retryable transport failure, never remote validation.
  [[ "$result" -ne 1 ]] || return 255
  [[ "$result" -eq 0 ]] || return "$result"
  reply=$(repair_remote_step apply) || return $?
  [[ "$reply" == done ]]
}

prepare_remote() {
  bounded_transport 30 ssh "${ssh_options[@]}" -- "$router" sh -s -- "$sha" "$artifact_kib" "$prepare_token" <<'PREPARE'
remote_main() {
set -eu
umask 077
# Finish admission even if the client loses the reply. The same request can
# recover its identity on reconnect; no service switch happens in this phase.
trap '' HUP
work=/tmp/mihomo-rust-deploy
link=/usr/libexec/mihomo
fail() { printf 'prepare: %s\n' "$1" >&2; exit 1; }
case "$3" in ''|*[!0-9-]*) fail '准备请求身份无效' ;; esac
[ "${#3}" -le 32 ] || fail '准备请求身份过长'
[ "$(id -u)" = 0 ] && [ "$(uname -m)" = aarch64 ] || fail '需要 root 与 aarch64 设备'
for tool in setsid sha256sum readlink df awk ls wc tr dd mkdir chmod rm rmdir mv ln cp head pidof curl netstat uci ip nft yq jsonfilter grep; do
  command -v "$tool" >/dev/null 2>&1 || fail "缺少设备工具：$tool"
done
[ -x /etc/init.d/nikki ] && [ -d /etc/nikki/run ] || fail '设备缺少 Nikki 服务或运行目录'
# Missing, dangling and nonsymlink layouts have no authoritative rollback base.
[ -L "$link" ] && [ -f "$link" ] && [ -x "$link" ] || fail '链接缺失、悬空或不可执行'
[ ! -e /tmp/mihomo-cpp-deploy/lock ] && [ ! -L /tmp/mihomo-cpp-deploy/lock ] || {
  printf '%s\n' '检测到 CPP 部署锁；未开始 Rust 部署' >&2
  exit 1
}
if [ ! -e "$work" ] && [ ! -L "$work" ]; then mkdir -m 700 "$work"; fi
[ -d "$work" ] && [ ! -L "$work" ] || fail '部署工作目录异常'
metadata=$(LC_ALL=C ls -nd "$work")
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ] || fail '部署工作目录权限异常'
if [ -d "$work/lock" ] && [ ! -L "$work/lock" ]; then
  # Only a request that already owns this lock may recover a lost prepare
  # reply. SHA alone cannot distinguish concurrent deployments of one binary.
  # The first admission may still be hashing the old core. Wait without
  # adopting its lock until its complete request record has been published.
  if [ ! -e "$work/lock/request" ] && [ ! -L "$work/lock/request" ]; then
    exit 75
  fi
  [ -f "$work/lock/request" ] && [ ! -L "$work/lock/request" ] || fail '已有其他部署任务'
  [ "$(wc -c <"$work/lock/request")" -le 128 ] || fail '准备记录异常'
  IFS=' ' read -r request old_sha inode extra <"$work/lock/request"
  [ "$request" = "$3" ] && [ -z "$extra" ] || fail '已有其他部署任务'
  case "$old_sha" in ''|*[!0-9a-f]*) fail '准备记录异常' ;; esac
  [ "${#old_sha}" -eq 64 ] || fail '准备记录异常'
  [ "$(ls -id "$work/lock" | awk '{print $1}')" = "$inode" ] || fail '准备锁身份已改变'
  [ ! -e "$work/running" ] && [ ! -L "$work/running" ] || fail '部署已启动'
  [ -f "$work/status" ] && [ ! -L "$work/status" ] || fail '准备状态异常'
  [ "$(wc -c <"$work/status")" -le 160 ] &&
    [ "$(wc -l <"$work/status")" -eq 1 ] &&
    [ "$(cat "$work/status")" = "preparing upload $1 $inode" ] || fail '部署状态已改变'
  [ "$(sha256sum "$link" | awk '{print $1}')" = "$old_sha" ] || fail '旧核心已改变'
  printf '%s %s\n' "$old_sha" "$inode"
  exit 0
fi
if [ -e "$work/rollback.bin" ] || [ -L "$work/rollback.bin" ]; then
  fail '保留着未确认恢复的回滚副本；请先处理上次恢复状态'
fi
if [ -f "$work/status" ]; then
  case "$(head -c 160 "$work/status")" in rollback-failed\ *) fail '上次回滚尚未确认恢复，保留现场' ;; esac
fi
[ ! -e "$work/running" ] && [ ! -L "$work/running" ] || fail '部署任务仍在执行'
for name in artifact worker.sh status job.log job.pid; do
  if [ -e "$work/$name" ] || [ -L "$work/$name" ]; then
    [ -f "$work/$name" ] && [ ! -L "$work/$name" ] || fail "部署工作目录残留异常文件：$name"
  fi
done
mkdir "$work/lock" 2>/dev/null || {
  printf '%s\n' '已有 Rust 部署任务，请先查询 --status' >&2
  exit 1
}
trap 'rm -f "$work/lock/request" "$work/lock/request.next"; rmdir "$work/lock" 2>/dev/null || true' 0
inode=$(ls -id "$work/lock" | awk '{print $1}')
case "$inode" in ''|*[!0-9]*|0) fail '无法确定本次部署锁身份' ;; esac
# Only fresh admission may collect all abandoned upload directories. Retries
# retire their own preceding attempt, so late requests cannot delete new data.
for stage in "$work"/upload-*; do
  [ -e "$stage" ] || [ -L "$stage" ] || continue
  [ -d "$stage" ] && [ ! -L "$stage" ] || fail '上传暂存目录异常'
  metadata=$(LC_ALL=C ls -nd "$stage")
  [ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ] || fail '上传暂存目录权限异常'
  if [ -e "$stage/payload" ] || [ -L "$stage/payload" ]; then
    [ -f "$stage/payload" ] && [ ! -L "$stage/payload" ] || fail '上传暂存文件异常'
    rm -f "$stage/payload"
  fi
  rmdir "$stage" || fail '无法清理上传暂存目录'
done
available=$(df -k /tmp | awk 'NR == 2 {print $4}')
case "$available" in ''|*[!0-9]*) fail '无法确认 /tmp 空间' ;; esac
old_kib=0
[ -f "$link" ] && old_kib=$(( ($(wc -c <"$link") + 1023) / 1024 ))
case "$old_kib" in ''|*[!0-9]*) fail '无法确定旧二进制大小' ;; esac
[ "$available" -ge "$(($2 + old_kib + 4096))" ] || fail '/tmp 空间不足以暂存新旧二进制'
old_sha=$(sha256sum "$link" | awk '{print $1}')
case "$old_sha" in ''|*[!0-9a-f]*) fail '无法读取当前二进制校验和' ;; esac
[ "${#old_sha}" -eq 64 ] || fail '当前二进制校验和格式异常'
next="$work/status.local.$$"
[ ! -e "$next" ] && [ ! -L "$next" ] || exit 1
printf 'preparing upload %s %s\n' "$1" "$inode" >"$next"
mv -f "$next" "$work/status"
: >"$work/job.log"
printf '%s %s %s\n' "$3" "$old_sha" "$inode" >"$work/lock/request.next"
mv -f "$work/lock/request.next" "$work/lock/request"
# Persist ownership before writing to the SSH channel: a lost acknowledgement
# must not release the lock under a recovering client.
trap - 0
printf '%s %s\n' "$old_sha" "$inode"
}
remote_main "$@"
PREPARE
}

# Retry only SSH transport errors for commands. A remote validation failure
# remains a failure. Exit 75 means admission is still publishing its identity;
# SCP also uses exit 1 for interrupted legacy transfers.
transport_deadline=$((SECONDS + deployment_wait_seconds))
retry_transport() {
  local label=$1 transfer=$2 result reply
  shift 2
  while :; do
    result=0
    # Mode 2 is a composite upload: retain its attempt ID in this shell, but
    # let it distinguish SCP failures from remote validation failures itself.
    if [[ "$transfer" -ne 0 ]]; then
      "$@" || result=$?
    else
      # An SSH failure can follow a partial or even complete reply. Never
      # concatenate that failed attempt with the next successful identity.
      reply=$("$@") || result=$?
    fi
    if [[ "$result" -eq 0 ]]; then
      [[ "$transfer" -ne 0 ]] || printf '%s\n' "$reply"
      return 0
    fi
    if [[ "$result" -ne 255 && "$result" -ne 75 && !( "$transfer" -eq 1 && "$result" -eq 1 ) ]]; then
      return "$result"
    fi
    if [[ "$SECONDS" -ge "$transport_deadline" ]]; then
      printf '%s 超过重连等待期限；尚未请求切换核心\n' "$label" >&2
      return "$result"
    fi
    printf '%s 暂不可用，重连后继续原准备任务\n' "$label" >&2
    sleep "$((transport_deadline - SECONDS < 2 ? 1 : 2))"
  done
}

printf '未启动准备任务的恢复命令（使用同一产物）：MIHOMO_DEPLOY_REQUEST_TOKEN=%q ./build.sh deploy %q %q\n' \
  "$prepare_token" "$router" "$artifact"
repair_remote_link
prepare_reply=$(retry_transport '设备准备' 0 prepare_remote) || fail '设备准备失败，未请求切换；可用 --status 查询'
[[ "$prepare_reply" != *$'\n'* ]] || fail '设备准备响应无效'
IFS=' ' read -r old_sha work_inode extra <<<"$prepare_reply"
[[ "$old_sha" =~ $SHA_PATTERN && "$work_inode" =~ $INODE_PATTERN &&
   -z "${extra:-}" && "$prepare_reply" == "$old_sha $work_inode" ]] || fail '设备准备身份无效'
prepared=1

transfer_prepared() {
  local result=0
  query_status "$sha" "$work_inode" >/dev/null || result=$?
  # Inaccessible status is retryable; terminal/changed state must never permit
  # a write, even when the bytes being transferred are identical.
  [[ "$result" -ne 3 ]] || return 255
  [[ "$result" -eq 2 && "$status_state" == preparing && "$status_phase" == upload ]] || return 4
  bounded_transport 120 scp -O -q "${ssh_options[@]}" -- "$@"
}

# A failed SCP client does not prove its remote sink has exited. Never let
# retries write the published artifact or worker, even when bytes are equal.
# A sentinel also keeps empty-array expansion compatible with macOS Bash 3.
abandoned_upload_ids=(none)
stage_prepared_upload() {
  bounded_transport 30 ssh "${ssh_options[@]}" -- "$router" sh -s -- \
    "$1" "$sha" "$work_inode" "$2" "$3" "$4" "$5" "${abandoned_upload_ids[@]}" <<'UPLOAD'
remote_main() {
set -eu
umask 077
trap '' HUP
work=/tmp/mihomo-rust-deploy
action=$1
expected="preparing upload $2 $3"
lock_inode=$3
name=$4
upload_id=$5
stage="$work/upload-$5"
case "$action" in list|begin|publish) ;; *) exit 1 ;; esac
case "$name" in artifact|worker.sh) ;; *) exit 1 ;; esac
case "$5" in ''|*[!0-9-]*) exit 1 ;; esac
[ "${#5}" -le 64 ] || exit 1
case "$6" in ''|*[!0-9a-f]*) exit 1 ;; esac
[ "${#6}" -eq 64 ] || exit 1
case "$7" in none) ;; ''|*[!0-9-]*) exit 1 ;; esac
[ "${#7}" -le 64 ] && [ "$7" != "$5" ] || exit 1
[ "$(id -u)" = 0 ]
[ -d "$work" ] && [ ! -L "$work" ] || exit 1
metadata=$(LC_ALL=C ls -nd "$work")
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ]
check_preparing() {
  [ -d "$work/lock" ] && [ ! -L "$work/lock" ] &&
    [ "$(ls -id "$work/lock" | awk '{print $1}')" = "$lock_inode" ] &&
    [ ! -e "$work/running" ] && [ ! -L "$work/running" ] &&
    [ -f "$work/status" ] && [ ! -L "$work/status" ] &&
    [ "$(wc -c <"$work/status")" -le 160 ] &&
    [ "$(wc -l <"$work/status")" -eq 1 ] &&
    [ "$(cat "$work/status")" = "$expected" ]
}
check_preparing || exit 1
check_stage() {
  [ -d "$1" ] && [ ! -L "$1" ] || return 1
  metadata=$(LC_ALL=C ls -nd "$1")
  [ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ]
}
if [ "$action" = list ]; then
  count=0
  for previous in "$work"/upload-*; do
    [ -e "$previous" ] || [ -L "$previous" ] || continue
    check_stage "$previous" || exit 1
    candidate=${previous##*/upload-}
    case "$candidate" in ''|*[!0-9-]*) exit 1 ;; esac
    [ "${#candidate}" -le 64 ] || exit 1
    count=$((count + 1))
    [ "$count" -le 256 ] || exit 1
    printf '%s\n' "$candidate"
  done
  exit 0
fi
if [ "$action" = begin ]; then
  # Retire only this client's preceding attempt. A delayed begin must never
  # delete a newer upload. Recovery also passes a fixed snapshot of abandoned
  # IDs taken before any new upload, never a wildcard evaluated by late work.
  shift 6
  for retired do
    [ "$retired" != none ] || continue
    case "$retired" in ''|*[!0-9-]*) exit 1 ;; esac
    [ "${#retired}" -le 64 ] && [ "$retired" != "$upload_id" ] || exit 1
    previous="$work/upload-$retired"
    [ -e "$previous" ] || [ -L "$previous" ] || continue
    check_stage "$previous" || exit 1
    if [ -e "$previous/payload" ] || [ -L "$previous/payload" ]; then
      [ -f "$previous/payload" ] && [ ! -L "$previous/payload" ] || exit 1
      rm -f "$previous/payload"
    fi
    rmdir "$previous" || exit 75
  done
  mkdir -m 700 "$stage"
  exit 0
fi
check_stage "$stage" || exit 1
[ -f "$stage/payload" ] && [ ! -L "$stage/payload" ] || exit 1
[ "$(sha256sum "$stage/payload" | awk '{print $1}')" = "$6" ] || exit 1
if [ -e "$work/$name" ] || [ -L "$work/$name" ]; then
  [ -f "$work/$name" ] && [ ! -L "$work/$name" ] || exit 1
fi
# Hashing may take time. Recheck the transaction immediately before publish.
check_preparing || exit 1
mv -f "$stage/payload" "$work/$name"
rmdir "$stage"
}
remote_main "$@"
UPLOAD
}

# A resumed request may have lost its exit cleanup while offline. Snapshot
# existing IDs once: a delayed retry can then collect only preexisting paths.
abandoned_reply=$(retry_transport '上传残留检查' 0 stage_prepared_upload list artifact 0 "$sha" none) ||
  fail '无法确认上传残留，未请求切换'
[[ "${#abandoned_reply}" -le 16640 ]] || fail '上传残留响应过大'
if [[ -n "$abandoned_reply" ]]; then
  while IFS= read -r abandoned_id; do
    [[ "$abandoned_id" =~ ^[0-9-]{1,64}$ && "${#abandoned_upload_ids[@]}" -le 256 ]] ||
      fail '上传残留身份无效'
    abandoned_upload_ids+=("$abandoned_id")
  done <<<"$abandoned_reply"
fi

last_upload_id=none
upload_prepared() {
  local source=$1 name=$2 expected_sha=$3
  local upload_id="$prepare_token-$RANDOM-$RANDOM" previous_id=$last_upload_id result=0
  last_upload_id=$upload_id
  stage_prepared_upload begin "$name" "$upload_id" "$expected_sha" "$previous_id" || return $?
  transfer_prepared "$source" "$router:$REMOTE/upload-$upload_id/payload" || result=$?
  # Only SCP exit 1 is retryable here; a publish validation error stays fatal.
  [[ "$result" -ne 1 ]] || return 255
  [[ "$result" -eq 0 ]] || return "$result"
  stage_prepared_upload publish "$name" "$upload_id" "$expected_sha" "$previous_id"
}

readonly backup="$backup_dir/mihomo-router-${old_sha:0:12}"
mkdir -p -- "$backup_dir"
[[ -d "$backup_dir" && ! -L "$backup_dir" ]] || fail '备份目录异常'
if [[ ! -e "$backup" && ! -L "$backup" ]]; then
  backup_temp=$(mktemp "$backup_dir/.mihomo-router.XXXXXX")
  retry_transport '旧版备份下载' 1 transfer_prepared "$router:/usr/libexec/mihomo" "$backup_temp"
  [[ "$(hash_file "$backup_temp")" == "$old_sha" ]] || fail '下载备份校验失败'
  chmod 0755 "$backup_temp"
  mv -n -- "$backup_temp" "$backup"
fi
[[ -f "$backup" && ! -L "$backup" && "$(hash_file "$backup")" == "$old_sha" ]] || fail '已有备份异常，未覆盖'
printf '已校验旧版备份：%s\n' "$backup"
retry_transport '核心上传' 2 upload_prepared "$artifact" artifact "$sha"
retry_transport '部署脚本上传' 2 upload_prepared "$WORKER" worker.sh "$worker_sha"

launch_remote() {
  bounded_transport 30 ssh "${ssh_options[@]}" -- "$router" sh -s -- "$sha" "$old_sha" "$work_inode" <<'LAUNCH'
remote_main() {
set -eu
trap '' HUP
work=/tmp/mihomo-rust-deploy
[ "$(id -u)" = 0 ]
[ -d "$work" ] && [ ! -L "$work" ] || exit 1
metadata=$(LC_ALL=C ls -nd "$work")
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ]
[ -d "$work/lock" ] && [ ! -L "$work/lock" ] || exit 1
[ "$(ls -id "$work/lock" | awk '{print $1}')" = "$3" ]
candidate=$1
[ -f "$work/status" ] && [ ! -L "$work/status" ] || exit 1
[ "$(wc -c <"$work/status")" -le 160 ]
[ "$(wc -l <"$work/status")" -eq 1 ]
reply=$(dd if="$work/status" bs=161 count=1 2>/dev/null)
if [ "$reply" != "preparing upload $candidate $3" ]; then
  # An acknowledged worker owns this transaction, including its terminal
  # state. Reconnecting must not launch another copy or truncate its log.
  case "$reply" in
    "running "*" $candidate $3"|"success done $candidate $3"|"failed "*" $candidate $3"|"rolled-back "*" $candidate $3"|"rollback-failed "*" $candidate $3") exit 0 ;;
    *) exit 1 ;;
  esac
fi
[ -d "$work/lock" ] && [ ! -L "$work/lock" ] || exit 1
if [ -d "$work/running" ] && [ ! -L "$work/running" ]; then exit 0; fi
[ ! -e "$work/running" ] && [ ! -L "$work/running" ] || exit 1
for name in artifact worker.sh status job.log; do
  [ -f "$work/$name" ] && [ ! -L "$work/$name" ] || exit 1
done
expected="preparing upload $1 $3"
size=$(LC_ALL=C ls -ln "$work/status" | awk '{print $5}')
[ "$size" = "$((${#expected} + 1))" ]
[ "$(wc -l <"$work/status" | tr -d '[:space:]')" = 1 ]
[ "$(dd if="$work/status" bs=161 count=1 2>/dev/null)" = "$expected" ]
(trap '' HUP; exec setsid /bin/sh "$work/worker.sh" "$1" "$2" "$3") \
  </dev/null >>"$work/job.log" 2>&1 &
}
remote_main "$@"
LAUNCH
}

launched=1
# Switching starts a fresh observation budget, independent of upload time.
transport_deadline=$((SECONDS + deployment_wait_seconds))
printf '远端独立执行；断网后可继续等待：./build.sh deploy --wait %s\n' "$router"
if ! launch_remote; then
  printf '%s\n' '启动回包丢失，正在重连确认原任务；不会重新上传或发起另一部署' >&2
fi
result=0
wait_for_result "$sha" 1 "$work_inode" "$transport_deadline" || result=$?
exit "$result"
