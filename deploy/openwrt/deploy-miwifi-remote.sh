#!/bin/sh
# Nikki/OpenWrt transaction worker. The launch survives loss of the SSH client.
# Configuration, UCI, firewall and routing state remain owned by Nikki.
set -eu
umask 077
trap '' HUP
work=/tmp/mihomo-rust-deploy
service=/etc/init.d/nikki
link=/usr/libexec/mihomo
run_dir=/etc/nikki/run
phase=validate
activated=0
committed=0
new_owned=0
temp_owned=0
next_owned=0
old_target=''
old_binary=''
new_binary=''
temporary=''
next=''
restart_pid=''
restart_group=''
recovery_failed=0
finishing=0
restart_config=''
restart_config_owned=0
restart_source=''
restart_source_sha=''

[ "$#" -eq 3 ] || exit 1
sha=$1
old_sha=$2
lock_inode=$3
case "$lock_inode" in ''|*[!0-9]*|0) exit 1 ;; esac
for value in "$sha" "$old_sha"; do
  [ "${#value}" -eq 64 ] || exit 1
  case "$value" in *[!0-9a-f]*) exit 1 ;; esac
done
[ "$(id -u)" = 0 ] && [ "$(uname -m)" = aarch64 ] || exit 1
[ -d "$work" ] && [ ! -L "$work" ] || exit 1
[ -d "$work/lock" ] && [ ! -L "$work/lock" ] || exit 1
metadata="$(LC_ALL=C ls -nd "$work")"
[ "$(printf '%s\n' "$metadata" | awk '{print $3 ":" $1}')" = '0:drwx------' ]
[ -f "$work/status" ] && [ ! -L "$work/status" ] || exit 1
[ "$(wc -c <"$work/status")" -le 160 ]
[ "$(wc -l <"$work/status")" -eq 1 ]
[ "$(cat "$work/status")" = "preparing upload $sha $lock_inode" ]
digest() { sha256sum "$1" | awk '{print $1}'; }
record() {
  printf '%s %s %s %s\n' "$1" "$2" "$sha" "$lock_inode" >"$work/status.next" &&
    mv -f "$work/status.next" "$work/status" || return 1
  printf 'state=%s phase=%s\n' "$1" "$2"
}
set_phase() { phase=$1; record running "$phase"; }

# Keep the init script in an owned session until its result is collected.
# procd starts the core in its own session; never signal a core PID by name.
load_restart_group() {
  [ -f "$work/restart.pid" ] && [ ! -L "$work/restart.pid" ] || return 1
  [ "$(wc -c <"$work/restart.pid")" -le 24 ] || return 1
  IFS= read -r restart_candidate <"$work/restart.pid" || return 1
  case "$restart_candidate" in ''|*[!0-9]*) return 1 ;; esac
  [ "$restart_candidate" = "$restart_pid" ] || return 1
  IFS= read -r restart_stat <"/proc/$restart_candidate/stat" || return 1
  restart_fields=${restart_stat##*) }
  set -- $restart_fields
  [ "$#" -ge 4 ] && [ "$3" = "$restart_candidate" ] &&
    [ "$4" = "$restart_candidate" ] || return 1
  restart_group=$restart_candidate
}
restart_group_alive() {
  # Ignore zombies: they cannot run another restart, and only their parent
  # can reap them. Check both group and session before treating a task as ours.
  for restart_stat_path in /proc/[0-9]*/stat; do
    IFS= read -r restart_stat 2>/dev/null <"$restart_stat_path" || continue
    restart_fields=${restart_stat##*) }
    set -- $restart_fields
    [ "$#" -ge 4 ] || continue
    if [ "$3" = "$restart_group" ] && [ "$4" = "$restart_group" ]; then
      case "$1" in Z|X) ;; *) return 0 ;; esac
    fi
  done
  return 1
}
stop_restart() {
  [ -n "$restart_pid" ] || return 0
  restart_stop_attempt=0
  while [ -z "$restart_group" ] && [ "$restart_stop_attempt" -lt 5 ]; do
    load_restart_group && break
    restart_stop_attempt=$((restart_stop_attempt + 1))
    kill -0 "$restart_pid" 2>/dev/null || break
    sleep 1
  done
  if [ -z "$restart_group" ]; then
    # No service command runs before the supervisor publishes its identity.
    # Without a verified session, do not risk signalling the worker's group.
    kill -KILL "$restart_pid" 2>/dev/null || true
    restart_stop_attempt=0
    while kill -0 "$restart_pid" 2>/dev/null && [ "$restart_stop_attempt" -lt 5 ]; do
      restart_stop_attempt=$((restart_stop_attempt + 1))
      sleep 1
    done
    kill -0 "$restart_pid" 2>/dev/null && return 1
    wait "$restart_pid" 2>/dev/null || true
    restart_pid=''
    return 1
  fi
  if restart_group_alive; then
    kill -TERM -- "-$restart_group" 2>/dev/null || true
    restart_stop_attempt=0
    while restart_group_alive && [ "$restart_stop_attempt" -lt 5 ]; do
      restart_stop_attempt=$((restart_stop_attempt + 1))
      sleep 1
    done
    if restart_group_alive; then
      kill -KILL -- "-$restart_group" 2>/dev/null || true
      restart_stop_attempt=0
      while restart_group_alive && [ "$restart_stop_attempt" -lt 5 ]; do
        restart_stop_attempt=$((restart_stop_attempt + 1))
        sleep 1
      done
    fi
    restart_group_alive && return 1
  fi
  wait "$restart_pid" 2>/dev/null || true
  restart_pid=''
  restart_group=''
}
restore_restart_trap() {
  if [ "$finishing" -eq 1 ]; then
    trap '' INT TERM
  else
    trap 'exit 1' INT TERM
  fi
}

# Nikki normally stops the core before downloading a remote-preferred
# subscription. That download can itself need the stopped proxy. Give only
# this restart a private UCI view that selects the existing local cache.
prepare_restart_config() {
  restart_config="$work/restart-config"
  [ ! -e "$restart_config" ] && [ ! -L "$restart_config" ] || return 1
  mkdir -m 700 "$restart_config" || return 1
  restart_config_owned=1
  mkdir -m 700 "$restart_config/delta" || return 1
  # Init helpers (including cron) must still be able to read other packages.
  for config_file in /etc/config/*; do
    [ -f "$config_file" ] || continue
    [ "${config_file##*/}" != nikki ] || continue
    ln -s "$config_file" "$restart_config/${config_file##*/}" || return 1
  done
  # Export includes pending changes. Never print configuration or UCI errors.
  uci -q export nikki >"$restart_config/delta/export" 2>/dev/null || return 1
  uci -q -c "$restart_config" -t "$restart_config/delta" import nikki \
    <"$restart_config/delta/export" >/dev/null 2>&1 || return 1
  restart_profile=$(uci -q -c "$restart_config" -t "$restart_config/delta" get nikki.config.profile 2>/dev/null) || return 1
  case "$restart_profile" in
    subscription:*)
      subscription_id=${restart_profile#subscription:}
      case "$subscription_id" in ''|*[!A-Za-z0-9_]*) return 1 ;; esac
      restart_source="/etc/nikki/subscriptions/$subscription_id.yaml"
      uci -q -c "$restart_config" -t "$restart_config/delta" \
        set "nikki.$subscription_id.prefer=local" >/dev/null 2>&1 || return 1
      ;;
    file:*) restart_source="/etc/nikki/profiles/${restart_profile#file:}" ;;
    *) return 1 ;;
  esac
  [ -f "$restart_source" ] && [ -s "$restart_source" ] && [ -r "$restart_source" ] || return 1
  restart_source_sha=$(digest "$restart_source") || return 1
  uci -q -c "$restart_config" -t "$restart_config/delta" commit nikki >/dev/null 2>&1 || return 1
  # Match the init script's default delta lookup too. Pending changes must
  # neither re-enable downloads nor apply lists/anonymous sections twice.
  uci -q -c "$restart_config" -t "$restart_config/delta" export nikki \
    >"$restart_config/delta/expected" 2>/dev/null || return 1
  uci -q -c "$restart_config" export nikki \
    >"$restart_config/delta/actual" 2>/dev/null || return 1
  [ "$(digest "$restart_config/delta/expected")" = "$(digest "$restart_config/delta/actual")" ] || return 1
  rm -f "$restart_config/delta/export" "$restart_config/delta/expected" "$restart_config/delta/actual"
}

check_restart_source() {
  [ -n "$restart_config" ] && [ -f "$restart_source" ] &&
    [ -s "$restart_source" ] && [ -r "$restart_source" ] &&
    [ "$(digest "$restart_source")" = "$restart_source_sha" ]
}

restart_service() {
  [ -z "$restart_pid" ] || return 1
  check_restart_source || return 1
  rm -f "$work/restart.pid" "$work/restart.result" "$work/restart.result.next"
  restart_interrupted=0
  # Defer TERM across launch/PID capture so cleanup always knows its child.
  trap 'restart_interrupted=1' INT TERM
  setsid /bin/sh -c '
    printf "%s\n" "$$" >"$2/restart.pid" || exit 1
    UCI_CONFIG_DIR="$3" "$1" restart </dev/null >/dev/null 2>&1 &
    restart_child=$!
    wait "$restart_child"
    restart_code=$?
    printf "%s\n" "$restart_code" >"$2/restart.result.next" &&
      mv -f "$2/restart.result.next" "$2/restart.result" || exit 1
    while :; do sleep 1; done
  ' sh "$service" "$work" "$restart_config" </dev/null >/dev/null 2>&1 &
  restart_pid=$!
  if [ "$restart_interrupted" -eq 1 ]; then
    stop_restart || recovery_failed=1
    restore_restart_trap
    return 1
  fi
  restart_attempt=0
  while [ "$restart_attempt" -lt 120 ]; do
    [ "$restart_interrupted" -eq 0 ] || break
    [ -n "$restart_group" ] || load_restart_group || true
    if [ -n "$restart_group" ] && [ -f "$work/restart.result" ] &&
        [ ! -L "$work/restart.result" ] &&
        [ "$(wc -c <"$work/restart.result")" -le 4 ]; then
      IFS= read -r restart_status <"$work/restart.result" || restart_status=invalid
      case "$restart_status" in ''|*[!0-9]*) restart_status=1 ;; esac
      [ "$restart_status" -le 255 ] || restart_status=1
      if ! stop_restart; then
        recovery_failed=1
        restore_restart_trap
        return 1
      fi
      restore_restart_trap
      return "$restart_status"
    fi
    kill -0 "$restart_pid" 2>/dev/null || break
    restart_attempt=$((restart_attempt + 1))
    sleep 1
  done
  printf 'restart=timeout-or-supervisor-failure phase=%s\n' "$phase" >&2
  stop_restart || recovery_failed=1
  restore_restart_trap
  return 1
}

# Read the same UCI view used for this transaction's restart.
health_uci() {
  if [ -n "$restart_config" ]; then
    uci -q -c "$restart_config" get "nikki.$1" 2>/dev/null
  else
    uci -q get "nikki.$1" 2>/dev/null
  fi
}
health_enabled() {
  case "$(health_uci "$1" || true)" in
    1|on|true|yes|enabled) return 0 ;;
    *) return 1 ;;
  esac
}
firewall_chain_ready() {
  nft list chain inet nikki "$1" 2>/dev/null |
    grep -Eq "type $2 hook $3[[:space:]]"
}
policy_route_ready() (
  family=$1
  mode=$2
  device=$3
  table=$(health_uci "routing.${mode}_route_table" || true)
  preference=$(health_uci "routing.${mode}_rule_pref" || true)
  if [ "$mode" = tproxy ]; then
    table=${table:-80}
    preference=${preference:-1024}
  else
    table=${table:-81}
    preference=${preference:-1025}
  fi
  # Let ip resolve table names; match the configured priority and a mark rule.
  ip "-$family" rule show table "$table" 2>/dev/null |
    awk -v pref="$preference:" '$1 == pref && / fwmark / { found = 1 } END { exit !found }' || return 1
  ip "-$family" route show table "$table" 2>/dev/null |
    awk -v mode="$mode" -v device="$device" '
      (mode == "tproxy" && $1 == "local" && $2 == "default") ||
      (mode == "tun" && $1 == "default") {
        for (i = 1; i < NF; i++) if ($i == "dev" && $(i + 1) == device) found = 1
      }
      END { exit !found }
    '
)

# Nikki can return success after failing to install its routes/firewall.
# Verify transparent takeover too, without depending on WAN or real nodes.
network_ready() {
  health_enabled proxy.enabled || return 0
  if health_enabled config.core_only; then return 0; fi
  health_error=firewall-unready
  nft list table inet nikki >/dev/null 2>&1 || return 1
  if health_enabled proxy.router_proxy; then
    firewall_chain_ready nat_output nat output &&
      firewall_chain_ready mangle_output route output &&
      firewall_chain_ready mangle_prerouting_router filter prerouting || return 1
  fi
  if health_enabled proxy.lan_proxy; then
    firewall_chain_ready dstnat nat prerouting &&
      firewall_chain_ready mangle_prerouting_lan filter prerouting || return 1
  fi
  tcp_mode=$(health_uci proxy.tcp_mode || true)
  udp_mode=$(health_uci proxy.udp_mode || true)
  tun_device=''
  if [ "$tcp_mode" = tun ] || [ "$udp_mode" = tun ]; then
    health_error=tun-unready
    tun_listener=$(health_uci core.tun_listener_name || true)
    tun_device=$(DEPLOY_TUN_LISTENER="$tun_listener" yq -r \
      '(.tun | select(.enable == true) | .device) // ([.listeners[] | select(.type == "tun" and .name == strenv(DEPLOY_TUN_LISTENER)) | .device][0]) // ""' \
      "$run_dir/config.yaml" 2>/dev/null) || return 1
    [ -n "$tun_device" ] || return 1
    ip -j link show dev "$tun_device" 2>/dev/null |
      jsonfilter -q -e "@[@.flags[@='UP']]" >/dev/null 2>&1 || return 1
  fi
  health_error=policy-route-unready
  for family in 4 6; do
    health_enabled "proxy.ipv${family}_proxy" || continue
    if [ "$tcp_mode" = tproxy ] || [ "$udp_mode" = tproxy ]; then
      policy_route_ready "$family" tproxy lo || return 1
    fi
    if [ "$tcp_mode" = tun ] || [ "$udp_mode" = tun ]; then
      policy_route_ready "$family" tun "$tun_device" || return 1
    fi
  done
}

# Lifecycle checks use only loopback and local network state. They do not
# claim working WAN routes or successful upstream proxy authentication.
healthy() {
  health_error=core-or-listener-unready
  expected=$1
  "$service" running >/dev/null 2>&1 || return 1
  pid="$(pidof mihomo 2>/dev/null | awk '{print $1}')"
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  [ "$(readlink -f "$link")" = "$expected" ] &&
    [ "$(readlink -f "/proc/$pid/exe")" = "$expected" ] || return 1
  code="$(curl -sS --noproxy '*' --connect-timeout 1 --max-time 2 \
    -o /dev/null -w '%{http_code}' http://127.0.0.1:9090/version 2>/dev/null)" || return 1
  case "$code" in 200|401) ;; *) return 1 ;; esac
  netstat -lnt 2>/dev/null | grep -Eq '[:.]7890[[:space:]]' || return 1
  network_ready
}
wait_healthy() {
  stable=0
  attempt=0
  while [ "$attempt" -lt 60 ]; do
    attempt=$((attempt + 1))
    if healthy "$1"; then stable=$((stable + 1)); else stable=0; fi
    [ "$stable" -lt 3 ] || return 0
    sleep 1
  done
  printf 'health=%s phase=%s\n' "$health_error" "$phase" >&2
  return 1
}

# Only this transaction's new file may be removed on failure, and only after
# the exact old target is active again. Existing files are never adopted.
remove_failed_binary() {
  [ "$new_owned" -eq 1 ] && [ -f "$new_binary" ] && [ ! -L "$new_binary" ] &&
    [ "$(digest "$new_binary")" = "$sha" ] &&
    [ "$(readlink -f "$link")" = "$old_binary" ] || return 0
  rm -f "$new_binary" || printf 'cleanup=retained\n'
}
rollback() {
  phase=rollback
  # A broken status store must not prevent recovery of the active service.
  record running "$phase" || printf 'deployment status update failed during rollback; attempting recovery\n' >&2
  if [ -x "$old_binary" ] && [ "$(digest "$old_binary")" = "$old_sha" ]; then
    :
  elif [ -f "$work/rollback.bin" ] && [ "$(digest "$work/rollback.bin")" = "$old_sha" ]; then
    # Concurrent cleanup may have removed the installed old binary; the staged
    # tmpfs copy restores it so the exact previous state comes back.
    cp "$work/rollback.bin" "$old_binary"
    chmod 0755 "$old_binary"
    [ "$(digest "$old_binary")" = "$old_sha" ] || return 1
  else
    return 1
  fi
  [ "$next_owned" -eq 0 ] || rm -f "$next" || return 1
  ln -s "$old_target" "$next" && mv -f "$next" "$link" || return 1
  restart_service || return 1
  wait_healthy "$old_binary" || return 1
  remove_failed_binary
}
finish() {
  result=$?
  finishing=1
  trap - 0
  trap '' INT TERM
  set +e
  stop_restart || recovery_failed=1
  if [ "$recovery_failed" -eq 1 ]; then
    record rollback-failed rollback
    result=1
  elif [ "$activated" -eq 1 ] && [ "$committed" -eq 0 ]; then
    if [ "$recovery_failed" -eq 0 ] && rollback; then
      record rolled-back rollback
    else
      recovery_failed=1
      record rollback-failed rollback
    fi
    result=1
  elif [ "$committed" -eq 1 ]; then
    record success done || result=1
  else
    record failed "$phase"
    [ -z "$old_binary" ] || remove_failed_binary
    result=1
  fi
  rm -f "$work/artifact" "$work/version" "$work/status.next"
  if [ "$recovery_failed" -eq 0 ]; then
    rm -f "$work/rollback.bin" "$work/restart.pid" "$work/restart.result" "$work/restart.result.next"
    [ "$restart_config_owned" -eq 0 ] || rm -rf "$restart_config"
  else
    printf 'recovery=retained phase=%s\n' "$phase" >&2
  fi
  [ "$temp_owned" -eq 0 ] || rm -f "$temporary"
  [ "$next_owned" -eq 0 ] || rm -f "$next"
  rm -f "$work/lock/request"
  rmdir "$work/running" "$work/lock" 2>/dev/null || true
  exit "$result"
}
[ "$(ls -id "$work/lock" | awk '{print $1}')" = "$lock_inode" ] || exit 1
mkdir "$work/running" 2>/dev/null || exit 1
# Admission can race the end of an older transaction. Claiming a marker is
# insufficient until both the lock generation and initial status still match.
if [ "$(ls -id "$work/lock" | awk '{print $1}')" != "$lock_inode" ] ||
    [ "$(cat "$work/status")" != "preparing upload $sha $lock_inode" ]; then
  rmdir "$work/running" 2>/dev/null || true
  exit 1
fi
trap finish 0
trap 'exit 1' INT TERM
printf '%s\n' "$$" >"$work/job.pid"

set_phase validate
for dependency in setsid sha256sum awk head readlink cp chmod ln mv pidof curl netstat uci ip nft yq jsonfilter wc df grep sleep; do
  command -v "$dependency" >/dev/null
done
[ -x "$service" ] && [ -L "$link" ] && [ -f "$link" ] && [ -x "$link" ] || exit 1
[ -f "$work/artifact" ] && [ ! -L "$work/artifact" ] || exit 1
[ ! -e "$work/rollback.bin" ] && [ ! -L "$work/rollback.bin" ] || exit 1
[ "$(digest "$work/artifact")" = "$sha" ]
chmod 0755 "$work/artifact"
# Bound version output without piping service or child output into head.
(ulimit -f 4; exec "$work/artifact" -v) >"$work/version" 2>/dev/null
case "$(head -c 128 "$work/version")" in 'Mihomo Rust '*) ;; *) exit 1 ;; esac
old_target="$(readlink "$link")"
old_binary="$(readlink -f "$link")"
[ "$(digest "$old_binary")" = "$old_sha" ]
release_id="$(printf '%.12s' "$sha")"
new_binary="/usr/libexec/mihomo-rust-$release_id"
next="$link.next.$$"
temporary="$new_binary.tmp.$$"

set_phase config-check
# Test mode is pure in the Rust CLI. A rejected configuration must leave the
# installed binary and running service untouched; do not echo private inputs.
(ulimit -f 4; exec "$work/artifact" -d "$run_dir" -t) >/dev/null 2>&1

# Identical healthy binaries require no switch or service restart. An unhealthy
# instance gets one recovery restart; repeated health failures remain failures.
if [ "$old_sha" = "$sha" ]; then
  set_phase health
  if ! healthy "$old_binary"; then
    set_phase prepare-restart
    prepare_restart_config
    set_phase restart
    restart_service
    set_phase health
  fi
  wait_healthy "$old_binary"
  committed=1
  exit 0
fi

set_phase prepare-restart
if ! prepare_restart_config; then
  printf 'restart preparation failed; a readable cached profile and an offline UCI view are required; service unchanged\n' >&2
  exit 1
fi

set_phase install
size="$(wc -c <"$work/artifact")"
available="$(df -k /overlay | awk 'NR == 2 {print $4}')"
case "$available" in ''|*[!0-9]*) exit 1 ;; esac
[ "$available" -ge "$(((size + 1023) / 1024 + 2048))" ]
if [ -e "$new_binary" ] || [ -L "$new_binary" ]; then
  [ -f "$new_binary" ] && [ ! -L "$new_binary" ] &&
    [ "$(digest "$new_binary")" = "$sha" ] || exit 1
else
  [ ! -e "$temporary" ] && [ ! -L "$temporary" ] || exit 1
  temp_owned=1
  cp "$work/artifact" "$temporary"
  chmod 0755 "$temporary"
  [ "$(digest "$temporary")" = "$sha" ]
  mv -f "$temporary" "$new_binary"
  new_owned=1
fi
[ "$(readlink "$link")" = "$old_target" ] && [ "$(digest "$old_binary")" = "$old_sha" ] || exit 1
# Stage a rollback base in tmpfs before the link switch: rollback must survive
# concurrent cleanup of /usr/libexec, which was observed on the device.
old_size="$(wc -c <"$old_binary")"
case "$old_size" in ''|*[!0-9]*) exit 1 ;; esac
tmp_available="$(df -k /tmp | awk 'NR == 2 {print $4}')"
case "$tmp_available" in ''|*[!0-9]*) exit 1 ;; esac
[ "$tmp_available" -ge "$(((old_size + 1023) / 1024 + 1024))" ] || exit 1
cp "$old_binary" "$work/rollback.bin"
chmod 0755 "$work/rollback.bin"
[ "$(digest "$work/rollback.bin")" = "$old_sha" ] || exit 1
[ ! -e "$next" ] && [ ! -L "$next" ] || exit 1
ln -s "mihomo-rust-$release_id" "$next"
next_owned=1
check_restart_source
# Set before the atomic move: TERM between the move and the next statement
# must still restore the old target and service.
activated=1
mv -f "$next" "$link"
set_phase restart
restart_service
set_phase health
wait_healthy "$new_binary"
committed=1

# Keep every previously installed binary for manual rollback.
exit 0
