#!/usr/bin/env python3
"""Synthetic Linux TUN acceptance in one disposable network namespace.

Requires a privileged Linux target and /dev/net/tun. Unprivileged facility tests
do not prove kernel TUN operation. All route/address changes occur behind the
shared namespace identity guard. No production rules, interfaces, Nikki files,
subscriptions or proxy nodes are used. Functional probes are never retried.
"""
from __future__ import annotations

from collections import Counter
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
import uuid


_SPEC = importlib.util.spec_from_file_location("tun_shared_tproxy_interop", Path(__file__).with_name("tproxy_interop.py"))
shared = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = shared
_SPEC.loader.exec_module(shared)
InteropError, require, emit = shared.InteropError, shared.require, shared.emit
TUN_DEVICE = "mh-tun-test0"
PEER4, PEER6 = "198.18.0.2", "fdfe:dcba:9876::2"
WILDCARD4, WILDCARD6 = "192.0.2.53", "2001:db8:53::53"
PAYLOAD_LIMIT = 70001
UNKNOWN = b"unknown-fake-never-origin"
HELD, RELEASE = b"delayed-first-alias", b"release-second-alias"
TARGET_TIMEOUT_CODES = {124, 137, 143}  # Fixture timer expiration and signal exits.


def dns_address(family, lane):
    require(family in {"ipv4", "ipv6"} and lane in {"peer", "wildcard"}, "invalid DNS fixture lane")
    address = (PEER4 if lane == "peer" else WILDCARD4) if family == "ipv4" else (PEER6 if lane == "peer" else WILDCARD6)
    return f"{address}:53" if family == "ipv4" else f"[{address}]:53"


def candidate_config(lane, dns_lane, mtu=9000):
    require(lane in {"direct", "proxy"} and dns_lane in {"peer", "wildcard"}, "invalid TUN fixture lane")
    require(type(mtu) is int and mtu in {1280, 9000}, "invalid TUN fixture MTU")
    config = json.loads(shared.candidate_config(lane))
    del config["tproxy-port"]
    config["dns"]["listen"] = ""
    config["tun"] = {
        "enable": True, "stack": "mixed", "device": TUN_DEVICE, "mtu": mtu,
        "auto-route": False, "auto-redirect": False, "auto-detect-interface": False,
        "strict-route": False, "gso": False, "disable-icmp-forwarding": True,
        "dns-hijack": [] if dns_lane == "peer" else ["any:53"],
    }
    config["rules"][-1:-1] = ["SRC-IP-CIDR,198.18.0.1/32,TEST",
                              "SRC-IP-CIDR,fdfe:dcba:9876::1/128,TEST"]
    return json.dumps(config, indent=2)


def conflict_config(lane, dns_lane, mtu, label):
    require(label in {"go", "rust"}, "invalid concurrent fixture candidate")
    config = json.loads(candidate_config(lane, dns_lane, mtu))
    if label == "rust":
        # Avoid the running owner's addresses so this reaches TUNSETIFF and
        # exercises IFF_TUN_EXCL instead of failing the address precheck.
        config["dns"]["fake-ip-range"] = "203.0.113.1/24"
        config["ipv6"] = False
    return json.dumps(config, indent=2)


def base_commands():
    commands = [["ip", "link", "set", "lo", "up"],
                ["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"],
                ["sysctl", "-w", "net.ipv4.conf.default.rp_filter=0"],
                ["sysctl", "-w", "net.ipv4.conf.lo.rp_filter=0"]]
    for family, bits, client, relay, origin in [
            ("-4", "32", shared.CLIENT4, shared.RELAY_ORIGIN4, shared.ORIGIN4),
            ("-6", "128", shared.CLIENT6, shared.RELAY_ORIGIN6, shared.ORIGIN6)]:
        for address in [client, relay, origin]:
            command = ["ip", family, "addr", "add", address + "/" + bits, "dev", "lo"]
            commands.append(command + (["nodad"] if family == "-6" else []))
        commands += [
            ["ip", family, "rule", "del", "priority", "0", "lookup", "local"],
            ["ip", family, "rule", "add", "priority", "100", "lookup", "local"],
            ["ip", family, "rule", "add", "priority", "20", "uidrange", "61111-61111", "lookup", shared.CLIENT_TABLE],
            ["ip", family, "rule", "add", "priority", "21", "uidrange", "61112-61112", "lookup", shared.BACKEND_TABLE],
            ["ip", family, "rule", "add", "priority", "22", "uidrange", "0-0", "lookup", shared.ROOT_TABLE],
            ["ip", family, "route", "add", "local", origin + "/" + bits, "dev", "lo", "src", relay, "table", shared.ROOT_TABLE],
            ["ip", family, "route", "add", "local", origin + "/" + bits, "dev", "lo", "src", origin, "table", shared.BACKEND_TABLE],
            ["ip", family, "route", "add", "local", relay + "/" + bits, "dev", "lo", "src", origin, "table", shared.BACKEND_TABLE],
        ]
    return commands


def tun_route_commands():
    commands = []
    for family, prefixes, source in [
            ("-4", [shared.ORIGIN4 + "/32", "198.18.0.0/16", WILDCARD4 + "/32"], shared.CLIENT4),
            ("-6", [shared.ORIGIN6 + "/128", "fdfe:dcba:9876::/126", WILDCARD6 + "/128"], shared.CLIENT6)]:
        for prefix in prefixes:
            commands.append(["ip", family, "route", "add", prefix, "dev", TUN_DEVICE,
                             "src", source, "table", shared.CLIENT_TABLE])
    return commands


def matrix(boundary_only=False):
    if boundary_only:
        return [shared.Case(family, "tcp-bulk") for family in ["ipv4", "ipv6"]]
    return shared.matrix() + [shared.Case(family, name) for family in ["ipv4", "ipv6"] for name in ["dns-udp", "dns-tcp"]]


def category(label, name):
    if name in {"udp-empty", "fake-alias"}:
        return "go-baseline-observation" if label == "go" else "rust-policy"
    return "common-strict"


def client_arguments(probe, case, label, dns_lane):
    arguments = shared.client_arguments(probe, case, candidate=label)
    arguments[arguments.index("--dns-server") + 1] = dns_address(case.family, dns_lane)
    return arguments


def parse_result(output, returncode, case, label):
    if label == "go" and case.name == "udp-empty" and returncode == 1:
        require(len(output.encode()) <= shared.MAX_EVIDENCE_BYTES, "probe evidence exceeds its bound")
        try:
            record = json.loads(output)
        except ValueError as error:
            raise InteropError("invalid Go empty-datagram observation") from error
        require(record == {"status": "failed", "reason": "client UDP reply missing"},
                "unexpected Go empty-datagram failure")
        return {"status": "observed", "case": case.name, "family": case.family,
                "reason": "client UDP reply missing", "packets_sent": 1}
    record = shared.parse_evidence(output, case.name, case.family,
                                   observe_alias=label == "go" and case.name == "fake-alias")
    require(returncode == 0, "functional probe returned nonzero exit status")
    counts = {
        "tcp-bulk": (PAYLOAD_LIMIT, 1), "tcp-server-first": (1, 1), "tcp-half-close": (1024, 1),
        "udp-empty": (0, 1), "udp-large": (8192, 1), "udp-repeat": (16, 3),
        "udp-two-targets": (20, 2), "udp-two-clients": (20, 2), "fake-tcp": (PAYLOAD_LIMIT, 1),
        "unknown-fake-tcp": (0, 1), "unknown-fake-udp": (len(UNKNOWN), 1),
    }
    require(type(record.get("packets")) is int, "probe packet count is not an integer")
    if case.name in counts:
        size, packets = counts[case.name]
        require(type(record.get("bytes")) is int and record["bytes"] == size and record["packets"] == packets,
                "functional probe byte or packet count mismatch")
    elif case.name == "fake-alias":
        require(record["packets"] == 2, "alias packet count mismatch")
    else:
        require(case.name in {"dns-udp", "dns-tcp"} and record["packets"] == 1
                and type(record.get("bytes")) is int and 12 <= record["bytes"] <= 4096,
                "DNS probe evidence mismatch")
    return record


def payload_hash(payload):
    value = 0xcbf29ce484222325
    for byte in payload:
        value = ((value ^ byte) * 0x100000001b3) & ((1 << 64) - 1)
    return f"{value:016x}"


def expected_origin(case):
    name = case.name
    if name in {"tcp-bulk", "tcp-server-first", "tcp-half-close", "fake-tcp"}:
        size = {"tcp-bulk": PAYLOAD_LIMIT, "tcp-server-first": 1, "tcp-half-close": 1024, "fake-tcp": PAYLOAD_LIMIT}[name]
        payloads, event = [bytes(index % 251 for index in range(size))], "tcp"
    else:
        payloads, event = {
            "udp-empty": [b""], "udp-large": [b"W" * 8192],
            "udp-repeat": [b"first", b"second", b"third"],
            "udp-two-targets": [b"target-one", b"target-two"],
            "udp-two-clients": [b"client-one", b"client-two"],
            "fake-alias": [HELD, RELEASE],
        }.get(name, []), "udp"
    return [(event, len(payload), payload_hash(payload)) for payload in payloads]


def check_origin_case(records, case, lane, *, observed_empty):
    source = (shared.RELAY_ORIGIN4 if lane == "direct" else shared.ORIGIN4) if case.family == "ipv4" else (shared.RELAY_ORIGIN6 if lane == "direct" else shared.ORIGIN6)
    for record in records:
        require(isinstance(record, dict) and not record.get("unknown", False)
                and record.get("status") != "failed", "unexpected origin traffic or worker failure")
    traffic = [record for record in records if record.get("event") in {"tcp", "udp"}]
    for record in traffic:
        require(record.get("source") == source
                and type(record.get("source_port")) is int and 1 <= record["source_port"] <= 65535
                and type(record.get("bytes")) is int and type(record.get("hash")) is str,
                "origin source or payload metadata mismatch")
    actual = Counter((record["event"], record["bytes"], record["hash"]) for record in traffic)
    expected = Counter(expected_origin(case))
    if observed_empty:
        require(case.name == "udp-empty" and (not actual or actual == expected),
                "Go empty-datagram observation had unexpected origin traffic")
    else:
        require(actual == expected, "origin exact request count, byte length or payload hash mismatch")
    if case.name == "udp-two-clients":
        require(len({record["source_port"] for record in traffic}) == 2,
                "two client flows shared one origin source tuple")


def parse_tun_snapshot(output):
    try:
        interfaces = json.loads(output)
    except ValueError as error:
        raise InteropError("invalid TUN interface evidence") from error
    require(isinstance(interfaces, list), "invalid interface list")
    found = [record for record in interfaces if isinstance(record, dict) and record.get("ifname") == TUN_DEVICE]
    require(len(found) <= 1, "duplicate TUN interface evidence")
    if not found:
        return None
    record = found[0]
    require(type(record.get("ifindex")) is int and record["ifindex"] > 0
            and type(record.get("mtu")) is int, "invalid TUN index or MTU")
    addresses = record.get("addr_info", [])
    require(isinstance(addresses, list) and all(isinstance(address, dict) for address in addresses),
            "invalid TUN address list")
    flags = record.get("flags", [])
    require(isinstance(flags, list) and all(isinstance(flag, str) for flag in flags), "invalid TUN interface flags")
    return {"ifindex": record["ifindex"], "mtu": record["mtu"],
            "up": "UP" in flags,
            "addresses": sorted((address.get("family"), address.get("local"), address.get("prefixlen")) for address in addresses)}


def tun_snapshot(namespace):
    return parse_tun_snapshot(namespace.run(["ip", "-j", "addr", "show"]).stdout)


def tun_counters(namespace):
    output = json.loads(namespace.run(["ip", "-j", "-s", "link", "show", "dev", TUN_DEVICE]).stdout)
    require(isinstance(output, list) and len(output) == 1, "missing TUN link counters")
    stats = output[0].get("stats64", output[0].get("stats", {}))
    counters = {}
    for direction in ["rx", "tx"]:
        for key in ["bytes", "packets"]:
            value = stats.get(direction, {}).get(key)
            require(type(value) is int and 0 <= value < 2**64, "invalid TUN link counter")
            counters[f"{direction}_{key}"] = value
    return counters


def canonical_network(output):
    def clean(value):
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items() if key not in {"expires", "cache", "age"}}
        if isinstance(value, list):
            return sorted((clean(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
        return value
    return json.dumps(clean(json.loads(output)), sort_keys=True, separators=(",", ":"))


def host_network_snapshot(device):
    # These records are retained only in memory; stdout contains a digest.
    return [canonical_network(device.run(shlex.join(["ip", "-j", family, kind, "show"]
                                                   + (["table", "all"] if kind == "route" else []))).stdout)
            for family in ["-4", "-6"] for kind in ["route", "rule"]]


def process_start_time(output):
    try:
        fields = output.rsplit(") ", 1)[1].split()
        value = fields[19]
    except (IndexError, AttributeError) as error:
        raise InteropError("invalid fixture process start-time evidence") from error
    require(bool(re.fullmatch(r"[1-9][0-9]*", value)), "invalid fixture process start time")
    return value


def packet_arguments(binary, kind, family):
    require(kind in {"icmp", "udp-fragments"} and family in {"ipv4", "ipv6"}, "invalid raw packet case")
    arguments = [binary, kind, "--device", TUN_DEVICE,
                 "--source", "198.18.0.1" if family == "ipv4" else "fdfe:dcba:9876::1",
                 "--target", shared.ORIGIN4 if family == "ipv4" else shared.ORIGIN6,
                 "--timeout-ms", "5000"]
    if kind == "udp-fragments":
        arguments += ["--port", str(shared.UDP_PORT)]
    return arguments


def parse_packet_result(output, returncode, kind, label):
    require(len(output.encode()) <= shared.MAX_EVIDENCE_BYTES, "raw packet evidence exceeds its bound")
    try:
        record = json.loads(output)
    except ValueError as error:
        raise InteropError("invalid raw packet evidence") from error
    size = 64 if kind == "icmp" else 8192
    expected = {"event": kind + "-ok", "size": size,
                "hash": "fnv1a64:" + payload_hash(bytes((index * 17 + 3) % 251 for index in range(size)))}
    if label == "go" and returncode == 1 and record == {"event": "probe-failed", "size": 0, "hash": ""}:
        return {"status": "observed", "outcome": "probe-failed", **record}
    require(returncode == 0 and isinstance(record, dict) and type(record.get("size")) is int
            and record == expected, "raw packet size, source, checksum or payload hash validation failed")
    return {"status": "observed", "outcome": "passed", **record} if label == "go" else {"status": "passed", **record}


def check_packet_origin(records, kind, family, lane, *, observed_failure, candidate="rust"):
    case = shared.Case(family, "udp-large" if kind == "udp-fragments" else "dns-udp")
    if kind == "udp-fragments":
        expected = ("udp", 8192, payload_hash(bytes((index * 17 + 3) % 251 for index in range(8192))))
        expected_source = (shared.RELAY_ORIGIN4 if lane == "direct" else shared.ORIGIN4) if family == "ipv4" else (shared.RELAY_ORIGIN6 if lane == "direct" else shared.ORIGIN6)
        traffic = [record for record in records if record.get("event") in {"tcp", "udp"}]
        require((len(traffic) in {0, 1} if observed_failure else len(traffic) == 1), "raw fragment origin request count mismatch")
        # Pinned sing-tun 0.4.22 dispatches IPv6 only on the base NextHeader.
        # Fragment (44) falls through to raw kernel writeback, bypassing the
        # rule/outbound path. Device evidence first failed the source check:
        # exact 8192B echo arrived with the original TUN client as its source.
        # Keep this a negative Go observation, never a Rust or common PASS.
        bypass = (candidate == "go" and family == "ipv6" and not observed_failure
                  and len(traffic) == 1 and traffic[0].get("source") == "fdfe:dcba:9876::1")
        for record in traffic:
            require((record.get("source") == expected_source or bypass)
                    and type(record.get("source_port")) is int and 1 <= record["source_port"] <= 65535
                    and (record.get("event"), record.get("bytes"), record.get("hash")) == expected
                    and not record.get("unknown", False), "raw fragment origin source or payload mismatch")
        require(not any(record.get("status") == "failed" for record in records), "raw fragment origin worker failed")
        if bypass:
            return {"outcome": "routing-bypass", "expected_source": expected_source,
                    "actual_source": "fdfe:dcba:9876::1", "origin_packets": 1}
    else:
        check_origin_case(records, case, lane, observed_empty=False)


def run_packet_cases(namespace, device, binary, origin_logs, label, lane, dns_lane, processes, logs, stem):
    replies_verified = True
    for family in ["-4", "-6"]:
        namespace.run(["ip", family, "rule", "add", "priority", "18", "oif", TUN_DEVICE, "lookup", shared.CLIENT_TABLE])
    try:
        for family in ["ipv4", "ipv6"]:
            for kind in ["icmp", "udp-fragments"]:
                offsets = {key: len(read_records(device, path)) for key, path in origin_logs.items()}
                result = foreground(namespace, packet_arguments(binary, kind, family),
                                    f"{stem}-{family}-{kind}", processes, logs, timeout=15)
                evidence = parse_packet_result(result.stdout, result.returncode, kind, label)
                if kind == "udp-fragments" and evidence.get("outcome") == "probe-failed":
                    replies_verified = False
                for key, path in origin_logs.items():
                    records = read_records(device, path)[offsets[key]:]
                    if key == family:
                        observation = check_packet_origin(records, kind, family, lane,
                                                          observed_failure=evidence.get("outcome") == "probe-failed",
                                                          candidate=label)
                        if observation:
                            evidence.update(observation)
                            replies_verified = False
                    else:
                        require(not any(record.get("event") in {"tcp", "udp"} for record in records), "raw packet traffic crossed IP families")
                emit(candidate=label, lane=lane, dns_lane=dns_lane, family=family, case=kind,
                     category="go-baseline-observation" if label == "go" else "rust-policy", **evidence)
    finally:
        for family in ["-4", "-6"]:
            namespace.run(["ip", family, "rule", "del", "priority", "18", "oif", TUN_DEVICE, "lookup", shared.CLIENT_TABLE])
    return replies_verified


def directory_identity(device, directory):
    shared.validate_directory(directory)
    result = device.run("set -eu\ntest ! -L " + shlex.quote(directory) + "\nls -dni " + shlex.quote(directory)).stdout.split()
    require(len(result) >= 8 and result[0].isdecimal() and int(result[0]) > 0 and result[-1] == directory
            and len(result[1]) >= 10 and result[1][0] == "d" and result[1][5] != "w" and result[1][8] != "w"
            and result[3] == "0", "invalid private directory inode or ownership evidence")
    return int(result[0])


def process_identity_script(pid, binary, argv, child_inode, uid):
    require(0 < len(argv) <= 65536, "fixture argv exceeds its bound")
    credentials = ":"
    if uid is not None:
        credentials = f'''matched=0
while read -r field real effective saved filesystem rest; do
 case "$field" in Uid:|Gid:)
  test "$real:$effective:$saved:$filesystem" = '{uid}:{uid}:{uid}:{uid}'
  matched=$((matched + 1))
 ;; esac
done < status
test "$matched" = 2'''
    # Pin the proc directory: PID reuse cannot redirect later relative reads.
    # Keep argv last and raw; only a zero exit status accepts the final checks.
    return f'''set -efu
LC_ALL=C
export LC_ALL
cd -P /proc/{pid}
test "$(readlink /proc/self/ns/net)" = 'net:[{child_inode}]'
start_time() {{
 rest=${{1##*) }}
 test "$rest" != "$1"
 set -- $rest
 test "$#" -ge 20
 case "$1" in Z|X|x) return 1 ;; esac
 shift 19
 case "$1" in ''|*[!0-9]*|0) return 1 ;; esac
 printf '%s' "$1"
}}
identity() {{
 test "$(readlink exe)" = {shlex.quote(binary)}
 test "$(readlink ns/net)" = 'net:[{child_inode}]'
 {credentials}
}}
before=$(dd if=stat bs=4097 count=1 2>/dev/null)
test "${{#before}}" -le 4096
start=$(start_time "$before")
identity
printf '%s\\000' "$before"
dd if=cmdline bs={len(argv) + 1} count=1 2>/dev/null
identity
after=$(dd if=stat bs=4097 count=1 2>/dev/null)
test "${{#after}}" -le 4096
test "$(start_time "$after")" = "$start"
'''


class OwnedProcess(shared.RemoteProcess):
    def __init__(self, namespace, pid, binary, log, argv, *, uid=None):
        super().__init__(namespace, pid, binary, log, uid=uid)
        self.argv = ("\0".join(map(str, argv)) + "\0").encode()
        self.started = None
        self.spawned_at = time.monotonic()

    def alive(self):
        script = process_identity_script(self.pid, self.binary, self.argv, self.namespace.inode, self.uid)
        result = self.namespace.run(["sh", "-c", script], check=False, binary=True)
        if result.returncode or not isinstance(result.stdout, bytes) or len(result.stdout) > 4097 + len(self.argv):
            return False
        stat, delimiter, command = result.stdout.partition(b"\0")
        if not delimiter or command != self.argv or not stat.startswith(f"{self.pid} (".encode()):
            return False
        try:
            started = process_start_time(stat.decode())
        except (InteropError, UnicodeError):
            return False
        if self.started is None:
            self.started = started
        return started == self.started


def spawn(namespace, arguments, log, processes, *, role=None, expected_binary=None):
    actual = shared.uid_arguments(arguments[0] if role == "client" else str(Path(arguments[0]).parent / "probe"), role, arguments) if role else arguments
    spawned_at = time.monotonic()
    result = namespace.device.run(shared.spawn_script(namespace.name, namespace.parent, namespace.inode, actual, log))
    process = OwnedProcess(namespace, int(result.stdout.strip()), expected_binary or str(arguments[0]), log, arguments,
                           uid=shared.BACKEND_UID if role == "backend" else shared.CLIENT_UID if role == "client" else None)
    process.spawned_at = spawned_at
    processes.append(process)
    for _ in range(40):
        if process.alive():
            return process
        time.sleep(0.1)
    raise InteropError("fixture process did not retain its expected PID, start time, argv, namespace and UID")


def target_command_script(stdout, stderr, status):
    # Keep the supervisor alive briefly after completion so even a fast probe
    # can have its PID/exe/argv/start time captured. The target timeout bounds
    # the child independently of the controlling SSH connection.
    return f'''umask 077
child=
stop_command() {{
 if test -n "$child"; then
  kill -TERM "$child" 2>/dev/null || :
  wait "$child" 2>/dev/null || :
 fi
 exit 143
}}
trap stop_command TERM INT
"$@" >{shlex.quote(stdout)} 2>{shlex.quote(stderr)} &
child=$!
if wait "$child"; then result=0; else result=$?; fi
child=
printf '%s\\n' "$result" >{shlex.quote(status + '.tmp')}
mv {shlex.quote(status + '.tmp')} {shlex.quote(status)}
count=0
while test "$count" -lt 30; do
 sleep 1 &
 child=$!
 wait "$child" || :
 child=
 count=$((count + 1))
done
'''


def foreground(namespace, arguments, stem, processes, logs, *, timeout, role=None):
    require(1 <= timeout <= 30, "invalid target command deadline")
    timer = getattr(namespace, "_tun_timer", None)
    require(isinstance(timer, str) and Path(timer).name == "timer", "missing private fixture timer")
    shared.validate_directory(str(Path(timer).parent))
    shell = getattr(namespace, "_tun_command_shell", None)
    if shell is None:
        shell = namespace.run(["readlink", "-f", "/bin/sh"]).stdout.strip()
        require(shell.startswith("/") and len(shell) <= 4096 and "\n" not in shell and "\0" not in shell,
                "invalid target supervisor shell path")
        namespace._tun_command_shell = shell
    stdout, stderr, status, log = (stem + suffix for suffix in [".stdout", ".stderr", ".status", ".supervisor.log"])
    logs.extend([stdout, stderr, log])
    command = shared.uid_arguments(arguments[0], role, arguments) if role else arguments
    wrapper = ["/bin/sh", "-c", target_command_script(stdout, stderr, status), "tun-command-owner",
               timer, "-k", "2", str(timeout), *command]
    process = spawn(namespace, wrapper, log, processes, expected_binary=shell)
    deadline = time.monotonic() + timeout + 5
    while time.monotonic() < deadline:
        result = namespace.run(["/bin/sh", "-c", 'if test -f "$1"; then cat "$1"; else exit 3; fi',
                                "command-status", status], check=False, timeout=5)
        if result.returncode == 0:
            code = result.stdout.strip()
            require(bool(re.fullmatch(r"0|[1-9][0-9]{0,2}", code)) and int(code) <= 255,
                    "invalid target command exit-status evidence")
            output, errors = (namespace.device.read_log(path) for path in [stdout, stderr])
            require(len(output.encode()) <= shared.MAX_LOG_BYTES and len(errors.encode()) <= shared.MAX_LOG_BYTES,
                    "target command output exceeds its bound")
            process.stop()
            processes.remove(process)
            return subprocess.CompletedProcess(arguments, int(code), output, errors)
        require(result.returncode == 3 and process.alive(), "target command supervisor exited without status")
        time.sleep(0.1)
    # Retain the registered supervisor for run_candidate's identity-checked
    # cleanup, including when the overall device deadline interrupts this loop.
    raise InteropError("target command exceeded its bounded lifecycle")


def wait_namespace_empty(namespace):
    guard = shared.namespace_script(namespace.name, namespace.parent, namespace.inode, ["true"]).rsplit("\n", 1)[0]
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        output = namespace.device.run(guard + "\n" + shlex.join(["ip", "netns", "pids", namespace.name])).stdout.split()
        require(all(value.isdecimal() and int(value) > 1 for value in output), "invalid remaining namespace process evidence")
        if not output:
            return
        time.sleep(0.1)
    raise InteropError("owned namespace still contains processes after bounded target cleanup")


class LocalDevice(shared.Device):
    def __init__(self, timeout, evidence_dir):
        require(sys.platform == "linux" and os.geteuid() == 0, "--local-linux requires an explicit privileged Linux session")
        self.deadline = time.monotonic() + timeout
        self.evidence_dir, self.cleanup_ok = evidence_dir, True

    def run(self, script, *, check=True, timeout=30, binary=False):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "acceptance deadline exceeded")
        try:
            result = subprocess.run(["sh", "-s"], input=script.encode() if binary else script,
                                    text=not binary, capture_output=True,
                                    timeout=min(timeout, remaining), check=False)
        except subprocess.TimeoutExpired as error:
            raise InteropError("local command deadline exceeded") from error
        require(len(result.stdout if binary else result.stdout.encode()) <= shared.MAX_LOG_BYTES + 4096, "local output exceeds its bound")
        if check and result.returncode:
            errors = result.stderr.decode(errors="replace") if binary else result.stderr
            raise InteropError("local fixture command failed: " + errors[-2048:])
        return result

    def upload(self, local, remote):
        local, remote = Path(local).resolve(), Path(remote)
        require(local.is_file() and 0 < local.stat().st_size <= shared.MAX_BINARY_BYTES, "binary is missing or exceeds 64 MiB")
        shared.validate_directory(str(remote.parent))
        require(remote.name in {"go", "rust", "probe", "packet-probe", "timer"}, "invalid fixture artifact name")
        shutil.copyfile(local, remote)
        remote.chmod(0o700)
        def digest(path):
            value = hashlib.sha256()
            with path.open("rb") as source:
                for chunk in iter(lambda: source.read(65536), b""):
                    value.update(chunk)
            return value.hexdigest()
        expected = digest(local)
        require(digest(remote) == expected, "copied binary digest mismatch")
        emit(status="verified", artifact=local.name, sha256=expected)


def resolver_guard_script():
    # sing-tun can invoke resolvectl even with auto-route=false. A network
    # namespace does not isolate the host system bus used by that command.
    return """if command -v resolvectl >/dev/null 2>&1; then
 printf '%s\\n' 'refusing TUN acceptance: resolvectl is available in inherited PATH' >&2
 exit 1
fi
"""


def capability_script():
    return "set -eu\n" + resolver_guard_script() + """
test "$(uname -s)" = Linux
test "$(id -u)" = 0
test -c /dev/net/tun
for tool in ip readlink tr sha256sum sysctl dd chown chmod ls cat sleep mv; do
 command -v "$tool" >/dev/null 2>&1 || { printf 'missing-tool:%s\\n' "$tool" >&2; exit 1; }
done
"""


def wait_tun(namespace, expected, *, process=None, mtu=None):
    for _ in range(50):
        require(process is None or process.alive(), "candidate exited before TUN initialization completed")
        snapshot = tun_snapshot(namespace)
        ready = snapshot is not None
        if ready and expected and mtu is not None:
            ready = snapshot["mtu"] == mtu and snapshot.get("up", False) and {("inet", "198.18.0.1", 30), ("inet6", "fdfe:dcba:9876::1", 126)} <= set(snapshot["addresses"])
        if ready == expected:
            return snapshot
        time.sleep(0.1)
    raise InteropError("candidate TUN device did not reach its expected lifecycle state")


def read_records(device, path):
    output = device.read_log(path)
    shared.check_origin_log(output)
    return [json.loads(line) for line in output.splitlines()]


def wait_origin(device, path):
    for _ in range(40):
        if any(record.get("event") == "ready" for record in read_records(device, path)):
            return
        time.sleep(0.1)
    raise InteropError("synthetic origin did not become ready")


def wait_ready(namespace, probe, address, processes, logs, stem, *, role=None):
    arguments = shared.client_arguments(probe, shared.Case("ipv4", "ready"))
    arguments[arguments.index("--dns-server") + 1] = address
    for attempt in range(40):
        result = foreground(namespace, arguments, f"{stem}-ready-{attempt}", processes, logs,
                            timeout=1, role=role)
        if result.returncode == 0:
            shared.parse_evidence(result.stdout, "ready", "ipv4")
            return
        time.sleep(0.1)
    raise InteropError("fixture listener did not become ready")


def resources(device, processes, label, lane):
    device.sample_memory(processes, label, lane)
    samples = []
    for process in processes:
        entries = process.namespace.run(["ls", f"/proc/{process.pid}/fd"]).stdout.split()
        require(len(entries) <= 4096 and all(entry.isdecimal() for entry in entries), "invalid or excessive fixture fd evidence")
        samples.append({"artifact": Path(process.binary).name, "fds": len(entries)})
    emit(status="observed", case="bounded-process-fd-sample", candidate=label, lane=lane, processes=samples)


def check_route_mtu(output, mtu):
    try:
        routes = json.loads(output)
    except ValueError as error:
        raise InteropError("invalid client FIB MTU evidence") from error
    require(isinstance(routes, list) and len(routes) == 1 and isinstance(routes[0], dict),
            "missing client FIB MTU evidence")
    route = routes[0]
    require(route.get("dev") == TUN_DEVICE, "client FIB MTU evidence used another device")
    metrics = route.get("metrics", {})
    require(isinstance(metrics, dict), "invalid client FIB route metrics")
    for value in [route.get("mtu"), metrics.get("mtu")]:
        require(value is None or (type(value) is int and value == mtu),
                "client FIB overrides the candidate TUN MTU")


def check_fib(namespace, mtu):
    require(tun_snapshot(namespace)["mtu"] == mtu, "TUN device MTU changed before FIB validation")
    for family, target, client, relay in [("-4", shared.ORIGIN4, shared.CLIENT4, shared.RELAY_ORIGIN4),
                                          ("-6", shared.ORIGIN6, shared.CLIENT6, shared.RELAY_ORIGIN6)]:
        for uid, source, interface in [(shared.CLIENT_UID, client, TUN_DEVICE), (0, relay, "lo"), (shared.BACKEND_UID, target, "lo")]:
            output = namespace.run(["ip", family, "route", "get", target, "uid", str(uid)]).stdout
            require(shared.route_source(output) == source and f"dev {interface} " in output,
                    "UID route did not preserve its required interface and source")
        check_route_mtu(namespace.run(["ip", "-j", family, "route", "get", target,
                                       "uid", str(shared.CLIENT_UID)]).stdout, mtu)


def failure_origin_evidence(origins, family):
    records = []
    for current, process in origins.items():
        if family is not None and current != family:
            continue
        record = {"family": current, "pid": process.pid,
                  "elapsed_since_spawn_seconds": round(time.monotonic() - process.spawned_at, 3)}
        try:
            record["identity_verified_alive"] = process.alive()
        except Exception as error:
            record["identity_check_error"] = str(error)
        records.append(record)
    return records


def run_candidate(device, directory, label, *, packet_probe=False, mtu=9000, boundary_only=False):
    parent = shared.parse_namespace_identity(device.run(shared.READ_NAMESPACE).stdout)
    namespace, processes, logs = None, [], []
    origin_processes, failure_context = {}, None
    probe, candidate, go = f"{directory}/probe", f"{directory}/{label}", f"{directory}/go"
    over_mtu_replies_verified = bool(packet_probe and mtu == 1280)
    try:
        # The names and directory prefix deliberately satisfy the existing,
        # independently tested UID probe and namespace ownership guards.
        namespace = shared.Namespace(device, f"mh-tpx-{uuid.uuid4().hex[:8]}-r", parent)
        namespace._tun_timer = f"{directory}/timer"
        for command in base_commands():
            namespace.run(command)
        backend_dir = f"{directory}/{label}-backend"
        device.run("umask 077\nmkdir " + shlex.quote(backend_dir))
        device.write(backend_dir + "/config.yaml", shared.backend_config())
        device.run(shlex.join(["chown", "61112:61112", backend_dir, backend_dir + "/config.yaml"]))
        backend_log = f"{backend_dir}/{label}-backend.log"
        logs.append(backend_log)
        backend = None
        for lane in ["direct", "proxy"]:
            for dns_lane in ["peer", "wildcard"]:
                name = f"{label}-{lane}-{dns_lane}"
                # Each independently bounded lane gets its own unchanged 600s
                # origins. The four-lane candidate can outlive that fixture TTL.
                origin_logs, origin_processes = {}, {}
                for family in ["ipv4", "ipv6"]:
                    log = f"{directory}/{name}-origin-{family}.jsonl"
                    logs.append(log)
                    origin_processes[family] = spawn(namespace, shared.origin_arguments(probe, family), log, processes)
                    origin_logs[family] = log
                    wait_origin(device, log)
                if backend is None:
                    backend = spawn(namespace, [go, "-d", backend_dir], backend_log, processes, role="backend")
                    wait_ready(namespace, probe, f"{shared.ORIGIN4}:{shared.BACKEND_PORT}", processes, logs,
                               f"{backend_dir}/{label}-backend")
                run_dir = f"{directory}/{name}"
                device.run("umask 077\nmkdir " + shlex.quote(run_dir))
                device.write(run_dir + "/config.yaml", candidate_config(lane, dns_lane, mtu))
                log = f"{run_dir}/{name}.log"
                logs.append(log)
                running = spawn(namespace, [candidate, "-d", run_dir], log, processes)
                wait_tun(namespace, True, process=running, mtu=mtu)
                for command in tun_route_commands():
                    namespace.run(command)
                namespace.run(["sysctl", "-w", f"net.ipv4.conf.{TUN_DEVICE}.rp_filter=0"])
                # Origins live on lo in this private fixture. Their replies
                # enter through TUN with a locally assigned source address.
                namespace.run(["sysctl", "-w", f"net.ipv4.conf.{TUN_DEVICE}.accept_local=1"])
                check_fib(namespace, mtu)
                wait_ready(namespace, probe, dns_address("ipv4", dns_lane), processes, logs,
                           f"{run_dir}/{name}", role="client")
                resources(device, processes, label, name)
                before = tun_counters(namespace)
                for case in matrix(boundary_only):
                    failure_context = {"family": case.family, "failed_case": case.name,
                                       "lane": lane, "dns_lane": dns_lane}
                    offsets = {family: len(read_records(device, path)) for family, path in origin_logs.items()}
                    result = foreground(namespace, client_arguments(probe, case, label, dns_lane),
                                        f"{run_dir}/{name}-{case.family}-{case.name}", processes, logs,
                                        timeout=30, role="client")
                    evidence = parse_result(result.stdout, result.returncode, case, label)
                    for family, path in origin_logs.items():
                        records = read_records(device, path)[offsets[family]:]
                        if family == case.family:
                            check_origin_case(records, case, lane, observed_empty=evidence["status"] == "observed" and case.name == "udp-empty")
                        else:
                            require(not any(record.get("event") in {"tcp", "udp"} for record in records), "traffic crossed IP families")
                    emit(candidate=label, lane=lane, dns_lane=dns_lane, category=category(label, case.name), **evidence)
                    failure_context = None
                if packet_probe:
                    failure_context = {"family": None, "failed_case": "raw-packet-batch",
                                       "lane": lane, "dns_lane": dns_lane}
                    replies_verified = run_packet_cases(namespace, device, f"{directory}/packet-probe", origin_logs,
                                                        label, lane, dns_lane, processes, logs, f"{run_dir}/{name}")
                    failure_context = None
                    over_mtu_replies_verified = over_mtu_replies_verified and replies_verified
                after = tun_counters(namespace)
                require(all(after[key] > before[key] for key in before), "actual TUN receive/transmit kernel counters did not increase")
                emit(status="passed", candidate=label, lane=lane, dns_lane=dns_lane,
                     case="actual-kernel-tun-path", deltas={key: after[key] - before[key] for key in before})
                conflict_dir = f"{directory}/{name}-conflict"
                device.run("umask 077\nmkdir " + shlex.quote(conflict_dir))
                device.write(conflict_dir + "/config.yaml", conflict_config(lane, dns_lane, mtu, label))
                conflict_log = f"{conflict_dir}/{name}-conflict.log"
                logs.append(conflict_log)
                owned_before = tun_snapshot(namespace)
                result = foreground(namespace, [candidate, "-d", conflict_dir],
                                    f"{conflict_dir}/{name}-conflict", processes, logs, timeout=8)
                device.write(conflict_log, (result.stdout + result.stderr)[-12000:])
                require(result.returncode not in {125, 126, 127} and running.alive() and tun_snapshot(namespace) == owned_before,
                        "same-name concurrent startup changed the owned device or failed to execute")
                if label == "go":
                    emit(status="observed", candidate=label, lane=lane, dns_lane=dns_lane,
                         category="go-baseline-observation", case="concurrent-device-ownership",
                         outcome="startup-failed" if result.returncode != 0 and result.returncode not in TARGET_TIMEOUT_CODES else "observed_failure",
                         returncode=result.returncode,
                         startup_failure_propagated=result.returncode != 0 and result.returncode not in TARGET_TIMEOUT_CODES)
                else:
                    require(result.returncode != 0 and result.returncode not in TARGET_TIMEOUT_CODES,
                            "same-name Rust startup did not promptly propagate failure")
                    emit(status="passed", candidate=label, lane=lane, dns_lane=dns_lane, case="concurrent-device-ownership")
                running.stop()
                processes.remove(running)
                wait_tun(namespace, False)
                # The next lane opens this same device name after TERM. Route
                # entries tied to the old ifindex must have been removed too.
                emit(status="passed", candidate=label, lane=lane, dns_lane=dns_lane, case="term-device-release")
                for process in reversed(list(origin_processes.values())):
                    process.stop()
                    processes.remove(process)
                origin_processes.clear()
        emit(status="passed", candidate=label, case="same-name-tun-restart-across-four-lanes")
        return {"over_mtu_replies_verified": over_mtu_replies_verified}
    except Exception:
        if failure_context is not None:
            # Failure-only observation: no extra identity SSH on successful cases.
            # A false identity result does not by itself prove fixture expiration.
            try:
                emit(status="observed", candidate=label, case="functional-failure-fixture-identities",
                     origins=failure_origin_evidence(origin_processes, failure_context["family"]),
                     **failure_context)
            except Exception:
                pass  # Preserve the original functional failure even if evidence I/O fails.
        raise
    finally:
        original_failure = sys.exc_info()[1]
        device.deadline = max(device.deadline, time.monotonic() + 90)
        failures = []
        for process in reversed(processes):
            try:
                process.stop()
            except Exception as error:
                failures.append(str(error))
        for path in logs:
            try:
                device.save_log(path)
            except Exception as error:
                failures.append(str(error))
        if namespace:
            try:
                wait_namespace_empty(namespace)
                require(tun_snapshot(namespace) is None, "TUN device survived owner process cleanup")
                namespace.close()
            except Exception as error:
                failures.append(str(error))
        if failures:
            device.cleanup_ok = False
            error = InteropError("identity-checked TUN fixture cleanup failed: " + "; ".join(failures))
            if original_failure is None:
                raise error
            try:
                emit(status="failed", candidate=label, case="identity-checked-cleanup-incomplete",
                     reason=str(error), original_failure=str(original_failure))
            except Exception:
                pass  # The primary functional exception must remain the failure.


def parse_arguments(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    location = parser.add_mutually_exclusive_group(required=True)
    location.add_argument("--ssh", metavar="HOST")
    location.add_argument("--local-linux", action="store_true", help="explicitly run with existing Linux privileges; never invokes sudo")
    parser.add_argument("--go-binary", required=True, type=Path)
    parser.add_argument("--rust-binary", type=Path)
    parser.add_argument("--probe-binary", required=True, type=Path)
    parser.add_argument("--timeout-binary", required=True, type=Path,
                        help="private fixture timer; no target system timeout utility is used")
    parser.add_argument("--packet-probe-binary", type=Path,
                        help="raw ICMP/fragment helper; mandatory when testing Rust")
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--mtu", type=int, choices=[1280, 9000], default=9000)
    parser.add_argument("--boundary-only", action="store_true",
                        help="additional MTU boundary run: dual-stack bulk TCP, ICMP and UDP fragments; does not replace the full matrix")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args(arguments)
    require(60 <= args.timeout <= 1800, "timeout must be between 60 and 1800 seconds")
    require(args.go_only or args.rust_binary is not None, "provide --rust-binary or explicitly select --go-only")
    require(not args.go_only or args.rust_binary is None, "--go-only cannot include a Rust candidate")
    require(args.go_only or args.packet_probe_binary is not None,
            "Rust TUN acceptance requires --packet-probe-binary; raw cases cannot be silently skipped")
    require(not args.boundary_only or args.packet_probe_binary is not None,
            "--boundary-only requires --packet-probe-binary for every candidate")
    return args


def summary_counts(labels, *, packet_probe, boundary_only):
    cases = matrix(boundary_only)
    policies = sum(category("rust", case.name) == "rust-policy" for case in cases)
    return {
        "scope": "boundary-only" if boundary_only else "full",
        "cases_per_lane": len(cases) + (4 if packet_probe else 0),
        "functional_attempts": len(labels) * 4 * (len(cases) + (4 if packet_probe else 0)),
        "common_strict": len(labels) * 4 * (len(cases) - policies),
        "rust_policy": 4 * (policies + (4 if packet_probe else 0)) if "rust" in labels else 0,
        "go_baseline_observations": 4 * (policies + 1 + (4 if packet_probe else 0)) if "go" in labels else 0,
    }


def unverified_cases(packet_probe, coverage):
    cases = ["raw-fragment-overlap", "IPv6-extension-headers"]
    if not packet_probe:
        cases += ["ICMP-echo", "raw-fragment-reassembly"]
    if not coverage or not all(record.get("over_mtu_replies_verified", False) for record in coverage.values()):
        cases.append("over-MTU-UDP-replies")
    return cases


def cleanup_directory(device, directory, inode, token, *, owner_written):
    require(inode is not None and directory_identity(device, directory) == inode,
            "private directory identity changed or was not established")
    owner = (f'test "$(cat {shlex.quote(directory + "/owner")})" = {shlex.quote(token)}\n'
             if owner_written else "")
    # If writing owner failed, the previously captured inode plus current root
    # ownership and non-writable permissions remain mandatory before removal.
    device.run(f'''set -eu
test ! -L {shlex.quote(directory)}
test "$(cd {shlex.quote(directory)} && pwd -P)" = {shlex.quote(directory)}
{owner}rm -rf -- {shlex.quote(directory)}
''')


def main():
    args = parse_arguments()
    evidence_dir = args.evidence_dir or Path("target") / f"tun-device-{time.time_ns()}"
    evidence_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    device = shared.Device(args.ssh, args.timeout, evidence_dir) if args.ssh else LocalDevice(args.timeout, evidence_dir)
    device.run(capability_script())
    baseline = host_network_snapshot(device)
    # Existing probe's strict as-user guard deliberately requires this prefix.
    directory, inode, owner_written = None, None, False
    token = uuid.uuid4().hex
    labels = ["go"] if args.go_only else ["rust", "go"]
    try:
        directory = device.run("umask 077\nmktemp -d /tmp/mihomo-rust-tproxy.XXXXXX\n").stdout.strip()
        shared.validate_directory(directory)
        inode = directory_identity(device, directory)
        device.write(directory + "/owner", token)
        owner_written = True
        artifacts = [("go", args.go_binary), ("probe", args.probe_binary), ("timer", args.timeout_binary)]
        if args.rust_binary:
            artifacts.append(("rust", args.rust_binary))
        if args.packet_probe_binary:
            artifacts.append(("packet-probe", args.packet_probe_binary))
        for name, binary in artifacts:
            device.upload(binary, f"{directory}/{name}")
        device.run(shlex.join(["chmod", "711", directory]) + "\n"
                   + shlex.join(["chmod", "755", *[f"{directory}/{name}" for name, _ in artifacts]]))
        emit(status="started", case="isolated-kernel-tun-matrix", topology="loopback-uid", candidates=labels,
             scope="boundary-only" if args.boundary_only else "full", mtu=args.mtu)
        coverage = {}
        for label in labels:
            coverage[label] = run_candidate(device, directory, label, packet_probe=args.packet_probe_binary is not None,
                                            mtu=args.mtu, boundary_only=args.boundary_only)
        emit(status="passed", case="available-kernel-tun-matrix", candidates=labels, outbound_lanes=2,
             dns_lanes=2, mtu=args.mtu, coverage=coverage,
             **summary_counts(labels, packet_probe=args.packet_probe_binary is not None, boundary_only=args.boundary_only),
             unverified=unverified_cases(args.packet_probe_binary is not None, coverage))
    finally:
        original_failure = sys.exc_info()[1]
        device.deadline = max(device.deadline, time.monotonic() + 90)
        try:
            current = host_network_snapshot(device)
            require(current == baseline, "parent network changed during acceptance")
            require(device.cleanup_ok, "namespace cleanup did not complete")
            require(directory is not None, "private directory creation did not return its identity")
            cleanup_directory(device, directory, inode, token, owner_written=owner_written)
            emit(status="passed", case="identity-checked-cleanup-and-parent-routes-unchanged",
                 parent_network_sha256=hashlib.sha256("\n".join(current).encode()).hexdigest())
        except Exception as error:
            device.cleanup_ok = False
            try:
                emit(status="failed", case="cleanup-incomplete-private-directory-preserved", directory=directory,
                     reason=str(error), original_failure=str(original_failure) if original_failure is not None else None)
            except Exception:
                if original_failure is None:
                    raise
            if original_failure is None:
                raise InteropError("TUN fixture cleanup or parent network preservation failed: " + str(error)) from error


if __name__ == "__main__":
    try:
        main()
    except (InteropError, OSError, ValueError, subprocess.SubprocessError) as error:
        emit(status="failed", reason=str(error))
        raise SystemExit(1)
