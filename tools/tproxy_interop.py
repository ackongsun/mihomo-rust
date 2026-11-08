#!/usr/bin/env python3
"""Synthetic Linux TPROXY acceptance in disposable device namespaces.

Only the namespace wrapper may execute ip/nft mutations. No production routing,
Nikki files, services or subscription nodes are used. Startup readiness may be
polled; functional requests are never retried. Privilege-free unit tests are
facility checks and are not evidence of kernel TPROXY operation.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import gzip
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid

CLIENT4, RELAY4 = "198.19.1.2", "198.19.1.1"
ORIGIN4, RELAY_ORIGIN4 = "198.19.2.2", "198.19.2.1"
CLIENT6, RELAY6 = "2001:db8:1::2", "2001:db8:1::1"
ORIGIN6, RELAY_ORIGIN6 = "2001:db8:2::2", "2001:db8:2::1"
TPROXY_PORT, TCP_PORT, UDP_PORT, UDP_PORT2 = 17893, 18080, 18081, 18082
BACKEND_PORT = 18090
MAX_EVIDENCE_BYTES = 65536
MAX_LOG_BYTES = 1024 * 1024
MAX_BINARY_BYTES = 64 * 1024 * 1024
MARK, TABLE = "0x10431", "10431"
CLIENT_UID, BACKEND_UID = 61111, 61112
CLIENT_TABLE, BACKEND_TABLE = "10432", "10433"
ROOT_TABLE = "10434"
ORIGIN_UDP_PORT, ORIGIN_UDP_PORT2 = 18181, 18182
PATH_COUNTERS = tuple(f"{path}{family}{protocol}" for path in ["mark", "ingress"]
                      for family in [4, 6] for protocol in ["tcp", "udp"]) + ("nat4udp", "nat6udp")
MIN_AVAILABLE_KIB = 12 * 1024
READ_NAMESPACE = r"readlink /proc/self/ns/net | tr -d '\n'"


class InteropError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise InteropError(message)


def validate_host(host):
    require(bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:\-]*", host)), "invalid SSH host")


def validate_directory(directory):
    require(bool(re.fullmatch(r"/tmp/mihomo-rust-tproxy\.[A-Za-z0-9]+", directory)), "invalid private directory")


def parse_namespace_identity(value):
    found = re.fullmatch(r"net:\[([1-9][0-9]{0,19})\]", value.rstrip("\n"))
    require(found is not None, "invalid network namespace readlink identity")
    inode = int(found.group(1))
    require(inode < 2**64, "network namespace identity exceeds its bound")
    return inode


def namespace_script(name, parent_inode, child_inode, arguments):
    require(bool(re.fullmatch(r"mh-tpx-[0-9a-f]{8}-[cro]", name)), "invalid namespace name")
    require(parent_inode > 0 and child_inode > 0 and parent_inode != child_inode,
            "refusing an unidentified or production network namespace")
    quoted = shlex.quote(name)
    return "\n".join([
        "set -eu",
        f'test "$({READ_NAMESPACE})" = {shlex.quote(f"net:[{parent_inode}]")}',
        f'test "$(ip netns exec {quoted} sh -c {shlex.quote(READ_NAMESPACE)})" = {shlex.quote(f"net:[{child_inode}]")}',
        f'test "$(ip netns exec {quoted} sh -c {shlex.quote(READ_NAMESPACE)})" != {shlex.quote(f"net:[{parent_inode}]")}',
        shlex.join(["ip", "netns", "exec", name, *map(str, arguments)]),
    ])


def spawn_script(name, parent_inode, child_inode, arguments, log):
    # Only split the fixed one-line command: an argument may itself contain
    # newlines, including a complete shell script passed with -c.
    head = namespace_script(name, parent_inode, child_inode, ["true"]).rsplit("\n", 1)[0]
    command = shlex.join(["ip", "netns", "exec", name, *map(str, arguments)])
    return head + "\numask 077\ntrap '' HUP\n" + command + f" >{shlex.quote(log)} 2>&1 </dev/null &\nprintf '%s\\n' $!\n"


def capability_script(layout="veth"):
    tools = "ip nft readlink tr sha256sum sysctl dd"
    if layout == "loopback-uid":
        tools += " chown chmod"
    return f"""set -eu
for tool in {tools}; do
 if ! command -v "$tool" >/dev/null 2>&1; then
  printf 'missing-tool:%s\\n' "$tool" >&2
  exit 1
 fi
done
"""


@dataclass(frozen=True)
class Case:
    family: str
    name: str
    fake: bool = False


def matrix():
    common = ["tcp-bulk", "tcp-server-first", "tcp-half-close", "udp-empty",
              "udp-large", "udp-repeat", "udp-two-targets", "udp-two-clients"]
    return ([Case(family, name) for family in ["ipv4", "ipv6"] for name in common]
            + [Case("ipv4", name, True) for name in
               ["fake-tcp", "fake-alias", "unknown-fake-tcp", "unknown-fake-udp"]])


def candidate_config(lane):
    require(lane in {"direct", "proxy"}, "invalid route lane")
    selected = "DIRECT" if lane == "direct" else "backend"
    return json.dumps({
        "tproxy-port": TPROXY_PORT, "allow-lan": True, "bind-address": "*",
        "ipv6": True, "mode": "rule", "log-level": "silent",
        "authentication": ["fixture:synthetic-only"],
        "dns": {"enable": True, "listen": f"{RELAY4}:53", "ipv6": True,
                "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
                "use-hosts": False, "use-system-hosts": False,
                "nameserver": [ORIGIN4]},
        "proxies": [{"name": "backend", "type": "socks5", "server": ORIGIN4,
                     "port": BACKEND_PORT, "udp": True}],
        "proxy-groups": [{"name": "TEST", "type": "select", "proxies": [selected]}],
        "rules": ["DOMAIN,one.tproxy.test,TEST", "DOMAIN,two.tproxy.test,TEST",
                  "IP-CIDR,198.18.0.0/16,REJECT,no-resolve",
                  f"SRC-IP-CIDR,{CLIENT4}/32,TEST", f"SRC-IP-CIDR,{CLIENT6}/128,TEST",
                  "MATCH,REJECT"],
    }, indent=2)


def backend_config():
    return json.dumps({"socks-port": BACKEND_PORT, "allow-lan": True,
                       "bind-address": "*", "ipv6": True, "log-level": "silent",
                       "dns": {"enable": True, "listen": "", "ipv6": True,
                               "enhanced-mode": "normal", "nameserver": [ORIGIN4],
                               "use-hosts": False, "use-system-hosts": False},
                       "rules": ["MATCH,DIRECT"]}, indent=2)


def nft_rules():
    return f'''table inet tproxy_fixture {{
 chain ingress {{
  type filter hook prerouting priority mangle; policy accept;
  iifname "rc0" meta l4proto {{ tcp, udp }} ip daddr {{ {ORIGIN4}, 198.18.0.0/16 }} tproxy ip to :{TPROXY_PORT} meta mark set {MARK} accept
  iifname "rc0" meta l4proto {{ tcp, udp }} ip6 daddr {ORIGIN6} tproxy ip6 to :{TPROXY_PORT} meta mark set {MARK} accept
 }}
}}
'''


def loopback_commands():
    commands = [["ip", "link", "set", "lo", "up"],
                ["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"],
                ["sysctl", "-w", "net.ipv4.conf.lo.rp_filter=0"]]
    for family, bits, client, relay, relay_origin, origin in [
            ("-4", "32", CLIENT4, RELAY4, RELAY_ORIGIN4, ORIGIN4),
            ("-6", "128", CLIENT6, RELAY6, RELAY_ORIGIN6, ORIGIN6)]:
        for address in [client, relay, relay_origin, origin]:
            arguments = ["ip", family, "addr", "add", address + "/" + bits, "dev", "lo"]
            if family == "-6":
                arguments.append("nodad")
            commands.append(arguments)
        # The UID rules must precede the default local table to select the
        # same client / relay / origin sources as the veth topology.
        commands += [
            ["ip", family, "rule", "del", "priority", "0", "lookup", "local"],
            ["ip", family, "rule", "add", "priority", "100", "lookup", "local"],
            ["ip", family, "rule", "add", "priority", "10", "fwmark", MARK, "lookup", TABLE],
            ["ip", family, "rule", "add", "priority", "20", "uidrange", f"{CLIENT_UID}-{CLIENT_UID}", "lookup", CLIENT_TABLE],
            ["ip", family, "rule", "add", "priority", "21", "uidrange", f"{BACKEND_UID}-{BACKEND_UID}", "lookup", BACKEND_TABLE],
            ["ip", family, "rule", "add", "priority", "22", "uidrange", "0-0", "lookup", ROOT_TABLE],
            ["ip", family, "route", "add", "local", "0.0.0.0/0" if family == "-4" else "::/0", "dev", "lo", "table", TABLE],
            ["ip", family, "route", "add", "local", origin + "/" + bits, "dev", "lo", "src", relay_origin, "table", ROOT_TABLE],
            ["ip", family, "route", "add", "local", origin + "/" + bits, "dev", "lo", "src", origin, "table", BACKEND_TABLE],
            ["ip", family, "route", "add", "local", relay_origin + "/" + bits, "dev", "lo", "src", origin, "table", BACKEND_TABLE],
        ]
        prefixes = [origin + "/" + bits, relay + "/" + bits]
        if family == "-4":
            prefixes.append("198.18.0.0/16")
        for prefix in prefixes:
            commands.append(["ip", family, "route", "add", "local", prefix, "dev", "lo", "src", client, "table", CLIENT_TABLE])
    return commands


def fib_expectations():
    checks = []
    for family, target, client, relay in [("-4", ORIGIN4, CLIENT4, RELAY_ORIGIN4),
                                          ("-6", ORIGIN6, CLIENT6, RELAY_ORIGIN6)]:
        for uid, source in [(0, relay), (CLIENT_UID, client), (BACKEND_UID, target)]:
            checks.append((["ip", family, "route", "get", target, "uid", str(uid)], source))
        checks.append((["ip", family, "route", "get", relay, "uid", str(BACKEND_UID)], target))
    checks.append((["ip", "-4", "route", "get", "198.18.0.4", "uid", str(CLIENT_UID)], CLIENT4))
    return checks


def route_source(output):
    fields = output.split()
    require(fields.count("src") == 1 and fields.index("src") + 1 < len(fields),
            "FIB probe has no unique preferred source")
    return fields[fields.index("src") + 1]


def loopback_nft_rules():
    declarations = "\n".join(f" counter {name} {{}}" for name in PATH_COUNTERS)
    output, ingress, nat = [], [], []
    for family, address, client in [(4, ORIGIN4, CLIENT4), (6, ORIGIN6, CLIENT6)]:
        ip = "ip" if family == 4 else "ip6"
        destinations = f"{{ {address}, 198.18.0.0/16 }}" if family == 4 else address
        for protocol in ["tcp", "udp"]:
            output.append(f"  meta skuid {CLIENT_UID} {ip} daddr {destinations} meta l4proto {protocol} counter name mark{family}{protocol} meta mark set {MARK}")
            ingress.append(f'  iifname "lo" meta mark {MARK} {ip} saddr {client} {ip} daddr {destinations} meta l4proto {protocol} counter name ingress{family}{protocol} tproxy {ip} to :{TPROXY_PORT} accept')
        for wire, actual in [(UDP_PORT, ORIGIN_UDP_PORT), (UDP_PORT2, ORIGIN_UDP_PORT2)]:
            destination = f"{address}:{actual}" if family == 4 else f"[{address}]:{actual}"
            nat.append(f"  meta skuid {{ 0, {BACKEND_UID} }} {ip} daddr {address} udp dport {wire} counter name nat{family}udp dnat {ip} to {destination}")
    # Origin's UDP socket and the transparent reply socket must bind different
    # ports in a shared netns. Only real upstream traffic receives this DNAT;
    # conntrack restores the outbound wire port, while client ingress and
    # transparent replies retain the original tuple without translation.
    return "\n".join([
        "table inet tproxy_fixture {", declarations,
        " chain client_output {", "  type route hook output priority mangle; policy accept;", *output, " }",
        " chain ingress {", "  type filter hook prerouting priority mangle; policy accept;", *ingress, " }",
        " chain origin_ports {", "  type nat hook output priority dstnat; policy accept;", *nat, " }", "}", "",
    ])


def uid_arguments(probe, role, arguments):
    root = str(Path(probe).parent)
    validate_directory(root)
    require(role in {"client", "backend"}, "invalid fixture UID role")
    if role == "client":
        require(len(arguments) >= 2 and arguments[0] == probe and arguments[1] == "client",
                "client UID wrapper only executes this probe's client mode")
    else:
        require(len(arguments) == 3 and arguments[:2] == [root + "/go", "-d"]
                and str(Path(arguments[2]).parent) == root
                and bool(re.fullmatch(r"(?:go|rust)-backend", Path(arguments[2]).name)),
                "backend UID wrapper only executes this fixture's Go backend")
    return [probe, "as-user", "--role", role, "--", *arguments]


def parse_path_counters(output):
    require(len(output.encode()) <= MAX_LOG_BYTES, "kernel path evidence exceeds its bound")
    try:
        document = json.loads(output)
        entries = document["nftables"]
    except (ValueError, TypeError, KeyError) as error:
        raise InteropError("invalid nft kernel path evidence") from error
    require(isinstance(entries, list), "invalid nft counter list")
    counters = {}
    for entry in entries:
        require(isinstance(entry, dict), "invalid nft counter entry")
        counter = entry.get("counter")
        if not isinstance(counter, dict) or counter.get("name") not in PATH_COUNTERS:
            continue
        name, packets = counter["name"], counter.get("packets")
        require(counter.get("family") == "inet" and counter.get("table") == "tproxy_fixture"
                and name not in counters and type(packets) is int and 0 <= packets < 2**64,
                "invalid or duplicate nft kernel counter")
        counters[name] = packets
    require(set(counters) == set(PATH_COUNTERS), "missing nft kernel path counter")
    return counters


def check_path_counters(before, after):
    require(set(before) == set(PATH_COUNTERS) and set(after) == set(PATH_COUNTERS),
            "missing kernel path evidence")
    require(all(after[name] > before[name] for name in PATH_COUNTERS),
            "client mark / TPROXY ingress / origin DNAT path was not exercised")


def parse_evidence(output, case, family, *, observe_alias=False):
    require(len(output.encode()) <= MAX_EVIDENCE_BYTES, "probe evidence exceeds its bound")
    lines = output.strip().splitlines()
    require(len(lines) == 1, "probe must emit exactly one evidence record")
    try:
        value = json.loads(lines[0])
    except (ValueError, TypeError) as error:
        raise InteropError("invalid probe evidence") from error
    allowed = {"passed", "observed"} if observe_alias and case == "fake-alias" else {"passed"}
    require(isinstance(value, dict) and value.get("status") in allowed
            and value.get("case") == case and value.get("family") == family,
            "probe failed or returned evidence for a different case")
    if value.get("status") == "observed":
        aliases = {f"198.18.0.{last}:{UDP_PORT}" for last in [4, 5]}
        require(value.get("first_source") in aliases and value.get("second_source") in aliases,
                "alias observation contains an unauthorized source")
    return value


def check_origin_log(output):
    require(len(output.encode()) <= MAX_LOG_BYTES, "origin log exceeds its bound")
    for line in output.splitlines():
        try:
            record = json.loads(line)
        except ValueError as error:
            raise InteropError("origin emitted invalid evidence") from error
        require(isinstance(record, dict) and not record.get("unknown", False)
                and record.get("status") != "failed", "unexpected traffic or origin failure")


def check_origin_lane(events, lane, family):
    source = (RELAY_ORIGIN4 if lane == "direct" else ORIGIN4) if family == "ipv4" else (RELAY_ORIGIN6 if lane == "direct" else ORIGIN6)
    traffic = [record for record in events if record.get("event") in {"tcp", "udp"}]
    require(all(record.get("source") == source for record in traffic),
            "origin source proves a wrong or bypassed outbound lane")
    require(sum(record.get("event") == "tcp" for record in traffic) == (4 if family == "ipv4" else 3),
            "origin TCP request count mismatch")
    require(sum(record.get("event") == "udp" for record in traffic) == (11 if family == "ipv4" else 9),
            "origin UDP request count mismatch or unknown Fake-IP reached origin")


def origin_arguments(binary, family, *, loopback=False):
    return [binary, "origin", "--bind-ip", ORIGIN4 if family == "ipv4" else ORIGIN6,
            "--tcp-port", str(TCP_PORT), "--udp-port", str(ORIGIN_UDP_PORT if loopback else UDP_PORT),
            "--udp-port2", str(ORIGIN_UDP_PORT2 if loopback else UDP_PORT2), "--dns-port", "53" if family == "ipv4" else "0",
            "--max-requests", "256", "--max-connections", "8", "--duration-seconds", "600"]


def emit(**record):
    print(json.dumps(record, sort_keys=True), flush=True)


def kernel_number(text, key):
    require(len(text.encode()) <= 65536, "kernel resource sample exceeds its bound")
    found = re.search(r"^" + re.escape(key) + r":\s+(\d+)(?:\s+kB)?\s*$", text, re.MULTILINE)
    require(found is not None, "missing numeric kernel resource field")
    return int(found.group(1))


class Device:
    def __init__(self, host, timeout, evidence_dir):
        validate_host(host)
        self.host = host
        self.deadline = time.monotonic() + timeout
        self.evidence_dir = evidence_dir
        self.cleanup_ok = True
        self.ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", host, "sh -s"]

    def run(self, script, *, check=True, timeout=30, binary=False):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "acceptance deadline exceeded")
        try:
            result = subprocess.run(self.ssh, input=script.encode() if binary else script,
                                    text=not binary, capture_output=True,
                                    timeout=min(timeout, remaining), check=False)
        except subprocess.TimeoutExpired as error:
            raise InteropError("device command deadline exceeded") from error
        require(len(result.stdout if binary else result.stdout.encode()) <= MAX_LOG_BYTES + 4096,
                "device output exceeds its bound")
        if check and result.returncode:
            errors = result.stderr.decode(errors="replace") if binary else result.stderr
            raise InteropError("device command failed: " + errors[-2048:])
        return result

    def upload(self, local, remote):
        local = Path(local).resolve()
        require(local.is_file() and 0 < local.stat().st_size <= MAX_BINARY_BYTES,
                "binary is missing or exceeds 64 MiB")
        probe = self.run("command -v gzip >/dev/null 2>&1", check=False)
        require(probe.returncode in {0, 1, 127}, "remote gzip capability probe failed")
        digest = hashlib.sha256()
        with ExitStack() as files:
            source = files.enter_context(local.open("rb"))
            encoding, wire, original_bytes = "identity", source, 0
            if probe.returncode == 0:
                spool = files.enter_context(tempfile.TemporaryFile())
                with gzip.GzipFile(fileobj=spool, mode="wb", compresslevel=1,
                                  mtime=0, filename="") as compressed:
                    for chunk in iter(lambda: source.read(65536), b""):
                        original_bytes += len(chunk)
                        require(original_bytes <= MAX_BINARY_BYTES, "binary exceeds 64 MiB while reading")
                        digest.update(chunk)
                        compressed.write(chunk)
                wire_bytes = spool.tell()
                # Incompressible artifacts retain the original transfer path
                # and never send more than the validated original byte budget.
                if wire_bytes < original_bytes:
                    encoding, wire = "gzip", spool
            else:
                for chunk in iter(lambda: source.read(65536), b""):
                    original_bytes += len(chunk)
                    require(original_bytes <= MAX_BINARY_BYTES, "binary exceeds 64 MiB while reading")
                    digest.update(chunk)
            require(original_bytes > 0, "binary became empty while reading")
            wire_bytes = wire.tell() if encoding == "gzip" else original_bytes
            wire.seek(0)
            receiver = "gzip -dc" if encoding == "gzip" else "cat"
            command = f"umask 077; {receiver} > {shlex.quote(remote)} && chmod 700 {shlex.quote(remote)}"
            result = subprocess.run(self.ssh[:-1] + [command], stdin=wire,
                                    capture_output=True, timeout=60, check=False)
            require(result.returncode == 0, "binary upload failed")
        fields = self.run("sha256sum " + shlex.quote(remote)).stdout.split()
        actual = fields[0] if fields else ""
        require(actual == digest.hexdigest(), "uploaded binary digest mismatch")
        emit(status="verified", artifact=local.name, sha256=actual, encoding=encoding, wire_bytes=wire_bytes)

    def write(self, path, text):
        require(len(text.encode()) <= 16384, "fixture file exceeds 16 KiB")
        # The delimiter is fixed and cannot occur in these generated JSON/nft fixtures.
        require("TPROXY_FIXTURE_EOF" not in text, "invalid fixture text")
        self.run(f"umask 077\ncat > {shlex.quote(path)} <<'TPROXY_FIXTURE_EOF'\n{text}\nTPROXY_FIXTURE_EOF\n")

    def read_log(self, path):
        return self.run(f"dd if={shlex.quote(path)} bs={MAX_LOG_BYTES + 1} count=1 2>/dev/null").stdout

    def save_log(self, path):
        result = self.run(f"test ! -f {shlex.quote(path)} || dd if={shlex.quote(path)} bs={MAX_LOG_BYTES + 1} count=1 2>/dev/null")
        require(len(result.stdout.encode()) <= MAX_LOG_BYTES, "fixture log exceeds its bound")
        destination = self.evidence_dir / Path(path).name
        with destination.open("x", encoding="utf-8") as output:
            output.write(result.stdout)

    def sample_memory(self, processes, candidate, lane):
        samples = []
        for process in processes:
            require(process.alive(), "fixture process exited before resource sampling")
            status = process.namespace.run(["cat", f"/proc/{process.pid}/status"]).stdout
            samples.append({"artifact": Path(process.binary).name,
                            "rss_kib": kernel_number(status, "VmRSS"),
                            "threads": kernel_number(status, "Threads")})
        available = kernel_number(self.run("cat /proc/meminfo").stdout, "MemAvailable")
        emit(status="observed", case="startup-resource-sample", candidate=candidate,
             lane=lane, mem_available_kib=available, processes=samples)
        require(available >= MIN_AVAILABLE_KIB, "insufficient free memory for a bounded fixture run")


class Namespace:
    def __init__(self, device, name, parent):
        require(bool(re.fullmatch(r"mh-tpx-[0-9a-f]{8}-[cro]", name)), "invalid namespace")
        self.device, self.name, self.parent = device, name, parent
        quoted = shlex.quote(name)
        script = f'''set -eu
test "$({READ_NAMESPACE})" = 'net:[{parent}]'
test ! -e /var/run/netns/{quoted}
ip netns add {quoted}
if ! inode=$(ip netns exec {quoted} sh -c {shlex.quote(READ_NAMESPACE)}); then ip netns del {quoted}; exit 1; fi
if test "$inode" = 'net:[{parent}]'; then ip netns del {quoted}; exit 1; fi
printf '%s\n' "$inode"
'''
        self.inode = parse_namespace_identity(device.run(script).stdout)
        require(self.inode != parent, "namespace creation did not isolate networking")

    def run(self, arguments, **options):
        return self.device.run(namespace_script(self.name, self.parent, self.inode, arguments), **options)

    def spawn(self, arguments, log, *, expected_binary=None, uid=None):
        result = self.device.run(spawn_script(self.name, self.parent, self.inode, arguments, log))
        process = RemoteProcess(self, int(result.stdout.strip()), expected_binary or str(arguments[0]), log, uid=uid)
        for _ in range(50):
            if process.alive():
                return process
            time.sleep(0.1)
        raise InteropError("fixture process did not retain its expected identity")

    def close(self):
        # Remove only this exact namespace; a same-name replacement is foreign.
        quoted = shlex.quote(self.name)
        self.device.run(f'''set -eu
test "$({READ_NAMESPACE})" = 'net:[{self.parent}]'
if test -e /var/run/netns/{quoted}; then
 test "$(ip netns exec {quoted} sh -c {shlex.quote(READ_NAMESPACE)})" = 'net:[{self.inode}]'
 test -z "$(ip netns pids {quoted})"
 ip netns del {quoted}
fi
''')


class RemoteProcess:
    def __init__(self, namespace, pid, binary, log, *, uid=None):
        require(1 < pid < 2**31, "invalid fixture process identity")
        require(uid is None or uid in {CLIENT_UID, BACKEND_UID}, "invalid fixture UID identity")
        self.namespace, self.pid, self.binary, self.log = namespace, pid, binary, log
        self.uid = uid

    def alive(self):
        script = (f'set -eu\ntest "$(readlink /proc/{self.pid}/exe 2>/dev/null)" = {shlex.quote(self.binary)}\n'
                  f'test "$(readlink /proc/{self.pid}/ns/net 2>/dev/null | tr -d \'\\n\')" = \'net:[{self.namespace.inode}]\'\n')
        if self.uid is not None:
            script += f'''matched=0
while read -r field real effective saved filesystem rest; do
 case "$field" in Uid:|Gid:)
  test "$real:$effective:$saved:$filesystem" = '{self.uid}:{self.uid}:{self.uid}:{self.uid}'
  matched=$((matched + 1))
 ;; esac
done < /proc/{self.pid}/status
test "$matched" = 2
'''
        return self.namespace.device.run(script, check=False).returncode == 0

    def stop(self):
        if not self.alive():
            return
        self.namespace.run(["kill", "-TERM", str(self.pid)])
        for _ in range(50):
            if not self.alive():
                return
            time.sleep(0.1)
        if self.alive():
            self.namespace.run(["kill", "-KILL", str(self.pid)])
        raise InteropError("fixture required forced termination")


class UidEndpoint:
    def __init__(self, namespace, probe, role):
        require(role in {"client", "backend"}, "invalid UID endpoint")
        self.namespace, self.probe, self.role = namespace, probe, role

    def run(self, arguments, **options):
        return self.namespace.run(uid_arguments(self.probe, self.role, arguments), **options)

    def spawn(self, arguments, log):
        return self.namespace.spawn(uid_arguments(self.probe, self.role, arguments), log,
                                    expected_binary=str(arguments[0]),
                                    uid=CLIENT_UID if self.role == "client" else BACKEND_UID)


def topology(client, relay, origin):
    for namespace in [client, relay, origin]:
        namespace.run(["ip", "link", "set", "lo", "up"])
    # Both veth pairs are born inside the disposable relay, never the host.
    relay.run(["ip", "link", "add", "rc0", "type", "veth", "peer", "name", "c0"])
    relay.run(["ip", "link", "set", "c0", "netns", client.name])
    relay.run(["ip", "link", "add", "ro0", "type", "veth", "peer", "name", "o0"])
    relay.run(["ip", "link", "set", "o0", "netns", origin.name])
    for namespace, interface, ipv4, ipv6 in [
        (client, "c0", CLIENT4, CLIENT6), (relay, "rc0", RELAY4, RELAY6),
        (relay, "ro0", RELAY_ORIGIN4, RELAY_ORIGIN6), (origin, "o0", ORIGIN4, ORIGIN6),
    ]:
        namespace.run(["ip", "addr", "add", ipv4 + "/30", "dev", interface])
        namespace.run(["ip", "-6", "addr", "add", ipv6 + "/64", "dev", interface, "nodad"])
        namespace.run(["ip", "link", "set", interface, "up"])
    client.run(["ip", "route", "add", "default", "via", RELAY4])
    client.run(["ip", "-6", "route", "add", "default", "via", RELAY6])
    relay.run(["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"])
    relay.run(["sysctl", "-w", "net.ipv4.conf.rc0.rp_filter=0"])
    for family, prefix in [("-4", "0.0.0.0/0"), ("-6", "::/0")]:
        relay.run(["ip", family, "rule", "add", "priority", TABLE, "fwmark", MARK, "lookup", TABLE])
        relay.run(["ip", family, "route", "add", "local", prefix, "dev", "lo", "table", TABLE])


def client_arguments(probe, case, *, candidate="rust"):
    return [probe, "client", "--family", case.family, "--case", case.name,
            "--target-ip", ORIGIN4 if case.family == "ipv4" else ORIGIN6,
            "--tcp-port", str(TCP_PORT), "--udp-port", str(UDP_PORT),
            "--udp-port2", str(UDP_PORT2), "--dns-server", f"{RELAY4}:53",
            "--timeout-ms", "5000", "--alias-policy", "observe" if candidate == "go" else "strict"]


def wait_ready(client, probe, address):
    args = client_arguments(probe, Case("ipv4", "ready"))
    args[args.index("--dns-server") + 1] = address
    for _ in range(40):
        result = client.run(args, check=False)
        if result.returncode == 0:
            parse_evidence(result.stdout, "ready", "ipv4")
            return
        time.sleep(0.1)
    raise InteropError("fixture listener did not become ready")


def run_candidate(device, directory, label, layout="veth"):
    parent = parse_namespace_identity(device.run(READ_NAMESPACE).stdout)
    namespaces, processes = [], []
    candidate = f"{directory}/{label}"
    probe, go = f"{directory}/probe", f"{directory}/go"
    origin_logs = []
    all_logs = []
    try:
        for suffix in "cro" if layout == "veth" else "r":
            namespace = Namespace(device, f"mh-tpx-{uuid.uuid4().hex[:8]}-{suffix}", parent)
            namespaces.append(namespace)
        if layout == "veth":
            client, relay, origin = namespaces
            backend = origin
            topology(client, relay, origin)
        else:
            relay = origin = namespaces[0]
            client = UidEndpoint(relay, probe, "client")
            backend = UidEndpoint(relay, probe, "backend")
            for command in loopback_commands():
                relay.run(command)
            for command, source in fib_expectations():
                require(route_source(relay.run(command).stdout) == source,
                        "UID FIB did not preserve its required source address")
            emit(status="passed", candidate=label, topology=layout, case="uid-preferred-source-fib", checks=len(fib_expectations()))
        rules = f"{directory}/{label}.nft"
        device.write(rules, nft_rules() if layout == "veth" else loopback_nft_rules())
        relay.run(["nft", "-f", rules])
        for family in ["ipv4", "ipv6"]:
            log = f"{directory}/{label}-origin-{family}.jsonl"
            process = origin.spawn(origin_arguments(probe, family, loopback=layout == "loopback-uid"), log)
            processes.append(process)
            origin_logs.append(log)
            all_logs.append(log)
            for _ in range(40):
                content = device.read_log(log)
                check_origin_log(content)
                if '"event":"ready"' in content:
                    break
                time.sleep(0.1)
            else:
                raise InteropError("origin did not become ready")
        backend_dir = f"{directory}/{label}-backend"
        device.run("umask 077\nmkdir " + shlex.quote(backend_dir))
        device.write(backend_dir + "/config.yaml", backend_config())
        if layout == "loopback-uid":
            device.run(shlex.join(["chown", f"{BACKEND_UID}:{BACKEND_UID}", backend_dir, backend_dir + "/config.yaml"]))
        backend_log = backend_dir + f"/{label}-backend.log"
        all_logs.append(backend_log)
        processes.append(backend.spawn([go, "-d", backend_dir], backend_log))
        wait_ready(relay, probe, f"{ORIGIN4}:{BACKEND_PORT}")
        for lane in ["direct", "proxy"]:
            offsets = [len(device.read_log(log).splitlines()) for log in origin_logs]
            before = parse_path_counters(relay.run(["nft", "-j", "list", "table", "inet", "tproxy_fixture"]).stdout) if layout == "loopback-uid" else None
            run_dir = f"{directory}/{label}-{lane}"
            device.run("umask 077\nmkdir " + shlex.quote(run_dir))
            device.write(run_dir + "/config.yaml", candidate_config(lane))
            process_log = run_dir + f"/{label}-{lane}.log"
            all_logs.append(process_log)
            running = relay.spawn([candidate, "-d", run_dir], process_log)
            processes.append(running)
            wait_ready(client, probe, f"{RELAY4}:53")
            device.sample_memory(processes, label, lane)
            for case in matrix():
                result = client.run(client_arguments(probe, case, candidate=label), timeout=30, check=False)
                try:
                    evidence = parse_evidence(result.stdout, case.name, case.family,
                                              observe_alias=label == "go" and case.name == "fake-alias")
                    require(result.returncode == 0, "probe returned nonzero exit status")
                except InteropError as error:
                    emit(status="failed", candidate=label, lane=lane, case=case.name,
                         family=case.family, probe=result.stdout[:2048], reason=str(error))
                    raise
                # Go alias behavior is always a baseline observation; Rust's
                # stricter namespace guarantee is a policy test, not common.
                category = ("baseline-observation" if label == "go" else "rust-policy") if case.name == "fake-alias" else "common-strict"
                emit(candidate=label, lane=lane, topology=layout, category=category, **evidence)
            if before is not None:
                after = parse_path_counters(relay.run(["nft", "-j", "list", "table", "inet", "tproxy_fixture"]).stdout)
                check_path_counters(before, after)
                emit(status="passed", candidate=label, lane=lane, topology=layout,
                     case="actual-kernel-tproxy-and-origin-dnat-paths",
                     packet_deltas={name: after[name] - before[name] for name in PATH_COUNTERS})
            running.stop()
            processes.remove(running)
            for log, offset, family in zip(origin_logs, offsets, ["ipv4", "ipv6"]):
                output = device.read_log(log)
                check_origin_log(output)
                check_origin_lane([json.loads(line) for line in output.splitlines()[offset:]], lane, family)
                emit(status="passed", candidate=label, lane=lane, family=family,
                     case="actual-origin-source-and-exact-request-count")
        emit(status="passed", candidate=label, case="origin-unknown-fake-isolation")
    finally:
        device.deadline = max(device.deadline, time.monotonic() + 90)
        failures = []
        for process in reversed(processes):
            try:
                process.stop()
            except Exception as error:
                failures.append(str(error))
        for log in all_logs:
            try:
                device.save_log(log)
            except Exception as error:
                failures.append(str(error))
        for namespace in reversed(namespaces):
            try:
                namespace.close()
            except Exception as error:
                failures.append(str(error))
        if failures:
            device.cleanup_ok = False
            raise InteropError("identity-checked fixture cleanup failed: " + "; ".join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--rust-binary", required=True, type=Path)
    parser.add_argument("--go-binary", required=True, type=Path)
    parser.add_argument("--probe-binary", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--topology", choices=["loopback-uid", "veth"], default="loopback-uid",
                        help="explicit kernel fixture topology; loopback-uid needs no veth module")
    args = parser.parse_args()
    require(60 <= args.timeout <= 1800, "timeout must be between 60 and 1800 seconds")
    evidence_dir = args.evidence_dir or Path("target") / f"tproxy-device-{time.time_ns()}"
    evidence_dir.mkdir(parents=True, exist_ok=False)
    device = Device(args.host, args.timeout, evidence_dir)
    # This creates no host routes, rules or interfaces.
    device.run(capability_script(args.topology))
    emit(status="started", topology=args.topology, case="isolated-kernel-tproxy-matrix")
    directory = device.run("umask 077\nmktemp -d /tmp/mihomo-rust-tproxy.XXXXXX\n").stdout.strip()
    validate_directory(directory)
    token = uuid.uuid4().hex
    device.write(directory + "/owner", token)
    try:
        for name, binary in [("rust", args.rust_binary), ("go", args.go_binary), ("probe", args.probe_binary)]:
            device.upload(binary, f"{directory}/{name}")
        if args.topology == "loopback-uid":
            device.run(shlex.join(["chmod", "711", directory]) + "\n"
                       + shlex.join(["chmod", "755", directory + "/rust", directory + "/go", directory + "/probe"]))
        for label in ["go", "rust"]:
            run_candidate(device, directory, label, args.topology)
        emit(status="passed", case="complete-isolated-tproxy-matrix",
             topology=args.topology,
             candidates=2, lanes=2, functional_cases=2 * 2 * len(matrix()),
             common_strict=76, rust_policy=2, go_baseline_observations=2)
    finally:
        # Reserve a fresh bounded cleanup deadline even after a case times out.
        device.deadline = max(device.deadline, time.monotonic() + 90)
        if device.cleanup_ok:
            device.run(f"set -eu\ntest \"$(cat {shlex.quote(directory + '/owner')})\" = {shlex.quote(token)}\nrm -rf -- {shlex.quote(directory)}\n")
        else:
            emit(status="failed", case="cleanup-incomplete-private-directory-preserved", directory=directory)


if __name__ == "__main__":
    try:
        main()
    except (InteropError, OSError, ValueError, subprocess.SubprocessError) as error:
        emit(status="failed", reason=str(error))
        raise SystemExit(1)
