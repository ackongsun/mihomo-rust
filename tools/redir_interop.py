#!/usr/bin/env python3
"""Synthetic Linux TCP REDIRECT and same-port UDP TPROXY acceptance.

All network mutations occur in an owned private namespace. UDP NAT-only is a
separate diagnostic, never substituted for the ordinary UDP TPROXY contract.
No production configuration, service, route or real proxy node is accessed.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from types import SimpleNamespace
import uuid


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


startup = load("redir_shared_startup", "tun_startup_interop.py")
tun = startup.tun
shared = tun.shared
InteropError, require, emit = shared.InteropError, shared.require, shared.emit
REDIR_PORT, TEMPORARY_PORT, TABLE = shared.TPROXY_PORT, 18290, "redir_fixture"
PREFIX_PAYLOADS = (
    b"GET http://127.0.0.1:1/raw HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n",
    b"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x01raw-prefix",
)
DROP_MARKER = b"redir-cancellation-marker"
FAMILY_COUNTERS = ("family6tcp_redirect", "family6udp_mark", "family6udp_ingress", "family6tcp_dnat", "family6udp_dnat")


def candidate_config(lane):
    config = json.loads(shared.candidate_config(lane))
    config["redir-port"], config["tproxy-port"] = REDIR_PORT, 0
    return json.dumps(config, indent=2)


def counter_names(udp_nat=False):
    if udp_nat:
        return tuple(f"redirect{family}{protocol}" for family in [4, 6] for protocol in ["tcp", "udp"]) + ("nat4udp", "nat6udp")
    return ("redirect4tcp", "redirect6tcp", "mark4udp", "mark6udp", "ingress4udp", "ingress6udp", "nat4udp", "nat6udp")


def nft_rules(udp_nat=False):
    redirect, mark, ingress, origin = [], [], [], []
    for family, address, client in [(4, shared.ORIGIN4, shared.CLIENT4), (6, shared.ORIGIN6, shared.CLIENT6)]:
        ip = "ip" if family == 4 else "ip6"
        destinations = f"{{ {address}, 198.18.0.0/16 }}" if family == 4 else address
        for protocol in ["tcp", "udp"] if udp_nat else ["tcp"]:
            redirect.append(f"  meta skuid {shared.CLIENT_UID} {ip} daddr {destinations} meta l4proto {protocol} counter name redirect{family}{protocol} redirect to :{REDIR_PORT}")
        if not udp_nat:
            mark.append(f"  meta skuid {shared.CLIENT_UID} {ip} daddr {destinations} meta l4proto udp counter name mark{family}udp meta mark set {shared.MARK}")
            ingress.append(f'  iifname "lo" meta mark {shared.MARK} {ip} saddr {client} {ip} daddr {destinations} meta l4proto udp counter name ingress{family}udp tproxy {ip} to :{REDIR_PORT} accept')
        for wire, actual in [(shared.UDP_PORT, shared.ORIGIN_UDP_PORT), (shared.UDP_PORT2, shared.ORIGIN_UDP_PORT2)]:
            target = f"{address}:{actual}" if family == 4 else f"[{address}]:{actual}"
            origin.append(f"  meta skuid {{ 0, {shared.BACKEND_UID} }} {ip} daddr {address} udp dport {wire} counter name nat{family}udp dnat {ip} to {target}")
    return "\n".join([
        f"table inet {TABLE} {{", *(f" counter {name} {{}}" for name in counter_names(udp_nat)),
        " chain client_tcp_nat {", "  type nat hook output priority dstnat; policy accept;", *redirect, " }",
        " chain client_udp_mark {", "  type route hook output priority mangle; policy accept;", *mark, " }",
        " chain udp_ingress {", "  type filter hook prerouting priority mangle; policy accept;", *ingress, " }",
        " chain origin_ports {", "  type nat hook output priority dstnat; policy accept;", *origin, " }", "}", "",
    ])


def parse_counters(output, udp_nat=False, *, family=False):
    require(len(output.encode()) <= shared.MAX_LOG_BYTES, "kernel counter evidence exceeds bound")
    try:
        entries = json.loads(output)["nftables"]
    except (ValueError, KeyError, TypeError) as error:
        raise InteropError("invalid redir nft evidence") from error
    require(isinstance(entries, list), "invalid redir nft entries")
    wanted, result = set(FAMILY_COUNTERS if family else counter_names(udp_nat)), {}
    for entry in entries:
        require(isinstance(entry, dict), "invalid nft entry")
        record = entry.get("counter")
        if not isinstance(record, dict) or record.get("name") not in wanted:
            continue
        name, count = record["name"], record.get("packets")
        require(record.get("family") == "inet" and record.get("table") == TABLE and name not in result
                and type(count) is int and 0 <= count < 2**64, "foreign or duplicate redir counter")
        result[name] = count
    require(set(result) == wanted, "missing redir kernel counters")
    return result


def counters(namespace, udp_nat=False, *, family=False):
    return parse_counters(namespace.run(["nft", "-j", "list", "table", "inet", TABLE]).stdout, udp_nat, family=family)


def check_counters(before, after):
    require(set(before) == set(counter_names()) and set(after) == set(before)
            and all(after[name] > before[name] for name in before), "TCP REDIRECT / UDP TPROXY / origin DNAT path missing")


def matrix():
    return shared.matrix() + [shared.Case(family, "tcp-protocol-prefix") for family in ["ipv4", "ipv6"]]


def parse_result(output, code, case, label):
    if case.name != "tcp-protocol-prefix":
        return tun.parse_result(output, code, case, label)
    record = shared.parse_evidence(output, case.name, case.family)
    require(code == 0 and type(record.get("bytes")) is int
            and record["bytes"] == sum(map(len, PREFIX_PAYLOADS))
            and type(record.get("packets")) is int and record["packets"] == 2,
            "protocol-prefix probe metadata differs")
    return record


def check_origin(records, case, lane, *, observed_empty):
    if case.name != "tcp-protocol-prefix":
        return tun.check_origin_case(records, case, lane, observed_empty=observed_empty)
    source = (shared.RELAY_ORIGIN4 if lane == "direct" else shared.ORIGIN4) if case.family == "ipv4" else (
        shared.RELAY_ORIGIN6 if lane == "direct" else shared.ORIGIN6)
    require(all(isinstance(row, dict) and not row.get("unknown", False) and row.get("status") != "failed"
                for row in records), "prefix origin worker or unknown-traffic failure")
    traffic = [row for row in records if row.get("event") in {"tcp", "udp"}]
    require(all(row.get("event") == "tcp" and row.get("source") == source
                and type(row.get("source_port")) is int and 1 <= row["source_port"] <= 65535
                and type(row.get("bytes")) is int and type(row.get("hash")) is str for row in traffic),
            "prefix origin source differs")
    require(Counter((row.get("bytes"), row.get("hash")) for row in traffic)
            == Counter((len(payload), tun.payload_hash(payload)) for payload in PREFIX_PAYLOADS),
            "prefix origin exact count, content hash or length differs")


def check_lane_ledger(records, label, family, lane):
    """Account for the whole lane, including traffic between per-case snapshots."""
    require(all(isinstance(row, dict) and not row.get("unknown", False) and row.get("status") != "failed"
                for row in records), "lane origin failure or unknown traffic")
    source = (shared.RELAY_ORIGIN4 if lane == "direct" else shared.ORIGIN4) if family == "ipv4" else (
        shared.RELAY_ORIGIN6 if lane == "direct" else shared.ORIGIN6)
    traffic = [row for row in records if row.get("event") in {"tcp", "udp"}]
    require(all(row.get("source") == source and type(row.get("source_port")) is int
                and 1 <= row["source_port"] <= 65535 and type(row.get("bytes")) is int
                and type(row.get("hash")) is str for row in traffic), "lane origin source/metadata differs")
    expected = Counter()
    for case in matrix():
        if case.family == family:
            expected.update([("tcp", len(payload), tun.payload_hash(payload)) for payload in PREFIX_PAYLOADS]
                            if case.name == "tcp-protocol-prefix" else tun.expected_origin(case))
    actual = Counter((row["event"], row["bytes"], row["hash"]) for row in traffic)
    without_empty = expected - Counter({("udp", 0, tun.payload_hash(b"")): 1})
    require(actual == expected or (label == "go" and actual == without_empty),
            "whole-lane origin count/length/hash differs, including between-case traffic")


def capability_script():
    return """set -eu
test "$(uname -s)" = Linux
test "$(id -u)" = 0
for tool in ip nft readlink tr sha256sum sysctl dd chown chmod ls cat sleep mv; do
 command -v "$tool" >/dev/null 2>&1 || { printf 'missing-tool:%s\\n' "$tool" >&2; exit 1; }
done
"""


@contextmanager
def fixture(device, directory, stem, *, udp_nat=False, install_rules=True):
    state = SimpleNamespace(device=device, directory=directory, stem=stem, namespace=None, processes=[], logs=[])
    try:
        parent = shared.parse_namespace_identity(device.run(shared.READ_NAMESPACE).stdout)
        state.namespace = shared.Namespace(device, f"mh-tpx-{uuid.uuid4().hex[:8]}-r", parent)
        state.namespace._tun_timer = directory + "/timer"
        for command in shared.loopback_commands():
            state.namespace.run(command)
        for command, source in shared.fib_expectations():
            require(shared.route_source(state.namespace.run(command).stdout) == source, "redir UID FIB source differs")
        if install_rules:
            path = f"{directory}/{stem}.nft"
            device.write(path, nft_rules(udp_nat))
            state.namespace.run(["nft", "-f", path])
        yield state
    finally:
        original = sys.exc_info()[1]
        device.deadline = max(device.deadline, time.monotonic() + 90)
        failures = []
        for process in reversed(state.processes):
            try:
                process.stop()
            except Exception as error:
                failures.append(str(error))
        for path in state.logs:
            try:
                device.save_log(path)
            except Exception as error:
                failures.append(str(error))
        if state.namespace is not None:
            try:
                tun.wait_namespace_empty(state.namespace)
                state.namespace.close()
            except Exception as error:
                failures.append(str(error))
        if failures:
            device.cleanup_ok = False
            if original is None:
                raise InteropError("redir identity-checked cleanup failed: " + "; ".join(failures))
            try:
                emit(status="failed", case="redir-namespace-cleanup-incomplete", reason="; ".join(failures),
                     original_failure=str(original))
            except Exception:
                pass


def stop(state, process):
    process.stop()
    state.processes.remove(process)


def origins(state, name):
    result, logs = {}, {}
    for family in ["ipv4", "ipv6"]:
        log = f"{state.directory}/{name}-origin-{family}.jsonl"
        state.logs.append(log)
        result[family] = tun.spawn(state.namespace, shared.origin_arguments(state.directory + "/probe", family, loopback=True),
                                   log, state.processes)
        logs[family] = log
        tun.wait_origin(state.device, log)
    return result, logs


def application(state, label, name, config, *, backend=False):
    directory = f"{state.directory}/{label}-backend" if backend else f"{state.directory}/{name}"
    state.device.run("umask 077\n" + shlex.join(["mkdir", "-p", directory]))
    state.device.write(directory + "/config.yaml", config)
    if backend:
        state.device.run(shlex.join(["chown", "61112:61112", directory, directory + "/config.yaml"]))
    log = f"{directory}/{name}.log"
    state.logs.append(log)
    return tun.spawn(state.namespace, [state.directory + ("/go" if backend else "/" + label), "-d", directory],
                     log, state.processes, role="backend" if backend else None)


def run_matrix(device, directory, label):
    with fixture(device, directory, label + "-matrix") as state:
        backend = None
        for lane in ["direct", "proxy"]:
            name = f"{label}-redir-{lane}"
            owned, ledger = origins(state, name)
            if backend is None:
                backend = application(state, label, label + "-redir-backend", shared.backend_config(), backend=True)
                tun.wait_ready(state.namespace, directory + "/probe", f"{shared.ORIGIN4}:{shared.BACKEND_PORT}",
                               state.processes, state.logs, directory + "/" + label + "-redir-backend")
            running = application(state, label, name, candidate_config(lane))
            tun.wait_ready(state.namespace, directory + "/probe", f"{shared.RELAY4}:53", state.processes, state.logs,
                           directory + "/" + name, role="client")
            tun.resources(device, state.processes, label, name)
            before = counters(state.namespace)
            for case in matrix():
                offsets = {family: len(tun.read_records(device, path)) for family, path in ledger.items()}
                try:
                    result = tun.foreground(state.namespace, shared.client_arguments(directory + "/probe", case, candidate=label),
                                            f"{directory}/{name}-{case.family}-{case.name}", state.processes, state.logs,
                                            timeout=30, role="client")
                    evidence = parse_result(result.stdout, result.returncode, case, label)
                    for family, path in ledger.items():
                        rows = tun.read_records(device, path)[offsets[family]:]
                        if family == case.family:
                            check_origin(rows, case, lane, observed_empty=evidence["status"] == "observed" and case.name == "udp-empty")
                        else:
                            require(not any(row.get("event") in {"tcp", "udp"} for row in rows), "redir traffic crossed families")
                except Exception:
                    try:
                        emit(status="observed", case="redir-functional-failure-fixture-identities", candidate=label,
                             lane=lane, family=case.family, failed_case=case.name,
                             origins=tun.failure_origin_evidence(owned, case.family))
                    except Exception:
                        pass
                    raise
                emit(candidate=label, lane=lane, category=tun.category(label, case.name), **evidence)
            after = counters(state.namespace)
            check_counters(before, after)
            emit(status="passed", candidate=label, lane=lane, case="actual-tcp-redirect-and-same-port-udp-tproxy",
                 deltas={key: after[key] - before[key] for key in before})
            stop(state, running)
            for process in reversed(list(owned.values())):
                stop(state, process)
            for family, path in ledger.items():
                check_lane_ledger(tun.read_records(device, path), label, family, lane)
    return len(matrix()) * 2



def family_config(protocol):
    require(protocol in {"tcp", "udp"}, "invalid cross-family protocol")
    config = json.loads(candidate_config("direct"))
    config["mixed-port"] = shared.TCP_PORT if protocol == "tcp" else 0
    config["dns"]["listen"] = f"{shared.RELAY4}:53" if protocol == "tcp" else f"0.0.0.0:{shared.UDP_PORT}"
    return json.dumps(config, indent=2)


def family_origin_arguments(probe):
    arguments = shared.origin_arguments(probe, "ipv6", loopback=True)
    for key, value in {"--bind-ip": shared.RELAY_ORIGIN6, "--udp-port": str(shared.UDP_PORT),
                       "--udp-port2": str(shared.UDP_PORT2)}.items():
        arguments[arguments.index(key) + 1] = value
    return arguments


def family_route_command():
    return ["ip", "-6", "route", "add", "local", shared.RELAY_ORIGIN6 + "/128", "dev", "lo",
            "src", shared.RELAY_ORIGIN6, "table", shared.ROOT_TABLE]


def family_nft_rules():
    return "\n".join([
        f"table inet {TABLE} {{", *(f" counter {name} {{}}" for name in FAMILY_COUNTERS),
        " chain family_tcp_nat {", "  type nat hook output priority dstnat; policy accept;",
        f"  meta skuid {shared.CLIENT_UID} ip6 daddr {shared.ORIGIN6} tcp dport {shared.TCP_PORT} counter name family6tcp_redirect redirect to :{REDIR_PORT}", " }",
        " chain family_udp_mark {", "  type route hook output priority mangle; policy accept;",
        f"  meta skuid {shared.CLIENT_UID} ip6 daddr {shared.ORIGIN6} udp dport {shared.UDP_PORT} counter name family6udp_mark meta mark set {shared.MARK}", " }",
        " chain family_udp_ingress {", "  type filter hook prerouting priority mangle; policy accept;",
        f'  iifname "lo" meta mark {shared.MARK} ip6 saddr {shared.CLIENT6} ip6 daddr {shared.ORIGIN6} udp dport {shared.UDP_PORT} counter name family6udp_ingress tproxy ip6 to :{REDIR_PORT} accept', " }",
        " chain family_origin_address {", "  type nat hook output priority dstnat; policy accept;",
        f"  meta skuid 0 ip6 daddr {shared.ORIGIN6} tcp dport {shared.TCP_PORT} counter name family6tcp_dnat dnat ip6 to [{shared.RELAY_ORIGIN6}]:{shared.TCP_PORT}",
        f"  meta skuid 0 ip6 daddr {shared.ORIGIN6} udp dport {shared.UDP_PORT} counter name family6udp_dnat dnat ip6 to [{shared.RELAY_ORIGIN6}]:{shared.UDP_PORT}", " }", "}", "",
    ])


def check_family_counters(before, after, protocol):
    require(protocol in {"tcp", "udp"} and set(before) == set(after) == set(FAMILY_COUNTERS),
            "invalid cross-family kernel counter set")
    active = {"family6tcp_redirect", "family6tcp_dnat"} if protocol == "tcp" else {
        "family6udp_mark", "family6udp_ingress", "family6udp_dnat"}
    require(all(type(before[name]) is int and type(after[name]) is int
                and 0 <= before[name] <= after[name] < 2**64
                and (after[name] > before[name] if name in active else after[name] == before[name])
                for name in before), "cross-family kernel path missing or unrelated protocol was used")


def check_family_origin(records, protocol):
    require(protocol in {"tcp", "udp"}, "invalid cross-family protocol")
    require(len(records) == 2 and records[0] == {"event": "ready", "max_requests": 256, "max_tcp_workers": 8},
            "cross-family origin ledger omitted readiness or contains extra traffic")
    case = shared.Case("ipv6", "tcp-server-first" if protocol == "tcp" else "udp-large")
    tun.check_origin_case(records, case, "direct", observed_empty=False)


def family_socket_snapshot(state, candidate, origin, protocol, *, allow_specific_reply=False):
    require(protocol in {"tcp", "udp"}, "invalid cross-family protocol")
    owners = {"candidate": startup.process_socket_inodes(state.namespace, candidate),
              "origin": startup.process_socket_inodes(state.namespace, origin)}
    require(owners["candidate"] and owners["origin"] and owners["candidate"].isdisjoint(owners["origin"]),
            "cross-family socket ownership is absent or shared")
    tables = {kind: state.namespace.run(["cat", f"/proc/net/{kind}"]).stdout for kind in ["tcp", "tcp6", "udp", "udp6"]}
    def rows(owner, kind, port):
        return [row for row in startup.listener_records(kind, tables[kind], port) if row[-1] in owners[owner]]
    def exact(owner, kind, ip, port):
        found = rows(owner, kind, port)
        require(len(found) == 1 and found[0][1] == f"{kernel_ip(ip)}:{port:04X}",
                "cross-family process does not own its exact listener tuple")
        return found
    port = shared.TCP_PORT if protocol == "tcp" else shared.UDP_PORT
    evidence = {"candidate-wildcard-tcp": exact("candidate", "tcp", "0.0.0.0", port),
                "candidate-redir-tcp6": exact("candidate", "tcp6", "::", REDIR_PORT),
                "candidate-redir-udp6": exact("candidate", "udp6", "::", REDIR_PORT),
                "origin-tcp6": exact("origin", "tcp6", shared.RELAY_ORIGIN6, shared.TCP_PORT),
                "origin-udp6": exact("origin", "udp6", shared.RELAY_ORIGIN6, shared.UDP_PORT),
                "origin-udp2-6": exact("origin", "udp6", shared.RELAY_ORIGIN6, shared.UDP_PORT2)}
    require(not rows("candidate", "tcp6", port), "cross-family TCP wildcard is not IPv4-only")
    if protocol == "udp":
        evidence["candidate-wildcard-udp"] = exact("candidate", "udp", "0.0.0.0", port)
        # listener_records intentionally filters to unconnected state07. Also
        # inspect other states at this exact port before classifying a reply.
        udp_rows = []
        for line in tables["udp6"].splitlines()[1:]:
            fields = line.split()  # Full tuple syntax was validated by exact().
            if int(fields[1].rsplit(":", 1)[1], 16) == port:
                udp_rows.append(("udp6", fields[1].upper(), fields[2].upper(), fields[3], int(fields[9])))
        specific = f"{kernel_ip(shared.ORIGIN6)}:{port:04X}"
        original = [row for row in udp_rows if row[1] == specific]
        replies = [row for row in udp_rows if row[-1] in owners["candidate"]]
        require(all(row[-1] in owners["candidate"] for row in original),
                "cross-family original UDP tuple is owned by a foreign process")
        require((allow_specific_reply or not replies) and len(replies) <= 1
                and all(row[1] == specific and row[2] == "0" * 32 + ":0000" and row[3] == "07" for row in replies),
                "cross-family DNS wildcard is not IPv4-only or has an unexpected UDP reply socket")
        if replies:
            emit(status="observed", case="cross-family-owned-specific-udp-reply", sockets=replies)

    require(not rows("origin", "tcp", shared.TCP_PORT)
            and not rows("origin", "udp", shared.UDP_PORT)
            and not rows("origin", "udp", shared.UDP_PORT2), "cross-family origin also has an IPv4 listener")
    return evidence


def run_family(device, directory, selection):
    require(selection in {"tcp", "udp", "all"}, "invalid cross-family case selection")
    protocols = ["tcp", "udp"] if selection == "all" else [selection]
    for protocol in protocols:
        name = "rust-redir-family-" + protocol
        with fixture(device, directory, name, install_rules=False) as state:
            state.namespace.run(family_route_command())
            route = state.namespace.run(["ip", "-6", "route", "get", shared.RELAY_ORIGIN6, "uid", "0"])
            require(shared.route_source(route.stdout) == shared.RELAY_ORIGIN6, "cross-family origin FIB source differs")
            rules = f"{directory}/{name}.nft"
            device.write(rules, family_nft_rules())
            state.logs.append(rules)
            state.namespace.run(["nft", "-f", rules])
            log = f"{directory}/{name}-origin-ipv6.jsonl"
            state.logs.append(log)
            origin = tun.spawn(state.namespace, family_origin_arguments(directory + "/probe"), log, state.processes)
            tun.wait_origin(device, log)
            running = application(state, "rust", name, family_config(protocol))
            ready = f"{shared.RELAY4}:53" if protocol == "tcp" else f"{shared.RELAY4}:{shared.UDP_PORT}"
            tun.wait_ready(state.namespace, directory + "/probe", ready, state.processes, state.logs,
                           f"{directory}/{name}", role="client")
            sockets = family_socket_snapshot(state, running, origin, protocol)
            emit(status="observed", case="cross-family-owned-listeners", protocol=protocol, sockets=sockets)
            before = counters(state.namespace, family=True)
            case = shared.Case("ipv6", "tcp-server-first" if protocol == "tcp" else "udp-large")
            arguments = shared.client_arguments(directory + "/probe", case, candidate="rust")
            try:
                result = tun.foreground(state.namespace, arguments, f"{directory}/{name}-client",
                                        state.processes, state.logs, timeout=30, role="client")
                evidence = parse_result(result.stdout, result.returncode, case, "rust")
                after = counters(state.namespace, family=True)
                check_family_counters(before, after, protocol)
                check_family_origin(tun.read_records(device, log), protocol)
                require(family_socket_snapshot(state, running, origin, protocol, allow_specific_reply=True) == sockets,
                        "cross-family owned listeners changed during the functional attempt")
                require(running.alive() and origin.alive(), "cross-family fixture process identity was lost")
                stop(state, running)
                check_family_origin(tun.read_records(device, log), protocol)
                stop(state, origin)
            except Exception as error:
                try:
                    failed = counters(state.namespace, family=True)
                    rows = tun.read_records(device, log)
                    emit(status="observed", case="cross-family-functional-failure", protocol=protocol,
                         original_failure=str(error), counter_before=before, counter_after=failed,
                         origin_records=len(rows), origin_tail=rows[-4:],
                         candidate_identity_verified=running.alive(), origin_identity_verified=origin.alive())
                except Exception:
                    pass
                raise
            emit(status="passed", candidate="rust", category="rust-regression", case=name,
                 protocol=protocol, family="ipv6", wildcard_family="ipv4", probe=evidence,
                 original_destination=shared.ORIGIN6, origin_address=shared.RELAY_ORIGIN6,
                 port=shared.TCP_PORT if protocol == "tcp" else shared.UDP_PORT,
                 counter_before=before, counter_after=after,
                 deltas={key: after[key] - before[key] for key in before})
    return len(protocols)


@dataclass(frozen=True)
class StartupCase:
    name: str
    family: str
    protocol: str
    port: int
    context: str


def startup_cases():
    context = "binding required REDIR TCP/UDP listeners"
    return [StartupCase(f"busy-redir-{protocol}-{family}", family, protocol, port, context)
            for family in ["ipv4", "ipv6"]
            for protocol, port in [("tcp", shared.TCP_PORT), ("udp", shared.ORIGIN_UDP_PORT)]] + [
                StartupCase("busy-controller", "ipv4", "tcp", REDIR_PORT, "binding the required controller listener")]


def startup_config(case):
    config = json.loads(candidate_config("direct"))
    config["bind-address"] = shared.ORIGIN4 if case.family == "ipv4" else shared.ORIGIN6
    config["mixed-port"], config["redir-port"] = TEMPORARY_PORT, case.port
    if case.name == "busy-controller":
        config["external-controller"] = f"{shared.ORIGIN4}:{shared.BACKEND_PORT}"
    return json.dumps(config, indent=2)


def check_startup_failure(result, case):
    require(result.returncode == 1 and case.context in result.stderr and "os error 98" in result.stderr,
            "required redir startup failure did not propagate AddrInUse")


def kernel_ip(address):
    packed = ipaddress.ip_address(address).packed
    return b"".join(packed[index:index + 4][::-1] for index in range(0, len(packed), 4)).hex().upper()


def listener_snapshot(state, owned, backend):
    result = {}
    for family, process in owned.items():
        ip = shared.ORIGIN4 if family == "ipv4" else shared.ORIGIN6
        for protocol, port in [("tcp", shared.TCP_PORT), ("udp", shared.ORIGIN_UDP_PORT)]:
            protocol += "6" if family == "ipv6" else ""
            result[family + protocol] = owned_listener(state.namespace, process, protocol, port, ip)
    result["backend"] = owned_listener(state.namespace, backend, "tcp", shared.BACKEND_PORT, shared.ORIGIN4)
    return result


def owned_listener(namespace, process, protocol, port, ip):
    inodes = startup.process_socket_inodes(namespace, process)
    rows = startup.listener_records(protocol, namespace.run(["cat", f"/proc/net/{protocol}"]).stdout, port)
    result = [row for row in rows if row[-1] in inodes]
    require(len(result) == 1 and result[0][1] == f"{kernel_ip(ip)}:{port:04X}",
            "startup occupant no longer owns its exact socket tuple")
    return result


def assert_released(state, ports, baseline):
    occupied = {row[-1] for rows in baseline.values() for row in rows}
    for protocol in ["tcp", "tcp6", "udp", "udp6"]:
        output = state.namespace.run(["cat", f"/proc/net/{protocol}"]).stdout
        for port in ports:
            require(all(row[-1] in occupied for row in startup.listener_records(protocol, output, port)),
                    "failed redir startup retained a new TCP/UDP listener")


def released_connect(state, case):
    arguments = shared.client_arguments(state.directory + "/probe", shared.Case(case.family, "ready"))
    ip = shared.ORIGIN4 if case.family == "ipv4" else f"[{shared.ORIGIN6}]"
    arguments[arguments.index("--dns-server") + 1] = f"{ip}:{TEMPORARY_PORT}"
    result = tun.foreground(state.namespace, arguments, f"{state.directory}/{case.name}-released-mixed",
                            state.processes, state.logs, timeout=1)
    try:
        record = json.loads(result.stdout)
    except ValueError as error:
        raise InteropError("invalid released TCP listener probe evidence") from error
    require(result.returncode == 1 and record == {"status": "failed", "reason": "listener is not ready"},
            "failed redir startup still accepts a temporary mixed TCP connection")


def run_startup(device, directory):
    with fixture(device, directory, "rust-redir-startup", install_rules=False) as state:
        owned, _ = origins(state, "rust-redir-startup")
        config = json.loads(shared.backend_config())
        config["bind-address"] = shared.ORIGIN4
        backend = application(state, "rust", "rust-redir-startup-backend", json.dumps(config), backend=True)
        tun.wait_ready(state.namespace, directory + "/probe", f"{shared.ORIGIN4}:{shared.BACKEND_PORT}",
                       state.processes, state.logs, directory + "/rust-redir-startup-backend")
        baseline = listener_snapshot(state, owned, backend)
        for case in startup_cases():
            run_dir = f"{directory}/{case.name}"
            device.run("umask 077\n" + shlex.join(["mkdir", run_dir]))
            device.write(run_dir + "/config.yaml", startup_config(case))
            result = tun.foreground(state.namespace, [directory + "/rust", "-d", run_dir],
                                    run_dir + "/" + case.name, state.processes, state.logs, timeout=8)
            check_startup_failure(result, case)
            require(listener_snapshot(state, owned, backend) == baseline,
                    "failed redir startup changed an occupied process/socket tuple")
            assert_released(state, [TEMPORARY_PORT, case.port], baseline)
            released_connect(state, case)
            emit(status="passed", candidate="rust", case=case.name, category="rust-policy",
                 occupied_tuples_unchanged=True, redir_pair_and_temporary_mixed_released=True)
    return len(startup_cases())


def nat_observation(result, rows, *, identities_verified, redirected):
    require(identities_verified and type(redirected) is int and redirected > 0,
            "UDP NAT diagnostic lacks verified fixture/kernel path")
    require(all(isinstance(row, dict) and not row.get("unknown", False) and row.get("status") != "failed"
                for row in rows), "UDP NAT origin emitted unexpected traffic/failure")
    require(len(result.stdout.encode()) <= shared.MAX_EVIDENCE_BYTES, "UDP NAT evidence exceeds bound")
    try:
        evidence = json.loads(result.stdout)
    except ValueError as error:
        raise InteropError("invalid UDP NAT diagnostic evidence") from error
    require(result.returncode == 1 and evidence == {"status": "failed", "reason": "client UDP reply missing"},
            "UDP NAT diagnostic did not produce its specific bounded receive failure")
    return {"status": "observed", "supported": False, "outcome": "reply-missing",
            "origin_packets": sum(row.get("event") in {"tcp", "udp"} for row in rows)}


def run_udp_nat(device, directory, label):
    with fixture(device, directory, label + "-redir-udp-nat", udp_nat=True) as state:
        owned, ledger = origins(state, label + "-redir-udp-nat")
        running = application(state, label, label + "-redir-udp-nat", candidate_config("direct"))
        tun.wait_ready(state.namespace, directory + "/probe", f"{shared.RELAY4}:53", state.processes, state.logs,
                       directory + "/" + label + "-redir-udp-nat", role="client")
        for family, number in [("ipv4", 4), ("ipv6", 6)]:
            case = shared.Case(family, "udp-large")
            offsets = {key: len(tun.read_records(device, path)) for key, path in ledger.items()}
            before = counters(state.namespace, True)
            result = tun.foreground(state.namespace, shared.client_arguments(directory + "/probe", case, candidate=label),
                                    f"{directory}/{label}-udp-nat-{family}", state.processes, state.logs,
                                    timeout=30, role="client")
            after = counters(state.namespace, True)
            rows = tun.read_records(device, ledger[family])[offsets[family]:]
            opposite = "ipv6" if family == "ipv4" else "ipv4"
            require(not any(row.get("event") in {"tcp", "udp"} for row in
                            tun.read_records(device, ledger[opposite])[offsets[opposite]:]),
                    "UDP NAT diagnostic traffic crossed families")
            delta = after[f"redirect{number}udp"] - before[f"redirect{number}udp"]
            alive = running.alive() and all(process.alive() for process in owned.values())
            if result.returncode == 0:
                parse_result(result.stdout, 0, case, label)
                check_origin(rows, case, "direct", observed_empty=False)
                require(alive and delta > 0, "successful UDP NAT echo lacks fixture/kernel proof")
                evidence = {"status": "observed", "supported": False, "outcome": "strict-echo-succeeded"}
            else:
                if any(row.get("event") in {"tcp", "udp"} for row in rows):
                    check_origin(rows, case, "direct", observed_empty=False)
                evidence = nat_observation(result, rows, identities_verified=alive, redirected=delta)
            emit(candidate=label, family=family, case="udp-nat-only-boundary", category="diagnostic-only",
                 redirected_connections=delta, **evidence)
    return 2


def socket_address(value, family):
    pattern = r"([0-9.]+):([1-9][0-9]{0,4})" if family == "ipv4" else r"\[([0-9a-fA-F:]+)\]:([1-9][0-9]{0,4})"
    found = re.fullmatch(pattern, value) if isinstance(value, str) else None
    require(found is not None, "invalid TERM probe endpoint")
    try:
        ip, port = str(ipaddress.ip_address(found[1])), int(found[2])
    except ValueError as error:
        raise InteropError("invalid TERM probe address") from error
    require(0 < port <= 65535, "invalid TERM probe source port")
    return ip, port


def parse_term_ready(output, family):
    require(family in {"ipv4", "ipv6"}, "invalid TERM family")
    require(len(output.encode()) <= shared.MAX_EVIDENCE_BYTES, "TERM evidence exceeds bound")
    try:
        record = json.loads(output)
    except ValueError as error:
        raise InteropError("invalid TERM ready evidence") from error
    require(isinstance(record, dict) and set(record) == {"status", "case", "family", "source", "destination", "sent_bytes"}
            and record["status"] == "ready" and record["case"] == "tcp-wait-close" and record["family"] == family
            and type(record["sent_bytes"]) is int and record["sent_bytes"] == len(DROP_MARKER),
            "TERM probe readiness differs")
    source = socket_address(record["source"], family)
    expected_source, expected_target = (shared.CLIENT4, shared.ORIGIN4) if family == "ipv4" else (shared.CLIENT6, shared.ORIGIN6)
    require(source[0] == expected_source and socket_address(record["destination"], family) == (expected_target, shared.TCP_PORT),
            "TERM probe lost its original source/destination")
    return source


def check_term_result(result, family, ready):
    require(result.returncode == 0 and len(result.stdout.encode()) <= shared.MAX_EVIDENCE_BYTES, "TERM probe failed or exceeded bound")
    try:
        rows = [json.loads(line) for line in result.stdout.splitlines()]
    except ValueError as error:
        raise InteropError("invalid TERM completion evidence") from error
    require(len(rows) == 2 and rows[0] == ready, "TERM probe omitted readiness or emitted surplus records")
    parse_term_ready(json.dumps(rows[0]), family)
    require(isinstance(rows[1], dict) and type(rows[1].get("bytes")) is int and type(rows[1].get("packets")) is int
            and rows[1] == {"status": "passed", "case": "tcp-wait-close", "family": family, "bytes": 0, "packets": 1},
            "TERM probe returned application bytes or different completion")


def start_term_probe(state, family):
    namespace = state.namespace
    shell = getattr(namespace, "_tun_command_shell", None)
    if shell is None:
        shell = namespace.run(["readlink", "-f", "/bin/sh"]).stdout.strip()
        require(shell.startswith("/") and len(shell) <= 4096 and "\n" not in shell and "\0" not in shell,
                "invalid TERM supervisor shell identity")
        namespace._tun_command_shell = shell
    stem = f"{state.directory}/rust-redir-term-{family}-probe"
    stdout, stderr, status, log = (stem + suffix for suffix in [".stdout", ".stderr", ".status", ".supervisor.log"])
    state.logs.extend([stdout, stderr, log])
    arguments = shared.client_arguments(state.directory + "/probe", shared.Case(family, "tcp-wait-close"))
    command = shared.uid_arguments(state.directory + "/probe", "client", arguments)
    wrapper = ["/bin/sh", "-c", tun.target_command_script(stdout, stderr, status), "redir-term-owner",
               state.directory + "/timer", "-k", "2", "30", *command]
    process = tun.spawn(namespace, wrapper, log, state.processes, expected_binary=shell)
    return SimpleNamespace(process=process, stdout=stdout, stderr=stderr, status=status, arguments=arguments)


def accepted_ready_snapshot(state, running, command, family):
    # One guarded binary collection retains the cached process identity, full
    # argv and proc-directory anchor while reading ready/status/socket ownership.
    # It saves SSH round trips inside the probe's unchanged five-second window.
    protocol = "tcp" if family == "ipv4" else "tcp6"
    script = tun.process_identity_script(running.pid, running.binary, running.argv, state.namespace.inode, running.uid)
    script += f'''test "$start" = {shlex.quote(running.started)}
test ! -f {shlex.quote(command.status)}
printf '\\000'
ls -l fd
printf '\\000'
cat net/{protocol}
printf '\\000'
dd if={shlex.quote(command.stdout)} bs={shared.MAX_EVIDENCE_BYTES + 1} count=1 2>/dev/null
'''
    result = state.namespace.run(["sh", "-c", script], binary=True, check=False, timeout=5)
    require(result.returncode == 0 and isinstance(result.stdout, bytes),
            "TERM probe completed early or candidate identity/socket collection failed")
    stat, delimiter, remainder = result.stdout.partition(b"\0")
    require(delimiter and stat.startswith(f"{running.pid} (".encode())
            and tun.process_start_time(stat.decode()) == running.started
            and remainder.startswith(running.argv + b"\0"), "TERM candidate PID/starttime/full argv changed")
    frames = remainder[len(running.argv) + 1:].split(b"\0", 2)
    require(len(frames) == 3, "incomplete TERM owned socket snapshot")
    fds, sockets, output = (frame.decode() for frame in frames)
    if not output.strip():
        return None
    source = parse_term_ready(output, family)
    inodes = {int(value) for value in re.findall(r"socket:\[([1-9][0-9]*)\]", fds)}
    rows = []
    for line in sockets.splitlines()[1:]:
        fields = line.split()
        require(len(fields) >= 10 and fields[9].isdecimal(), "invalid TERM kernel TCP table")
        if (fields[9] and int(fields[9]) in inodes and fields[3] == "08"
                and fields[1].upper().endswith(f":{REDIR_PORT:04X}")
                and fields[2].upper() == f"{kernel_ip(source[0])}:{source[1]:04X}"):
            rows.append(fields)
    # A ready client alone is insufficient: the tested PID must own its accepted
    # half-closed socket while completion is still absent, before sending TERM.
    if not rows:
        return None
    require(len(rows) == 1, "TERM probe matched multiple owned accepted sockets")
    return json.loads(output)


def finish_term_probe(state, command):
    deadline = time.monotonic() + 35  # Existing foreground outer timer30 +5 lifecycle guard.
    while time.monotonic() < deadline:
        result = state.namespace.run(["/bin/sh", "-c", 'if test -f "$1"; then cat "$1"; else exit 3; fi',
                                      "redir-term-status", command.status], check=False, timeout=5)
        if result.returncode == 0:
            code = result.stdout.strip()
            require(re.fullmatch(r"0|[1-9][0-9]{0,2}", code) is not None and int(code) <= 255,
                    "invalid TERM command status")
            output, errors = (state.device.read_log(path) for path in [command.stdout, command.stderr])
            stop(state, command.process)
            return subprocess.CompletedProcess(command.arguments, int(code), output, errors)
        require(result.returncode == 3 and command.process.alive(), "TERM supervisor exited without status")
        time.sleep(0.1)
    raise InteropError("TERM probe exceeded its bounded outer lifecycle")


def terminate_owned(state, running):
    # This acceptance action must actually send TERM. Generic stop() may return
    # without signaling an already-exited process, or escalate during cleanup.
    require(running.alive(), "candidate exited or changed identity before TERM was sent")
    started = time.monotonic()
    script = tun.process_identity_script(running.pid, running.binary, running.argv, state.namespace.inode, running.uid)
    # Recheck the cached start and argv before the signal in the same guarded
    # command. Host-side full-byte argv validation remains authoritative too.
    script += f'''test "$start" = {shlex.quote(running.started)}
set -- $(sha256sum cmdline)
test "$1" = {shlex.quote(hashlib.sha256(running.argv).hexdigest())}
kill -TERM {running.pid}
'''
    result = state.namespace.run(["sh", "-c", script], binary=True, check=False, timeout=5)
    require(result.returncode == 0 and isinstance(result.stdout, bytes)
            and len(result.stdout) <= 4097 + len(running.argv), "guarded TERM command did not succeed")
    stat, delimiter, argv = result.stdout.partition(b"\0")
    require(delimiter and stat.startswith(f"{running.pid} (".encode()) and argv == running.argv
            and tun.process_start_time(stat.decode()) == running.started, "TERM command process identity changed")
    emit(status="observed", case="owned-redir-term-signal", pid=running.pid, start_time=running.started, signal_sent=True)
    while time.monotonic() - started < 5:
        if not running.alive():
            elapsed = time.monotonic() - started
            require(elapsed < 5, "TERM identity disappearance exceeded five seconds")
            state.processes.remove(running)
            return {"signal_sent": True, "term_identity_release_seconds": round(elapsed, 3)}
        time.sleep(0.1)
    # Keep the process registered. Only the outer failure cleanup may escalate.
    raise InteropError("TERM did not release the same candidate identity within five seconds")


def run_term(device, directory):
    for family, number in [("ipv4", 4), ("ipv6", 6)]:
        with fixture(device, directory, "rust-redir-term-" + family) as state:
            owned, ledger = origins(state, "rust-redir-term-" + family)
            config = json.loads(candidate_config("direct"))
            config["rules"] = ["MATCH,REJECT-DROP"]
            config["mixed-port"] = TEMPORARY_PORT
            running = application(state, "rust", "rust-redir-term-" + family, json.dumps(config))
            tun.wait_ready(state.namespace, directory + "/probe", f"{shared.RELAY4}:53", state.processes,
                           state.logs, directory + "/rust-redir-term-" + family, role="client")
            offsets = {key: len(tun.read_records(device, path)) for key, path in ledger.items()}
            before = counters(state.namespace)
            command = start_term_probe(state, family)
            deadline, ready = time.monotonic() + 5, None
            while time.monotonic() < deadline:
                ready = accepted_ready_snapshot(state, running, command, family)
                if ready is not None:
                    break
                time.sleep(0.1)
            require(ready is not None, "no live owned half-closed socket before TERM probe deadline")
            termination = terminate_owned(state, running)
            check_term_result(finish_term_probe(state, command), family, ready)
            assert_released(state, [REDIR_PORT, TEMPORARY_PORT], {})
            after = counters(state.namespace)
            require(after[f"redirect{number}tcp"] > before[f"redirect{number}tcp"], "TERM stream bypassed TCP REDIRECT")
            for key, path in ledger.items():
                require(not any(row.get("event") in {"tcp", "udp"} for row in
                                tun.read_records(device, path)[offsets[key]:]), "DROP/TERM application marker reached origin")
            require(all(process.alive() for process in owned.values()), "TERM origin identity was lost")
            emit(status="passed", candidate="rust", family=family, category="rust-policy", case="term-inflight-redir-drop",
                 owned_accepted_state="CLOSE_WAIT", application_bytes_received=0,
                 original_destination=ready["destination"], **termination)
    return 2


def parse_arguments(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--ssh")
    target.add_argument("--local-linux", action="store_true")
    for name in ["go", "probe", "timeout"]:
        parser.add_argument(f"--{name}-binary", required=name != "go", type=Path)
    parser.add_argument("--rust-binary", type=Path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--phase", choices=["matrix", "startup", "term", "udp-nat", "family", "all"], default="matrix")
    parser.add_argument("--family-case", choices=["tcp", "udp", "all"], default="all")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args(arguments)
    require(60 <= args.timeout <= 1800, "acceptance timeout must be between 60 and 1800 seconds")
    require(args.go_only != (args.rust_binary is not None), "supply a Rust binary or explicitly select Go-only")
    require(not args.go_only or args.phase in {"matrix", "udp-nat"}, "startup/TERM/family policies require Rust")
    require(args.phase == "family" or args.go_binary is not None, "this phase requires a Go binary")
    require(args.phase == "family" or args.family_case == "all", "family case selection requires phase family")
    return args


def main():
    args = parse_arguments()
    evidence = args.evidence_dir or Path("target") / f"redir-device-{time.time_ns()}"
    evidence.mkdir(parents=True, exist_ok=False, mode=0o700)
    device = shared.Device(args.ssh, args.timeout, evidence) if args.ssh else tun.LocalDevice(args.timeout, evidence)
    device.run(capability_script())
    baseline = tun.host_network_snapshot(device)
    directory, inode, owner_written = None, None, False
    token = uuid.uuid4().hex
    labels = ["rust"] if args.phase == "family" else (["go"] if args.go_only else ["rust", "go"])
    try:
        directory = device.run("umask 077\nmktemp -d /tmp/mihomo-rust-tproxy.XXXXXX\n").stdout.strip()
        shared.validate_directory(directory)
        inode = tun.directory_identity(device, directory)
        device.write(directory + "/owner", token)
        owner_written = True
        artifacts = [("probe", args.probe_binary), ("timer", args.timeout_binary)]
        if args.phase != "family":
            artifacts.insert(0, ("go", args.go_binary))
        if args.rust_binary is not None:
            artifacts.append(("rust", args.rust_binary))
        for name, path in artifacts:
            device.upload(path, directory + "/" + name)
        device.run(shlex.join(["chmod", "711", directory]) + "\n"
                   + shlex.join(["chmod", "755", *[directory + "/" + name for name, _ in artifacts]]))
        functional, startup_count, term_count, observations, family_count = 0, 0, 0, 0, 0
        if args.phase in {"matrix", "all"}:
            for label in labels:
                functional += run_matrix(device, directory, label)
        if args.phase in {"startup", "all"}:
            startup_count = run_startup(device, directory)
        if args.phase in {"term", "all"}:
            term_count = run_term(device, directory)
        if args.phase == "udp-nat":
            for label in labels:
                observations += run_udp_nat(device, directory, label)
        if args.phase == "family":
            family_count = run_family(device, directory, args.family_case)
            functional += family_count
        policies = sum(tun.category("rust", case.name) == "rust-policy" for case in matrix())
        matrix_ran = args.phase in {"matrix", "all"}
        emit(status="passed", case="available-kernel-redir-acceptance", phase=args.phase,
             candidates=labels, functional_attempts=functional, startup_cases=startup_count, term_cases=term_count,
             family_regressions=family_count,
             common_strict=len(labels) * 2 * (len(matrix()) - policies) if matrix_ran else 0,
             rust_policy=(2 * policies if matrix_ran and "rust" in labels else 0) + startup_count + term_count,
             go_baseline_observations=2 * policies if matrix_ran and "go" in labels else 0,
             udp_nat_diagnostics=observations, udp_nat_supported=False,
             unverified=["production-Nikki", "physical-LAN-forwarding", "real-subscription-nodes", "sustained-load"])
    finally:
        original = sys.exc_info()[1]
        device.deadline = max(device.deadline, time.monotonic() + 90)
        try:
            current = tun.host_network_snapshot(device)
            require(current == baseline, "redir acceptance changed parent networking")
            require(device.cleanup_ok and directory is not None, "redir namespace cleanup did not complete")
            tun.cleanup_directory(device, directory, inode, token, owner_written=owner_written)
            emit(status="passed", case="identity-checked-redir-cleanup-and-parent-routes-unchanged",
                 parent_network_sha256=hashlib.sha256("\n".join(current).encode()).hexdigest())
        except Exception as error:
            device.cleanup_ok = False
            try:
                emit(status="failed", case="redir-cleanup-incomplete-private-directory-preserved", directory=directory,
                     reason=str(error), original_failure=str(original) if original is not None else None)
            except Exception:
                if original is None:
                    raise
            if original is None:
                raise InteropError("redir cleanup failed: " + str(error)) from error


if __name__ == "__main__":
    try:
        main()
    except (InteropError, OSError, ValueError, subprocess.SubprocessError) as error:
        emit(status="failed", reason=str(error))
        raise SystemExit(1)
