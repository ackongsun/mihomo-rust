#!/usr/bin/env python3
"""Rust TUN startup rollback in a disposable privileged Linux namespace.

Three synthetic occupied listeners must fail after a new DOWN TUN is created.
This is separate from packet interoperability and does not inject an activation
ioctl failure. No production configuration, service or network is accessed.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import importlib.util
import ipaddress
import json
from pathlib import Path
import re
import shlex
import sys
import time
import uuid


_SPEC = importlib.util.spec_from_file_location("startup_shared_tun_interop", Path(__file__).with_name("tun_interop.py"))
tun = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = tun
_SPEC.loader.exec_module(tun)
shared = tun.shared
InteropError, require, emit = tun.InteropError, tun.require, tun.emit
TEMPORARY_PORT = 18290


@dataclass(frozen=True)
class Case:
    name: str
    context: str


def cases():
    return [Case("busy-mixed-tcp", "binding a required TCP listener"),
            Case("busy-dns-udp", "binding required DNS listeners"),
            Case("busy-controller-tcp", "binding the required controller listener")]


def candidate_config(case):
    require(case in cases(), "invalid startup rollback case")
    config = json.loads(tun.candidate_config("direct", "peer"))
    config["bind-address"] = shared.ORIGIN4
    config["mixed-port"] = shared.TCP_PORT if case.name == "busy-mixed-tcp" else TEMPORARY_PORT
    if case.name == "busy-dns-udp":
        config["dns"]["listen"] = f"{shared.ORIGIN4}:{shared.UDP_PORT}"
    if case.name == "busy-controller-tcp":
        config["external-controller"] = f"{shared.ORIGIN4}:{shared.BACKEND_PORT}"
    return json.dumps(config, indent=2)


def backend_config():
    config = json.loads(shared.backend_config())
    config["bind-address"] = shared.ORIGIN4
    return json.dumps(config, indent=2)


def check_startup_failure(result, case):
    require(result.returncode == 1 and case.context in result.stderr and "os error 98" in result.stderr,
            "startup did not propagate the required listener's AddrInUse failure")


def complete_lines(output):
    return [line.rstrip("\n") for line in output.splitlines(keepends=True) if line.endswith("\n")]


def listener_records(protocol, output, port):
    require(protocol in {"tcp", "tcp6", "udp", "udp6"}, "invalid kernel socket table")
    records = []
    state = "0A" if protocol.startswith("tcp") else "07"
    for line in output.splitlines()[1:]:
        fields = line.split()
        require(len(fields) >= 10, "truncated kernel socket evidence")
        require(bool(re.fullmatch(r"[0-9A-Fa-f]{8,32}:[0-9A-Fa-f]{4}", fields[1]))
                and bool(re.fullmatch(r"[0-9A-Fa-f]{8,32}:[0-9A-Fa-f]{4}", fields[2]))
                and fields[9].isdecimal(), "invalid kernel socket tuple or inode")
        if int(fields[1].rsplit(":", 1)[1], 16) == port and fields[3] == state:
            records.append((protocol, fields[1].upper(), fields[2].upper(), state, int(fields[9])))
    return sorted(records)


def process_socket_inodes(namespace, process):
    require(process.alive(), "socket occupant lost its process identity")
    output = namespace.run(["ls", "-l", f"/proc/{process.pid}/fd"]).stdout
    return {int(value) for value in re.findall(r"socket:\[([1-9][0-9]*)\]", output)}


def owned_listener(namespace, process, protocol, port):
    inodes = process_socket_inodes(namespace, process)
    output = namespace.run(["cat", f"/proc/net/{protocol}"]).stdout
    rows = [record for record in listener_records(protocol, output, port) if record[-1] in inodes]
    # Every occupied endpoint is explicitly bound to the synthetic IPv4 origin.
    origin = ipaddress.IPv4Address(shared.ORIGIN4).packed[::-1].hex().upper() + ":"
    require(rows and all(record[1].startswith(origin) for record in rows),
            "occupied listener has no owned exact IPv4 origin tuple")
    return rows


def monitor_subscribed(namespace, process):
    inodes = process_socket_inodes(namespace, process)
    output = namespace.run(["cat", f"/proc/{process.pid}/net/netlink"]).stdout
    for line in output.splitlines()[1:]:
        fields = line.split()
        require(len(fields) >= 10 and fields[9].isdecimal(), "invalid monitor netlink evidence")
        if fields[1] == "0" and int(fields[9]) in inodes:
            require(bool(re.fullmatch(r"[0-9A-Fa-f]+", fields[3])), "invalid netlink subscription mask")
            if int(fields[3], 16) & 1:  # RTMGRP_LINK
                return True
    return False


def start_monitor(namespace, directory, processes, logs):
    executable = namespace.run(["/bin/sh", "-c", "command -v ip"]).stdout.strip()
    require(executable.startswith("/") and "\n" not in executable, "ip monitor needs an absolute executable path")
    binary = namespace.run(["readlink", "-f", executable]).stdout.strip()
    require(binary.startswith("/") and "\n" not in binary, "invalid ip monitor executable identity")
    log = directory + "/startup-link-monitor.log"
    logs.append(log)
    process = tun.spawn(namespace, [executable, "-o", "monitor", "link"], log, processes,
                        expected_binary=binary)
    for _ in range(40):
        if monitor_subscribed(namespace, process):
            return process, log
        time.sleep(0.1)
    raise InteropError("owned monitor did not subscribe to kernel link events")


def check_link_rollback(output):
    expression = re.compile(r"^(Deleted )?([1-9][0-9]*):\s+" + re.escape(tun.TUN_DEVICE) + r"(?:@[^: ]+)?:\s+<([^>]*)>")
    events = []
    for line in complete_lines(output):
        match = expression.match(line)
        if match:
            events.append((bool(match[1]), int(match[2]), "UP" in match[3].split(",")))
    require(events and not events[0][0] and events[-1][0]
            and any(not event[0] for event in events) and any(event[0] for event in events)
            and len({event[1] for event in events}) == 1 and not any(event[2] for event in events),
            "kernel did not prove a new DOWN TUN followed by rollback deletion")
    return {"ifindex": events[0][1], "events": len(events), "ever_up": False}


def wait_link_rollback(device, path, offset):
    for _ in range(40):
        lines = complete_lines(device.read_log(path))[offset:]
        # The netlink observer may still be draining queued events after the
        # failing process exits. This polling never repeats the startup attempt.
        if any(line.startswith("Deleted ") and tun.TUN_DEVICE in line for line in lines):
            return check_link_rollback("\n".join(lines) + "\n")
        time.sleep(0.1)
    raise InteropError("kernel TUN rollback deletion was not observed")


def assert_no_listener(namespace, port):
    for protocol in ["tcp", "tcp6"]:
        require(not listener_records(protocol, namespace.run(["cat", f"/proc/net/{protocol}"]).stdout, port),
                "temporary startup TCP listener was retained")


def check_released_port(namespace, device, probe, stem, processes, logs):
    assert_no_listener(namespace, TEMPORARY_PORT)
    arguments = shared.client_arguments(probe, shared.Case("ipv4", "ready"))
    arguments[arguments.index("--dns-server") + 1] = f"{shared.ORIGIN4}:{TEMPORARY_PORT}"
    result = tun.foreground(namespace, arguments, stem, processes, logs, timeout=1)
    try:
        record = json.loads(result.stdout)
    except ValueError as error:
        raise InteropError("invalid released-listener probe evidence") from error
    require(result.returncode == 1 and record == {"status": "failed", "reason": "listener is not ready"},
            "rolled-back temporary listener still accepts TCP connections")


def occupant_snapshot(namespace, origin, backend):
    return {"mixed-tcp": owned_listener(namespace, origin, "tcp", shared.TCP_PORT),
            "dns-udp": owned_listener(namespace, origin, "udp", shared.UDP_PORT),
            "controller-tcp": owned_listener(namespace, backend, "tcp", shared.BACKEND_PORT)}


def run_cases(device, directory):
    parent = shared.parse_namespace_identity(device.run(shared.READ_NAMESPACE).stdout)
    namespace, processes, logs = None, [], []
    probe, rust, go = (f"{directory}/{name}" for name in ["probe", "rust", "go"])
    try:
        namespace = shared.Namespace(device, f"mh-tpx-{uuid.uuid4().hex[:8]}-r", parent)
        namespace._tun_timer = directory + "/timer"
        for command in tun.base_commands():
            namespace.run(command)
        origin_log = directory + "/startup-origin.log"
        logs.append(origin_log)
        origin = tun.spawn(namespace, shared.origin_arguments(probe, "ipv4"), origin_log, processes)
        tun.wait_origin(device, origin_log)
        backend_dir = directory + "/rust-backend"
        device.run("umask 077\nmkdir " + shlex.quote(backend_dir))
        device.write(backend_dir + "/config.yaml", backend_config())
        device.run(shlex.join(["chown", "61112:61112", backend_dir, backend_dir + "/config.yaml"]))
        backend_log = directory + "/startup-backend.log"
        logs.append(backend_log)
        backend = tun.spawn(namespace, [go, "-d", backend_dir], backend_log, processes, role="backend")
        tun.wait_ready(namespace, probe, f"{shared.ORIGIN4}:{shared.BACKEND_PORT}", processes, logs,
                       directory + "/startup-backend")
        monitor, monitor_log = start_monitor(namespace, directory, processes, logs)
        baseline = occupant_snapshot(namespace, origin, backend)
        tun.resources(device, processes, "rust-startup", "setup")
        for case in cases():
            require(tun.tun_snapshot(namespace) is None, "startup test began with a preexisting TUN")
            assert_no_listener(namespace, TEMPORARY_PORT)
            run_dir = directory + "/" + case.name
            device.run("umask 077\nmkdir " + shlex.quote(run_dir))
            device.write(run_dir + "/config.yaml", candidate_config(case))
            require(monitor.alive(), "kernel monitor lost its identity before startup")
            offset = len(complete_lines(device.read_log(monitor_log)))
            result = tun.foreground(namespace, [rust, "-d", run_dir], run_dir + "/" + case.name,
                                    processes, logs, timeout=8)
            check_startup_failure(result, case)
            tun.wait_tun(namespace, False)
            evidence = wait_link_rollback(device, monitor_log, offset)
            require(occupant_snapshot(namespace, origin, backend) == baseline,
                    "startup failure changed the occupied process or listener tuple")
            if case.name != "busy-mixed-tcp":
                check_released_port(namespace, device, probe, run_dir + "/" + case.name + "-released-mixed", processes, logs)
            require(monitor.alive(), "kernel monitor lost its identity during rollback")
            emit(status="passed", case=case.name, category="rust-policy", new_tun=evidence,
                 occupant_tuples_unchanged=True, temporary_mixed_released=case.name != "busy-mixed-tcp")
        shared.check_origin_log(device.read_log(origin_log))
        emit(status="passed", case="required-listener-startup-rollback", functional_cases=3,
             unverified=["activate-ioctl-failure-rollback"])
    finally:
        stage_error = sys.exc_info()[1]
        device.deadline = max(device.deadline, time.monotonic() + 90)
        failures = []
        for process in reversed(processes):
            try:
                process.stop()
            except Exception as error:
                failures.append(error)
        for path in logs:
            try:
                device.save_log(path)
            except Exception as error:
                failures.append(error)
        if namespace:
            try:
                tun.wait_namespace_empty(namespace)
                require(tun.tun_snapshot(namespace) is None, "startup cleanup retained a TUN device")
                namespace.close()
            except Exception as error:
                failures.append(error)
        if failures:
            device.cleanup_ok = False
            message = "startup identity-checked cleanup failed: " + "; ".join(map(str, failures))
            if stage_error is not None:
                message = f"startup stage failed: {stage_error}; " + message
            raise InteropError(message) from (stage_error if stage_error is not None else failures[0])


def parse_arguments(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", required=True)
    for name in ["rust", "go", "probe", "timeout"]:
        parser.add_argument(f"--{name}-binary", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--evidence-dir", type=Path)
    args = parser.parse_args(arguments)
    require(60 <= args.timeout <= 900, "startup timeout must be from 60 to 900 seconds")
    return args


def main():
    args = parse_arguments()
    evidence = args.evidence_dir or Path("target") / f"tun-startup-device-{time.time_ns()}"
    evidence.mkdir(parents=True, exist_ok=False, mode=0o700)
    device = shared.Device(args.ssh, args.timeout, evidence)
    device.run(tun.capability_script())
    baseline = tun.host_network_snapshot(device)
    directory, inode, owner_written = None, None, False
    token = uuid.uuid4().hex
    try:
        directory = device.run("umask 077\nmktemp -d /tmp/mihomo-rust-tproxy.XXXXXX\n").stdout.strip()
        shared.validate_directory(directory)
        inode = tun.directory_identity(device, directory)
        device.write(directory + "/owner", token)
        owner_written = True
        for name, binary in [("rust", args.rust_binary), ("go", args.go_binary),
                             ("probe", args.probe_binary), ("timer", args.timeout_binary)]:
            device.upload(binary, f"{directory}/{name}")
        device.run(shlex.join(["chmod", "711", directory]) + "\n" +
                   shlex.join(["chmod", "755", *[f"{directory}/{name}" for name in ["rust", "go", "probe", "timer"]]]))
        run_cases(device, directory)
    finally:
        stage_error = sys.exc_info()[1]
        device.deadline = max(device.deadline, time.monotonic() + 90)
        try:
            require(tun.host_network_snapshot(device) == baseline, "startup fixture changed parent networking")
            require(device.cleanup_ok and directory is not None, "startup namespace cleanup did not complete")
            tun.cleanup_directory(device, directory, inode, token, owner_written=owner_written)
            emit(status="passed", case="startup-cleanup-and-parent-network-preserved")
        except Exception as error:
            device.cleanup_ok = False
            emit(status="failed", case="startup-cleanup-incomplete-private-directory-preserved", directory=directory,
                 reason=str(error), stage_reason=str(stage_error) if stage_error is not None else None)
            message = "startup cleanup failed: " + str(error)
            if stage_error is not None:
                message = f"startup stage failed: {stage_error}; " + message
            raise InteropError(message) from (stage_error if stage_error is not None else error)


if __name__ == "__main__":
    try:
        main()
    except (InteropError, OSError, ValueError, tun.subprocess.SubprocessError) as error:
        emit(status="failed", reason=str(error))
        raise SystemExit(1)
