#!/usr/bin/env python3
"""Default-budget, owned-loopback process capacity and sampled RSS probe.

Uses a prebuilt Rust core. Fixed lanes exercise TCP256, UDP64, mixed192+64
and eight health requests twice in the same process. This is not a throughput,
Go-equivalence, encrypted-proxy, transparent-path or router acceptance tool.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import platform
import resource
import select
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlencode

from connection_interop import (SNAPSHOT_FIELDS, configuration, unsigned,
                                validate_tracker)
from controller_interop import read_head, request
from tcp_interop import Candidate, binary_path, exact, free_port, request_tunnel, require
from udp_interop import Association, EchoEndpoint

PAYLOAD_BYTES = 8192
SAMPLE_INTERVAL = .1
MAX_SAMPLES = 2048
MAX_TRACKERS = 256
IO_TIMEOUT = 3.0
OBSERVE_TIMEOUT = 8.0
BASELINE_SECONDS = .5
FULL_SECONDS = 2.2
AFTER_SECONDS = .5
LANES = (("tcp256", 256, 0), ("udp64", 0, 64), ("mixed192+64", 192, 64), ("health8", 0, 0))


def parse_rss_kib(text):
    require(isinstance(text, str) and len(text) <= 128 and text.isascii(),
            "RSS output is not bounded ASCII")
    value = text.strip()
    require(value.isdecimal() and value != "", "RSS output is not one unsigned integer")
    number = int(value)
    require(0 < number <= ((1 << 64) - 1) // 1024, "RSS KiB is out of byte range")
    return number


def validate_snapshot(value, expected, totals):
    require(isinstance(value, dict) and set(value) == SNAPSHOT_FIELDS,
            "connection snapshot fields differ")
    require(all(unsigned(value[key]) for key in ("uploadTotal", "downloadTotal", "memory")),
            "connection counters or cached memory are invalid")
    require((value["uploadTotal"], value["downloadTotal"]) == totals,
            "cumulative payload counters differ")
    require(isinstance(expected, dict) and len(expected) <= MAX_TRACKERS,
            "expected connection collection exceeds its bound")
    entries = value["connections"]
    if not expected:
        require(entries is None, "released connections must be null")
        return set()
    require(isinstance(entries, list) and len(entries) == len(expected),
            "live connection count differs")
    observed, identities = {}, set()
    for entry in entries:
        validate_tracker(entry, network=None)
        metadata = entry["metadata"]
        key = metadata["network"], int(metadata["sourcePort"])
        require(key not in observed, "duplicate tracked source")
        require(entry["id"] not in identities, "duplicate tracked identity")
        identities.add(entry["id"])
        observed[key] = {"destination_port": int(metadata["destinationPort"]),
                         "upload": entry["upload"], "download": entry["download"]}
    require(observed == expected, "connection sources, destinations or payload counters differ")
    return identities


def sha256(path):
    with Path(path).open("rb") as reader:
        return hashlib.file_digest(reader, "sha256").hexdigest()


def failure(error):
    return {"type": type(error).__name__, "errno": getattr(error, "errno", None),
            "error": str(error)[:512]}


class RssSampler:
    """One bounded observer thread; samples only the owned live core PID."""
    def __init__(self, process):
        self.process = process
        self.samples = []
        self.error = None
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.current = (0, "startup")
        self.thread = None

    def __enter__(self):
        self.thread = threading.Thread(target=self.run, name="capacity-rss-observer")
        self.thread.start()
        return self

    def run(self):
        try:
            while not self.stop.is_set():
                require(self.process.poll() is None, "owned core exited while sampling RSS")
                with self.lock:
                    phase = self.current
                started = time.monotonic_ns()
                result = subprocess.run(["ps", "-o", "rss=", "-p", str(self.process.pid)],
                                        capture_output=True, text=True, timeout=1, check=True)
                rss = parse_rss_kib(result.stdout) * 1024
                ended = time.monotonic_ns()
                with self.lock:
                    require(len(self.samples) < MAX_SAMPLES, "RSS sample budget exhausted")
                    stable = phase == self.current
                    self.samples.append({"started_ns": started, "ended_ns": ended,
                                         "phase": phase[1] if stable else "transition",
                                         "phase_id": phase[0] if stable else None,
                                         "rss_bytes": rss})
                self.stop.wait(SAMPLE_INTERVAL)
        except BaseException as error:
            with self.lock:
                self.error = failure(error)
            self.stop.set()

    def check(self):
        with self.lock:
            require(self.error is None, "RSS sampler failed: " + str(self.error))

    def window(self, name, duration):
        self.check()
        with self.lock:
            self.current = self.current[0] + 1, name
            phase_id = self.current[0]
            started_ns = time.monotonic_ns()
        started = time.monotonic()
        while time.monotonic() - started < duration:
            self.check()
            require(self.process.poll() is None, "owned core exited during RSS window")
            time.sleep(min(.05, max(0, duration - (time.monotonic() - started))))
        self.check()
        with self.lock:
            ended_ns = time.monotonic_ns()
            self.current = self.current[0] + 1, "between-windows"
            values = [dict(row) for row in self.samples if row["phase_id"] == phase_id]
        require(len(values) >= 2, "RSS window has fewer than two complete samples")
        boundaries = [started_ns] + [row["ended_ns"] for row in values] + [ended_ns]
        return {"phase": name, "minimum_window_seconds": duration,
                "window_started_ns": started_ns, "window_ended_ns": ended_ns,
                "sample_count": len(values), "sampled_peak_rss_bytes": max(row["rss_bytes"] for row in values),
                "minimum_rss_bytes": min(row["rss_bytes"] for row in values),
                "last_rss_bytes": values[-1]["rss_bytes"],
                "maximum_sample_gap_ns": max(b - a for a, b in zip(boundaries, boundaries[1:])),
                "samples": values}

    def __exit__(self, exception_type, *_):
        self.stop.set()
        if self.thread is not None:
            self.thread.join(2)
            require(not self.thread.is_alive(), "RSS observer did not stop")
        if exception_type is None:
            self.check()


@contextmanager
def listener():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as origin:
        origin.bind(("127.0.0.1", 0))
        origin.listen(8)
        origin.settimeout(IO_TIMEOUT)
        yield origin


def api_snapshot(api):
    response = request(api, "GET", "/connections")
    require(response.status == 200,
            f"connection observer HTTP {response.status}: "
            + response.body[:256].decode("utf-8", errors="replace"))
    return response.json()


def observe(candidate, api, expected, totals):
    deadline = time.monotonic() + OBSERVE_TIMEOUT
    while True:
        require(candidate.process.poll() is None, "owned core exited during observation")
        value = api_snapshot(api)
        try:
            identities = validate_snapshot(value, expected, totals)
            return value, identities
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.02)


def defaults(candidate, api):
    deadline = time.monotonic() + OBSERVE_TIMEOUT
    while True:
        require(candidate.process.poll() is None, "owned core exited before API readiness")
        try:
            response = request(api, "GET", "/configs")
            require(response.status == 200, "config observer was unavailable")
            value = response.json().get("runtime")
            require(isinstance(value, dict), "effective runtime defaults missing")
            wanted = {"tcp-max-connections": 256, "udp-max-connections": 64,
                      "health-check-concurrency": 8}
            require(all(type(value.get(key)) is int and value[key] == number for key, number in wanted.items()),
                    "effective runtime defaults differ")
            return wanted
        except (OSError, AssertionError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(.02)


def compact_snapshot(value):
    entries = value["connections"]
    return {"uploadTotal": value["uploadTotal"], "downloadTotal": value["downloadTotal"],
            "cached_api_memory_bytes": value["memory"],
            # Connection IDs are compared internally. Store their hashes rather
            # than writing UUIDs into diagnostic artifacts.
            "connections": None if entries is None else sorted([
                {"id_sha256": hashlib.sha256(entry["id"].encode()).hexdigest(),
                 "network": entry["metadata"]["network"],
                 "source_port": int(entry["metadata"]["sourcePort"]),
                 "destination_port": int(entry["metadata"]["destinationPort"]),
                 "upload": entry["upload"], "download": entry["download"]}
                for entry in entries], key=lambda row: (row["network"], row["source_port"]))}


def payload(lane, cycle, index, network):
    prefix = f"capacity:{lane}:{cycle}:{network}:{index}:".encode()
    return (prefix + bytes(range(251)) * (PAYLOAD_BYTES // 251 + 1))[:PAYLOAD_BYTES]


def open_tcp(port, origin):
    client = socket.create_connection(("127.0.0.1", port), timeout=IO_TIMEOUT)
    upstream = None
    try:
        client.settimeout(IO_TIMEOUT)
        reply = request_tunnel(client, "socks5", "127.0.0.1", origin.getsockname()[1], b"", half_close=False)
        require(reply["accepted"], "valid capacity TCP tunnel was rejected")
        upstream, peer = origin.accept()
        require(peer[0] == "127.0.0.1", "capacity upstream escaped loopback")
        upstream.settimeout(IO_TIMEOUT)
        return client, upstream
    except BaseException:
        client.close()
        if upstream is not None:
            upstream.close()
        raise


def transfer_tcp(pair, data):
    client, upstream = pair
    client.sendall(data)
    require(exact(upstream, len(data)) == data, "capacity TCP upload changed")
    upstream.sendall(data)
    require(exact(client, len(data)) == data, "capacity TCP download changed")


def close_tcp(pair):
    client, upstream = pair
    try:
        client.shutdown(socket.SHUT_WR)
        require(upstream.recv(1) == b"", "capacity TCP write EOF was lost")
        upstream.shutdown(socket.SHUT_WR)
        require(client.recv(1) == b"", "capacity TCP reply EOF was lost")
    finally:
        client.close()
        upstream.close()


def reject_tcp(port):
    with socket.create_connection(("127.0.0.1", port), timeout=IO_TIMEOUT) as stream:
        stream.settimeout(IO_TIMEOUT)
        try:
            stream.sendall(b"\x05\x01\x00")
            require(stream.recv(1) == b"", "over-capacity TCP reached negotiation")
        except (ConnectionResetError, BrokenPipeError):
            pass


def reject_udp(port):
    with Association(port, allow_reject=True) as extra:
        require(not extra.accepted, "over-capacity UDP association was accepted")


def run_data_cycles(candidate, api, sampler, lane, tcp_count, udp_count, evidence):
    cumulative = 0
    previous_ids = set()
    with listener() as origin, EchoEndpoint() as udp_origin:
        # Fixture-only queue preparation; the candidate's configured defaults
        # and all functional admission/payload requests remain untouched.
        for option in (socket.SO_SNDBUF, socket.SO_RCVBUF):
            if udp_origin.socket.getsockopt(socket.SOL_SOCKET, option) < 2 * 65536:
                udp_origin.socket.setsockopt(socket.SOL_SOCKET, option, 2 * 65536)
        for cycle in range(2):
            row = {"cycle": cycle + 1, "tcp": tcp_count, "udp": udp_count,
                   "tcp_control_owners": tcp_count + udp_count,
                   "expected_live_trackers": tcp_count + udp_count, "completed": False}
            evidence["cycles"].append(row)
            pairs, associations, expected = [], [], {}
            udp_before = udp_origin.count()
            try:
                for index in range(tcp_count):
                    pair = open_tcp(candidate.port, origin)
                    pairs.append(pair)
                    data = payload(lane, cycle, index, "tcp")
                    transfer_tcp(pair, data)
                    expected["tcp", pair[0].getsockname()[1]] = {
                        "destination_port": origin.getsockname()[1], "upload": len(data), "download": len(data)}
                    cumulative += len(data)
                for index in range(udp_count):
                    association = Association(candidate.port)
                    association.__enter__()
                    associations.append(association)
                    data = payload(lane, cycle, index, "udp")
                    association.exchange(udp_origin, data)
                    require(association.unexpected_relay_packets == 0, "capacity UDP received a foreign relay packet")
                    expected["udp", association.socket.getsockname()[1]] = {
                        "destination_port": udp_origin.port, "upload": len(data), "download": len(data)}
                    cumulative += len(data)
                snapshot, identities = observe(candidate, api, expected, (cumulative, cumulative))
                require(not identities.intersection(previous_ids), "released tracking identities were reused")
                previous_ids.update(identities)
                row["live_identity_sha256"] = sorted(hashlib.sha256(identity.encode()).hexdigest()
                                                       for identity in identities)
                row["cached_api_memory_before_full_bytes"] = snapshot["memory"]
                row["full"] = sampler.window(f"cycle-{cycle + 1}-full", FULL_SECONDS)
                snapshot, _ = observe(candidate, api, expected, (cumulative, cumulative))
                row["cached_api_memory_after_full_bytes"] = snapshot["memory"]
                row["full_tracking"] = compact_snapshot(snapshot)
                if tcp_count + udp_count == 256:
                    reject_tcp(candidate.port)
                    row["over_capacity_rejection"] = "tcp-before-negotiation"
                else:
                    reject_udp(candidate.port)
                    row["over_capacity_rejection"] = "udp-associate-status"
                # Existing owners must still carry a single additional payload
                # after the rejected request; the counter expectation advances.
                for index, pair in enumerate(pairs):
                    data = payload(lane, cycle, index, "tcp-after-rejection")
                    transfer_tcp(pair, data)
                    expected["tcp", pair[0].getsockname()[1]]["upload"] += len(data)
                    expected["tcp", pair[0].getsockname()[1]]["download"] += len(data)
                    cumulative += len(data)
                for index, association in enumerate(associations):
                    data = payload(lane, cycle, index, "udp-after-rejection")
                    association.exchange(udp_origin, data)
                    expected["udp", association.socket.getsockname()[1]]["upload"] += len(data)
                    expected["udp", association.socket.getsockname()[1]]["download"] += len(data)
                    cumulative += len(data)
                snapshot, after_ids = observe(candidate, api, expected, (cumulative, cumulative))
                require(after_ids == identities, "a live source tracking identity changed")
                row["after_rejection_tracking"] = compact_snapshot(snapshot)
                require(udp_origin.count() - udp_before == udp_count * 2,
                        "UDP origin functional request ledger differs")
                row["udp_origin_datagrams"] = udp_origin.count() - udp_before
                row["functional_payload_bytes_per_direction"] = (tcp_count + udp_count) * PAYLOAD_BYTES * 2
                row["cumulative_payload_bytes_per_direction"] = cumulative
                for pair in pairs:
                    close_tcp(pair)
                require(all(client.fileno() == upstream.fileno() == -1 for client, upstream in pairs),
                        "TCP fixture retained an open endpoint after release")
                row["fixture_tcp_peers_after_release"] = 0
                pairs.clear()
                for association in associations:
                    association.__exit__(None, None, None)
                require(all(association.control is None and association.socket is None
                            for association in associations), "UDP fixture retained an association after release")
                row["fixture_udp_associations_after_release"] = 0
                associations.clear()
                empty, _ = observe(candidate, api, {}, (cumulative, cumulative))
                row["active_trackers_after_release"] = 0
                row["released_tracking"] = compact_snapshot(empty)
                row["cached_api_memory_after_release_bytes"] = empty["memory"]
                row["after"] = sampler.window(f"cycle-{cycle + 1}-after", AFTER_SECONDS)
                row["completed"] = True
            finally:
                for pair in pairs:
                    pair[0].close()
                    pair[1].close()
                for association in associations:
                    association.__exit__(None, None, None)
    evidence["cumulative_payload_bytes_per_direction"] = cumulative


def delay_request(api, origin_port, path):
    query = urlencode({"url": f"http://127.0.0.1:{origin_port}{path}", "timeout": 5000})
    return request(api, "GET", "/proxies/DIRECT/delay?" + query)


def run_health_cycles(candidate, api, sampler, evidence):
    with listener() as origin, ThreadPoolExecutor(max_workers=8, thread_name_prefix="capacity-health-client") as workers:
        origin_port = origin.getsockname()[1]
        for cycle in range(2):
            row = {"cycle": cycle + 1, "health_requests": 8, "completed": False}
            evidence["cycles"].append(row)
            held, futures = [], []
            try:
                for index in range(8):
                    path = f"/capacity-health-{cycle}-{index}"
                    futures.append(workers.submit(delay_request, api, origin_port, path))
                paths = set()
                deadline = time.monotonic() + IO_TIMEOUT
                for _ in range(8):
                    origin.settimeout(max(.001, deadline - time.monotonic()))
                    stream, peer = origin.accept()
                    held.append(stream)
                    require(peer[0] == "127.0.0.1", "health origin escaped loopback")
                    line = read_head(stream).split(b"\r\n", 1)[0].decode("ascii").split()
                    require(len(line) == 3 and line[0] == "HEAD", "capacity health request was not HEAD")
                    require(line[1] not in paths, "health origin received a duplicate path")
                    paths.add(line[1])
                require(paths == {f"/capacity-health-{cycle}-{index}" for index in range(8)},
                        "health origin request set differs")
                observe(candidate, api, {}, (0, 0))
                rejected = delay_request(api, origin_port, f"/capacity-health-rejected-{cycle}")
                require(rejected.status == 503, "ninth health request did not fail fast")
                require(rejected.json() == {"message": "Health check capacity exhausted"},
                        "ninth health request was rejected by the wrong resource boundary")
                readable, _, _ = select.select([origin], [], [], .15)
                require(not readable, "rejected health request reached the origin")
                row["over_capacity_status"] = rejected.status
                row["over_capacity_message"] = rejected.json()["message"]
                row["origin_head_requests"] = len(paths)
                row["origin_head_paths"] = sorted(paths)
                snapshot, _ = observe(candidate, api, {}, (0, 0))
                row["after_rejection_tracking"] = compact_snapshot(snapshot)
                require(all(not future.done() for future in futures),
                        "an admitted health request completed before its origin was released")
                row["full"] = sampler.window(f"cycle-{cycle + 1}-full", FULL_SECONDS)
                snapshot, _ = observe(candidate, api, {}, (0, 0))
                row["cached_api_memory_after_full_bytes"] = snapshot["memory"]
                row["full_tracking"] = compact_snapshot(snapshot)
                require(all(not future.done() for future in futures),
                        "an admitted health request expired during the full window")
                for stream in held:
                    stream.sendall(b"HTTP/1.1 204 Capacity\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    stream.close()
                require(all(stream.fileno() == -1 for stream in held),
                        "health fixture retained an origin socket after release")
                row["fixture_health_peers_after_release"] = 0
                held.clear()
                delays = []
                for future in futures:
                    response = future.result(timeout=IO_TIMEOUT)
                    require(response.status == 200, "admitted health request failed")
                    delay = response.json().get("delay")
                    require(type(delay) is int and delay > 0, "health response lacks nonzero delay")
                    delays.append(delay)
                row["completed_requests"] = len(delays)
                row["delays_ms"] = delays
                row["delays_include_forced_origin_hold"] = True
                row["minimum_forced_hold_seconds"] = FULL_SECONDS
                snapshot, _ = observe(candidate, api, {}, (0, 0))
                row["released_tracking"] = compact_snapshot(snapshot)
                row["active_trackers_after_release"] = 0
                row["after"] = sampler.window(f"cycle-{cycle + 1}-after", AFTER_SECONDS)
                row["completed"] = True
            finally:
                for stream in held:
                    stream.close()
                for future in futures:
                    if not future.done():
                        future.cancel()


def run_lane(binary, lane, tcp_count, udp_count):
    evidence = {"lane": lane, "cycles": [], "passed": False, "failure": None,
                "functional_action_retries": 0, "rss": {"command": ["ps", "-o", "rss=", "-p", "owned-core-pid"],
                "source_unit": "KiB", "stored_unit": "bytes", "interval_seconds": SAMPLE_INTERVAL,
                "max_samples": MAX_SAMPLES, "metric": "sampled RSS, not HWM or true peak"}}
    candidate = None
    sampler = None
    try:
        api = free_port()
        for _ in range(32):
            mixed = free_port()
            if mixed != api:
                break
        else:
            raise AssertionError("distinct synthetic listener allocation exhausted")
        config = configuration(api, mixed)
        require("runtime" not in config, "probe must not override product runtime defaults")
        candidate = Candidate("rust", binary, mixed, json.dumps(config))
        with candidate:
            evidence["pid"] = candidate.process.pid
            evidence["effective_defaults"] = defaults(candidate, api)
            observe(candidate, api, {}, (0, 0))
            with RssSampler(candidate.process) as sampler:
                evidence["baseline"] = sampler.window("baseline", BASELINE_SECONDS)
                if lane == "health8":
                    run_health_cycles(candidate, api, sampler, evidence)
                else:
                    run_data_cycles(candidate, api, sampler, lane, tcp_count, udp_count, evidence)
        require(candidate.process.returncode == 0, "capacity core did not exit normally")
        evidence["passed"] = True
    except Exception as error:
        evidence["failure"] = failure(error)
    finally:
        if candidate is not None and hasattr(candidate, "process"):
            evidence["core_returncode"] = candidate.process.returncode
        if sampler is not None:
            with sampler.lock:
                evidence["rss"]["samples"] = list(sampler.samples)
                evidence["rss"]["sampler_error"] = sampler.error
            evidence["rss"]["sample_count"] = len(evidence["rss"]["samples"])
            if evidence["rss"]["samples"]:
                samples = evidence["rss"]["samples"]
                evidence["rss"]["sampled_peak_rss_bytes"] = max(row["rss_bytes"] for row in samples)
                evidence["rss"]["maximum_sample_gap_ns"] = max(
                    (b["ended_ns"] - a["ended_ns"] for a, b in zip(samples, samples[1:])), default=0)
                evidence["rss"]["observed_span_ns"] = samples[-1]["ended_ns"] - samples[0]["started_ns"]
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", required=True, type=binary_path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = {"schema_version": 1,
              "host": {"os": platform.system(), "architecture": platform.machine(),
                       "python": platform.python_version()},
              "scope": "Rust-only default budgets on owned loopback DIRECT traffic and health HEAD",
              "limitations": "not Go equivalence, throughput, allocations, encrypted/transparent traffic, router capacity, RSS reclaim guarantee or long stability",
              "binary": {"path": str(args.rust_binary), "sha256": sha256(args.rust_binary), "bytes": args.rust_binary.stat().st_size},
              "functional_action_retries": 0, "planned_lanes": 4, "lanes": [], "failures": []}
    with args.output.open("x", encoding="utf-8") as output:
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            result["inherited_nofile"] = {"soft": soft, "hard": hard, "minimum_required_soft": 2048,
                                          "changed_by_probe": False}
            require(soft == resource.RLIM_INFINITY or soft >= 2048,
                    "file descriptor soft limit is below 2048; probe does not shrink lanes or change limits")
            for lane, tcp_count, udp_count in LANES:
                evidence = run_lane(args.rust_binary, lane, tcp_count, udp_count)
                result["lanes"].append(evidence)
                print(json.dumps({"kind": "PASS" if evidence["passed"] else "FAIL", "lane": lane,
                                  "failure": evidence["failure"]}), flush=True)
            result["binary_unchanged"] = sha256(args.rust_binary) == result["binary"]["sha256"]
            require(result["binary_unchanged"], "core binary changed during the probe")
        except Exception as error:
            result["failures"].append(failure(error))
        finally:
            result["passed_lanes"] = sum(lane["passed"] for lane in result["lanes"])
            result["complete_without_failure"] = (result["passed_lanes"] == 4 and not result["failures"]
                                                   and result.get("binary_unchanged", False))
            output.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
            output.flush()
    print(json.dumps({"kind": "SUMMARY", "passed_lanes": result["passed_lanes"],
                      "complete_without_failure": result["complete_without_failure"]}), flush=True)
    return 0 if result["complete_without_failure"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
