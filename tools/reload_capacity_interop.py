#!/usr/bin/env python3
"""Rust-only native runtime budget reload checks on synthetic loopback.

No Go comparison is made: runtime capacity JSON is a Rust extension. Each
functional handshake, datagram and delay request is issued once. Only initial
independent health-nonce readiness and read-only release/view observation repeat.
TCP and UDP admission use separate processes so TCP quota cannot mask UDP quota.
Health single-node requests fail fast; only group delay waits for shared capacity.
"""
from __future__ import annotations

import argparse
import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import http.client as clientlib
import json
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode

from controller_interop import MAX_BODY, Response, TOKEN, named_path, read_head
import reload_http_interop as http
from reload_signal_interop import IO_TIMEOUT, Origin
from tcp_interop import AUTH_PASS, AUTH_USER, Checks, EchoEndpoint, binary_path, emit, free_port, require
from udp_interop import Association, EchoEndpoint as UdpEcho

LIMIT_KEYS = ("tcp-max-connections", "udp-max-connections", "health-check-concurrency")
MAXIMA = (256, 64, 8)
PLANNED_CASES = 4
OBSERVE_TIMEOUT = 8.0
NO_ADMISSION_WINDOW = .15
MIN_HEALTH_DWELL = .005


def configuration(mixed, api, health, disabled):
    config = http.configuration(mixed, api, health, disabled, "initial")
    config["authentication"] = [AUTH_USER + ":" + AUTH_PASS]
    return capacity_configuration(config, 32, 8, 2, "initial")


def capacity_configuration(current, tcp, udp, health, stage):
    limits = (tcp, udp, health)
    require(all(type(value) is int and 1 <= value <= maximum
                for value, maximum in zip(limits, MAXIMA)), "capacity fixture limits are invalid")
    updated = copy.deepcopy(current)
    updated["runtime"] = dict(zip(LIMIT_KEYS, limits))
    updated["proxy-groups"][0]["name"] = "capacity-" + stage
    return updated


def assert_runtime(actual, config):
    runtime = actual.get("runtime", {})
    for key in LIMIT_KEYS:
        value = runtime.get(key)
        require(type(value) is int and value == config["runtime"][key],
                "effective runtime " + key + " differs")


def commit(candidate, config):
    http.put(candidate, payload=config)
    assert_runtime(http.view(candidate), config)


def wait_runtime(candidate, config):
    deadline = time.monotonic() + OBSERVE_TIMEOUT
    while time.monotonic() < deadline:
        candidate.assert_alive()
        actual = http.view(candidate)
        if all(actual.get("runtime", {}).get(key) == config["runtime"][key] for key in LIMIT_KEYS):
            assert_runtime(actual, config)
            return
        time.sleep(.01)
    raise AssertionError("effective runtime observation exceeded its bound")


def wait_connections(candidate, network, target, count):
    deadline = time.monotonic() + OBSERVE_TIMEOUT
    while time.monotonic() < deadline:
        candidate.assert_alive()
        response = http.request(candidate.api, "GET", "/connections")
        require(response.status == 200, "connection release observation unavailable")
        records = response.json().get("connections") or []
        require(isinstance(records, list) and len(records) <= 256, "connection observation exceeds fixture bound")
        matching = [row for row in records
                    if row.get("metadata", {}).get("network") == network
                    and row.get("metadata", {}).get("destinationPort") == str(target)]
        if len(matching) == count:
            return
        time.sleep(.01)
    raise AssertionError("connection release observation exceeded its bound")


def reject_tcp(candidate):
    candidate.assert_alive()
    stream = socket.create_connection(("127.0.0.1", candidate.tunnel_port), timeout=IO_TIMEOUT)
    try:
        stream.settimeout(IO_TIMEOUT)
        try:
            stream.sendall(b"\x05\x01\x02")
            require(stream.recv(1) == b"", "over-capacity TCP connection reached protocol negotiation")
        except (ConnectionResetError, BrokenPipeError):
            pass
    finally:
        stream.close()


def reject_udp(candidate):
    with Association(candidate.tunnel_port, authenticated=True, allow_reject=True) as association:
        require(not association.accepted, "over-capacity UDP association was accepted")


def redact(text):
    for value in (AUTH_USER, AUTH_PASS):
        text = text.replace(value, "[synthetic-credential]")
    return http.redact(text)


@contextmanager
def fixture(binary, directory, *, limits=(32, 8, 2)):
    candidate = None
    try:
        with ExitStack() as stack:
            health = stack.enter_context(EchoEndpoint())
            origin = stack.enter_context(Origin())
            disabled = stack.enter_context(socket.socket())
            disabled.bind(("127.0.0.1", 0))
            directory.mkdir(parents=True, mode=0o700)
            config = configuration(free_port(), free_port(), health.port, disabled.getsockname()[1])
            config = capacity_configuration(config, *limits, "initial")
            candidate = http.HttpCandidate("rust", binary, config, directory, health.port,
                                           disabled.getsockname()[1])
            stack.enter_context(candidate)
            candidate.tunnel_port = config["mixed-port"]
            http.ready(candidate, config)
            wait_connections(candidate, "tcp", health.port, 0)
            assert_runtime(http.view(candidate), config)
            yield candidate, config, origin
        require(candidate.process.poll() == 0, "capacity fixture did not stop successfully")
        require(redact(candidate.logs()) == candidate.logs(), "capacity logs disclosed synthetic credentials")
    except (AssertionError, OSError, ValueError, clientlib.HTTPException, subprocess.SubprocessError, RuntimeError):
        if candidate is not None and getattr(candidate, "output", None) is not None:
            emit("DIAGNOSTIC", engine="rust", log_tail=redact(candidate.logs())[-4096:])
        raise


def tcp_limits(binary, directory):
    with fixture(binary, directory, limits=(2, 8, 2)) as (candidate, current, origin), ExitStack() as held:
        first = held.enter_context(http.direct(origin, candidate, current))
        second = held.enter_context(http.direct(origin, candidate, current))
        wait_connections(candidate, "tcp", origin.port, 2)
        shrunk = capacity_configuration(current, 1, 8, 2, "tcp-shrink")
        commit(candidate, shrunk)
        first.transfer(b"functional:old-tcp-first-after-shrink")
        second.transfer(b"functional:old-tcp-second-after-shrink")
        reject_tcp(candidate)
        first.half_close()
        first.__exit__(None, None, None)
        wait_connections(candidate, "tcp", origin.port, 1)
        reject_tcp(candidate)  # in_use == limit still cannot admit.
        second.half_close()
        second.__exit__(None, None, None)
        wait_connections(candidate, "tcp", origin.port, 0)
        third = held.enter_context(http.direct(origin, candidate, shrunk))
        third.transfer(b"functional:below-shrunk-tcp-limit")
        expanded = capacity_configuration(shrunk, 3, 8, 2, "tcp-grow")
        commit(candidate, expanded)
        fourth = held.enter_context(http.direct(origin, candidate, expanded))
        fifth = held.enter_context(http.direct(origin, candidate, expanded))
        fourth.transfer(b"functional:expanded-tcp-fourth")
        fifth.transfer(b"functional:expanded-tcp-fifth")
        wait_connections(candidate, "tcp", origin.port, 3)
        reject_tcp(candidate)


def udp_limits(binary, directory):
    with fixture(binary, directory, limits=(32, 2, 2)) as (candidate, current, _), \
         UdpEcho() as origin, ExitStack() as held:
        first = held.enter_context(Association(candidate.tunnel_port, authenticated=True))
        second = held.enter_context(Association(candidate.tunnel_port, authenticated=True))
        first.exchange(origin, b"functional:old-udp-first")
        second.exchange(origin, b"functional:old-udp-second")
        shrunk = capacity_configuration(current, 32, 1, 2, "udp-shrink")
        commit(candidate, shrunk)
        first.exchange(origin, b"functional:old-udp-first-after-shrink")
        second.exchange(origin, b"functional:old-udp-second-after-shrink")
        reject_udp(candidate)
        first.__exit__(None, None, None)
        wait_connections(candidate, "udp", origin.port, 1)
        reject_udp(candidate)
        second.__exit__(None, None, None)
        wait_connections(candidate, "udp", origin.port, 0)
        third = held.enter_context(Association(candidate.tunnel_port, authenticated=True))
        third.exchange(origin, b"functional:below-shrunk-udp-limit")
        expanded = capacity_configuration(shrunk, 32, 3, 2, "udp-grow")
        commit(candidate, expanded)
        fourth = held.enter_context(Association(candidate.tunnel_port, authenticated=True))
        fifth = held.enter_context(Association(candidate.tunnel_port, authenticated=True))
        fourth.exchange(origin, b"functional:expanded-udp-fourth")
        fifth.exchange(origin, b"functional:expanded-udp-fifth")
        reject_udp(candidate)


def delay_request(candidate, origin_port, path, sent, *, group=None):
    query = urlencode({"url": f"http://127.0.0.1:{origin_port}{path}", "timeout": 5000})
    connection = clientlib.HTTPConnection("127.0.0.1", candidate.api, timeout=6)
    try:
        route = named_path("group", group, "delay") if group is not None else "/proxies/DIRECT/delay"
        connection.request("GET", route + "?" + query,
                           headers={"Authorization": "Bearer " + TOKEN, "Connection": "close"})
        sent.set()
        with connection.getresponse() as response:
            data = response.read(MAX_BODY + 1)
            return Response(response.status, dict(response.getheaders()), data)
    finally:
        connection.close()


def accept_head(origin):
    stream, peer = origin.listener.accept()
    try:
        require(peer[0] == "127.0.0.1", "health origin peer escaped loopback")
        stream.settimeout(IO_TIMEOUT)
        parts = read_head(stream).split(b"\r\n", 1)[0].decode("ascii").split()
        require(len(parts) == 3 and parts[0] == "HEAD", "health capacity probe was not HEAD")
        return parts[1], stream
    except BaseException:
        stream.close()
        raise


def release_head(stream):
    try:
        stream.sendall(b"HTTP/1.1 204 Fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    finally:
        stream.close()


def release_probe(label, stream, accepted_at, future, *, group=False):
    # Single-node delay rejects a successful sub-millisecond probe as delay=0.
    # Give this synthetic origin a nonzero delay without repeating any request.
    remaining = MIN_HEALTH_DWELL - (time.monotonic() - accepted_at)
    if remaining > 0:
        time.sleep(remaining)
    dwell = round(time.monotonic() - accepted_at, 6)
    status, body = None, ""
    try:
        release_head(stream)
        response = future.result(timeout=6)
        status = response.status
        body = redact(getattr(response, "body", b"").decode("utf-8", errors="replace"))[:256]
        (require_group_delay if group else require_delay)(response)
    except Exception as error:
        detail = redact(str(error))[:256]
        emit("HEALTH_PROBE_RESULT", label=label, status=status, body=body,
             origin_dwell_seconds=dwell, success=False, error=detail)
        raise AssertionError(f"health probe {label!r} status={status!r} body={body!r} "
                             f"origin_dwell_seconds={dwell:.6f}: {detail!r}") from error
    emit("HEALTH_PROBE_RESULT", label=label, status=status, body=body,
         origin_dwell_seconds=dwell, success=True)


def require_no_head(origin):
    readable, _, _ = select.select([origin.listener], [], [], NO_ADMISSION_WINDOW)
    require(not readable, "health request bypassed the shared shrunken budget")


def require_delay(response):
    require(response.status == 200, "admitted health capacity probe failed")
    delay = response.json().get("delay")
    require(type(delay) is int and delay >= 0, "health response lacks a real delay result")


def require_single_rejected(response):
    require(response.status == 503, "over-capacity single health probe did not fail fast")


def require_group_delay(response):
    require(response.status == 200, "admitted group capacity probe failed")
    delays = response.json()
    require(isinstance(delays, dict) and set(delays) == {"DIRECT"}
            and type(delays["DIRECT"]) is int and delays["DIRECT"] >= 0,
            "single-member group health response lacks its exact DIRECT result")


def health_limits(binary, directory):
    with fixture(binary, directory, limits=(32, 8, 2)) as (candidate, current, origin):
        current = capacity_configuration(current, 32, 8, 2, "health-direct-only")
        current["proxy-groups"][0]["proxies"] = ["DIRECT"]
        commit(candidate, current)
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix="capacity-delay") as workers:
            held, futures = {}, {}
            def launch(label, *, group=None):
                sent = threading.Event()
                futures[label] = workers.submit(delay_request, candidate, origin.port, label, sent, group=group)
                # This only confirms transmission, not server-side admission.
                require(sent.wait(IO_TIMEOUT), "health request was not sent within its bound")
            def accept(label=None):
                path, stream = accept_head(origin)
                if label is not None and path != label:
                    stream.close()
                    raise AssertionError("unexpected health capacity request reached origin")
                require(path not in held and path in futures, "duplicate or unknown health probe")
                held[path] = (stream, time.monotonic())
            def release(label, *, group=False):
                stream, accepted_at = held.pop(label)
                release_probe(label, stream, accepted_at, futures[label], group=group)
            try:
                launch("/old-a")
                launch("/old-b")
                accept()
                accept()
                shrunk = capacity_configuration(current, 32, 8, 1, "health-shrink")
                commit(candidate, shrunk)
                # Single probes deliberately fail fast at capacity. Only the
                # group endpoint queues shared-budget work across generations.
                launch("/over-limit-single")
                require_single_rejected(futures["/over-limit-single"].result(timeout=6))
                require_no_head(origin)
                launch("/queued-c", group=shrunk["proxy-groups"][0]["name"])
                require_no_head(origin)
                release("/old-a")
                require_no_head(origin)  # one old probe still occupies the new limit.
                expanded = capacity_configuration(shrunk, 32, 8, 3, "health-grow")
                commit(candidate, expanded)
                accept("/queued-c")
                launch("/new-d")
                accept("/new-d")
                for label in ["/old-b", "/queued-c", "/new-d"]:
                    release(label, group=label == "/queued-c")
                emit("CAPACITY_EVIDENCE", engine="rust", budget="health", old_new_generations_shared=True,
                     single_probe_over_capacity_status=503, queued_probe_endpoint="group delay",
                     group_members=["DIRECT"], transmission_is_admission_barrier=False,
                     negative_origin_observation_seconds=NO_ADMISSION_WINDOW,
                     minimum_origin_dwell_seconds=MIN_HEALTH_DWELL, functional_action_retries=0)
            finally:
                for stream, _ in held.values():
                    stream.close()


def combined_failure_and_hup(binary, directory):
    with fixture(binary, directory) as (candidate, current, origin), ExitStack() as held:
        updated = capacity_configuration(current, 2, 2, 1, "combined-put")
        commit(candidate, updated)
        first = held.enter_context(http.direct(origin, candidate, updated))
        second = held.enter_context(http.direct(origin, candidate, updated))
        by_signal = capacity_configuration(updated, 3, 3, 2, "combined-hup")
        candidate.hup(by_signal)
        wait_runtime(candidate, by_signal)
        third = held.enter_context(http.direct(origin, candidate, by_signal))
        third.transfer(b"functional:hup-capacity-expansion")
        original = (directory / "config.yaml").read_bytes()
        rejected = capacity_configuration(by_signal, 4, 4, 4, "rejected-provider")
        rejected["rule-providers"] = {"missing": {"type": "file", "behavior": "domain",
                                                  "format": "text", "path": "missing-provider.txt"}}
        rejected["rules"].insert(0, "RULE-SET,missing,DIRECT")
        http.put(candidate, payload=rejected, expected=503)
        assert_runtime(http.view(candidate), by_signal)
        require((directory / "config.yaml").read_bytes() == original, "rejected runtime PUT changed YAML")
        for tunnel, label in [(first, b"first"), (second, b"second"), (third, b"third")]:
            tunnel.transfer(b"functional:retained-after-rejected-capacity-" + label)
        reject_tcp(candidate)  # failed candidate must not expand the actual quota to four.


def summary(checks):
    value = {"planned_cases": PLANNED_CASES, "strict_passed": checks.passed,
             "strict_failed": checks.failed, "go_equivalence": False,
             "functional_action_retries": 0, "readiness_counted_as_strict": False,
             "udp_scope": "SOCKS5 associations", "health_scope": "single fail-fast and queued group delay across generations"}
    if checks.passed + checks.failed != PLANNED_CASES:
        value["strict_failed"] += 1
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", required=True, type=binary_path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    checks = Checks()
    emit("SCOPE", engine="rust", go_equivalence=False, planned_cases=PLANNED_CASES,
         endpoints="synthetic loopback only", functional_action_retries=0,
         readiness_counted_as_strict=False, udp_scope="SOCKS5 associations",
         negative_health_observation_seconds=NO_ADMISSION_WINDOW)
    with tempfile.TemporaryDirectory(prefix="mihomo-capacity-native-") as temporary:
        root = Path(temporary)
        for name, action in [
            ("tcp-shrink-old-tunnels-and-grow-admission", tcp_limits),
            ("udp-association-shrink-old-duplex-and-grow-admission", udp_limits),
            ("health-api-old-new-generation-shared-budget", health_limits),
            ("combined-put-sighup-and-rejected-preparation-retains-budget", combined_failure_and_hup),
        ]:
            try:
                checks.case("rust/" + name, lambda action=action, name=name: action(args.rust_binary, root / name))
            except (clientlib.HTTPException, RuntimeError) as error:
                checks.failed += 1
                emit("FAIL", case="rust/" + name, error=redact(str(error)))
    result = summary(checks)
    emit("SUMMARY", **result)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return int(bool(result["strict_failed"]))


if __name__ == "__main__":
    sys.exit(main())
