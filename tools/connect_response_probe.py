#!/usr/bin/env python3
"""Owned-loopback CONNECT response acceptance for prebuilt Rust and Go cores.

Rust follows the bounded CONNECT standard-extension contract. Fixed Go's
200-only behavior is observed separately; only the baseline is a joint check.
No user configuration, external endpoint, build or functional retry is used.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import select
import socket
import subprocess
import threading
import time

from go_loopback import GoLoopbackBridge
from tcp_interop import (Candidate, binary_path, configuration, connect, exact,
                         free_port, require, socks5_reply, socks_address)

IO_TIMEOUT = 4.0
# Fixed Go retries failed dials within one five-second context. Observing its
# final CLI outcome must allow that window; Rust keeps the four-second check.
GO_OBSERVATION_TIMEOUT = 8.0
MAX_BYTES = 65536
CLIENT_MARKER = b"connect-probe-client\x00\xff"
SERVER_EARLY = b"connect-probe-server-early\x00\xff"
SERVER_AFTER = b"connect-probe-after-half-close:"


@dataclass(frozen=True)
class Scenario:
    name: str
    head: bytes
    success: bool
    fragments: tuple[int, ...] = ()
    early: bytes = SERVER_EARLY
    joint: bool = False


def padded_head(length):
    prefix, suffix = b"HTTP/1.1 200 OK\r\nX-Pad: ", b"\r\n\r\n"
    require(length >= len(prefix) + len(suffix), "invalid synthetic head length")
    return prefix + b"x" * (length - len(prefix) - len(suffix)) + suffix


def scenarios():
    ok = b"HTTP/1.1 200 OK\r\n\r\n"
    info = b"HTTP/1.1 103 Early Hints\r\nLink: </synthetic>\r\n\r\n"
    cases = [Scenario("200-baseline", ok, True, early=b"", joint=True)]
    cases += [Scenario(f"status-{status}", f"HTTP/1.1 {status} Tunnel\r\n\r\n".encode(), True)
              for status in (201, 204, 299)]
    cases += [
        Scenario("100-then-200", b"HTTP/1.1 100 Continue\r\n\r\n" + ok, True),
        Scenario("103-then-201", info + b"HTTP/1.1 201 Tunnel\r\n\r\n", True),
        Scenario("eight-informational", info * 8 + ok, True),
        Scenario("fragmented-head-and-early", ok, True, (1, 12, len(ok) - 1, len(ok) + 5)),
        Scenario("coalesced-head-and-early", ok, True),
        Scenario("content-length-ignored", b"HTTP/1.1 204 Tunnel\r\nContent-Length: 99999\r\n\r\n", True),
        Scenario("invalid-content-length-ignored", b"HTTP/1.1 200 OK\r\nContent-Length: not-a-number\r\n\r\n", True),
        Scenario("transfer-encoding-ignored", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", True),
        Scenario("conflicting-body-framing-ignored", b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n", True),
        Scenario("head-exact-budget", padded_head(8192), True),
        Scenario("cumulative-head-exact-budget", info + padded_head(8192 - len(info)), True),
        Scenario("head-budget-excludes-early", padded_head(8192), True, early=SERVER_EARLY * 256),
        Scenario("101-rejected", b"HTTP/1.1 101 Switching Protocols\r\n\r\n", False),
        Scenario("100-then-101-rejected", b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n\r\n", False),
        Scenario("status-reason-control", b"HTTP/1.1 200 bad\x01reason\r\n\r\n", False),
        Scenario("407-rejected", b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", False),
        Scenario("malformed-status", b"HTTP/1.1 20x Invalid\r\n\r\n", False),
        Scenario("malformed-header", b"HTTP/1.1 200 OK\r\nNo-Colon\r\n\r\n", False),
        Scenario("invalid-field-name", b"HTTP/1.1 200 OK\r\nBad Name: value\r\n\r\n", False),
        Scenario("obsolete-fold", b"HTTP/1.1 200 OK\r\nX-Test: one\r\n two\r\n\r\n", False),
        Scenario("header-control", b"HTTP/1.1 200 OK\r\nX-Test: bad\x01value\r\n\r\n", False),
        Scenario("malformed-informational-header", b"HTTP/1.1 103 Hints\r\nNo-Colon\r\n\r\n" + ok, False),
        Scenario("head-over-budget", padded_head(8193), False),
        Scenario("cumulative-head-over-budget", info + padded_head(8193 - len(info)), False),
        Scenario("nine-informational", info * 9 + ok, False),
        Scenario("truncated-head", b"HTTP/1.1 200 OK\r\nX-Incomplete: value", False, early=b""),
    ]
    return cases


def ledger(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def sha256(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def failure(error):
    # Only generated fixture messages/OS errors reach here; wire heads and
    # configuration are never included in exception text or the output.
    return {"type": type(error).__name__, "errno": getattr(error, "errno", None),
            "message": str(error)[:256]}


def collect(stream):
    data = bytearray()
    while True:
        try:
            chunk = stream.recv(min(4096, MAX_BYTES + 1 - len(data)))
        except ConnectionResetError:
            return bytes(data), "reset"
        except socket.timeout:
            return bytes(data), "timeout"
        if not chunk:
            return bytes(data), "eof"
        data.extend(chunk)
        require(len(data) <= MAX_BYTES, "fixture byte budget exceeded")


class ConnectBackend:
    """Exactly one owned connection and thread, explicitly closed and joined."""
    def __init__(self, scenario):
        self.scenario = scenario
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.done = threading.Event()
        self.active = None
        self.evidence = {"connections": 0, "request_head": ledger(b""),
                         "before_response": ledger(b""), "after_response": ledger(b""),
                         "response_planned": ledger(scenario.head + scenario.early),
                         "response_sent_bytes": 0, "response_write_reset": False,
                         "terminal": None, "error": None}

    def __enter__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.target = None
        try:
            # Keep this target exclusively bound without listening. Even an
            # incorrect DIRECT fallback cannot reach another local service.
            self.target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.target.bind(("127.0.0.1", 0))
            self.target_port = self.target.getsockname()[1]
            self.evidence["guarded_target_port"] = self.target_port
            self.listener.bind(("127.0.0.1", 0))
            self.listener.listen(1)
            self.listener.settimeout(.1)
            self.port = self.listener.getsockname()[1]
            self.thread = threading.Thread(target=self.run, name="connect-response-backend")
            self.thread.start()
        except BaseException:
            self.listener.close()
            if self.target is not None:
                self.target.close()
            raise
        return self

    def run(self):
        try:
            while not self.stop.is_set():
                try:
                    stream, _ = self.listener.accept()
                    break
                except socket.timeout:
                    continue
                except OSError:
                    if self.stop.is_set():
                        return
                    raise
            else:
                return
            with self.lock:
                if self.stop.is_set():
                    stream.close()
                    return
                self.active = stream
            with stream:
                stream.settimeout(IO_TIMEOUT)
                self.evidence["connections"] = 1
                head = bytearray()
                while b"\r\n\r\n" not in head:
                    head.extend(exact(stream, 1))
                    require(len(head) <= 8192, "backend received oversized CONNECT request")
                self.evidence["request_head"] = ledger(head)
                require(head.split(b"\r\n", 1)[0] == f"CONNECT 127.0.0.1:{self.target_port} HTTP/1.1".encode(),
                        "backend CONNECT target or method differs")
                # Actual available wire bytes, rather than an assumed zero.
                before = bytearray()
                while select.select([stream], [], [], 0)[0]:
                    chunk = stream.recv(4096)
                    if not chunk:
                        break
                    before.extend(chunk)
                    require(len(before) <= MAX_BYTES, "pre-response payload exceeded its bound")
                self.evidence["before_response"] = ledger(before)
                wire = self.scenario.head + self.scenario.early
                offset = 0
                for boundary in (*self.scenario.fragments, len(wire)):
                    try:
                        while offset < boundary:
                            count = stream.send(wire[offset:boundary])
                            require(count > 0, "backend stopped accepting response bytes")
                            offset += count
                            self.evidence["response_sent_bytes"] += count
                    except (BrokenPipeError, ConnectionResetError):
                        self.evidence["response_write_reset"] = True
                        received, terminal = collect(stream)
                        self.evidence["after_response"] = ledger(received)
                        self.evidence["terminal"] = terminal
                        return
                    if self.scenario.fragments:
                        self.stop.wait(.005)
                if self.scenario.name == "truncated-head":
                    stream.shutdown(socket.SHUT_WR)
                received, terminal = collect(stream)
                self.evidence["after_response"] = ledger(received)
                self.evidence["terminal"] = terminal
                if terminal == "eof" and received:
                    stream.sendall(SERVER_AFTER + received)
        except BaseException as error:
            if not self.stop.is_set():
                self.evidence["error"] = failure(error)
        finally:
            with self.lock:
                self.active = None
            self.done.set()

    def __exit__(self, *_):
        self.stop.set()
        self.listener.close()
        with self.lock:
            if self.active is not None:
                try:
                    self.active.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.active.close()
        self.thread.join(2)
        self.target.close()
        require(not self.thread.is_alive(), "CONNECT backend thread did not stop")


def synthetic_config(port, backend_port):
    # Reuse exactly the same synthetic HTTP node and route for both cores.
    text = configuration(port, rules=("MATCH,upstream",), upstream=("http", backend_port))
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.startswith("proxies: "):
            nodes = json.loads(line[len("proxies: "):])
            nodes[0].pop("username")
            nodes[0].pop("password")
            lines[index] = "proxies: " + json.dumps(nodes)
    return "\n".join(lines) + "\n"


def client_exchange(port, target_port, timeout=IO_TIMEOUT):
    result = {"received": ledger(b""), "terminal": None, "error": None}
    try:
        with connect(port) as stream:
            stream.settimeout(timeout)
            stream.sendall(b"\x05\x01\x00")
            require(exact(stream, 2) == b"\x05\x00", "SOCKS method negotiation failed")
            stream.sendall(b"\x05\x01\x00" + socks_address("127.0.0.1", target_port))
            reply = socks5_reply(stream)
            result["socks_status"] = reply["status"]
            if reply["accepted"]:
                stream.sendall(CLIENT_MARKER)
                stream.shutdown(socket.SHUT_WR)
            data, terminal = collect(stream)
            result["received"] = ledger(data)
            result["terminal"] = terminal
    except (OSError, AssertionError) as error:
        result["error"] = failure(error)
    return result


def validate(scenario, client, backend, *, rust):
    require(backend["connections"] == 1, "backend was not reached exactly once")
    require(backend["error"] is None, "backend fixture failed")
    require(client["error"] is None, "client fixture failed")
    require(client["terminal"] in ("eof", "reset"), "client did not terminate before its deadline")
    require(backend["terminal"] in ("eof", "reset"),
            "backend did not close or reset before its deadline")
    require(backend["before_response"] == ledger(b""), "application payload preceded CONNECT success")
    if rust or scenario.joint:
        if scenario.success:
            expected = scenario.early + SERVER_AFTER + CLIENT_MARKER
            require(client["socks_status"] == 0 and client["received"] == ledger(expected),
                    "successful tunnel lost or corrupted payload")
            require(backend["after_response"] == ledger(CLIENT_MARKER), "backend client payload differs")
        else:
            require(client["received"] == ledger(b""), "rejected CONNECT leaked upstream bytes")
            require(backend["after_response"] == ledger(b""), "rejected CONNECT forwarded application bytes")


def run_case(binary, name, scenario):
    result = {"case": scenario.name, "candidate": name,
              "classification": "joint-baseline" if scenario.joint else "rust-standard-contract" if name == "rust" else "go-observation",
              "rust_expected": "success" if scenario.success else "reject",
              "functional_action_retries": 0, "passed": False, "failure": None,
              "expected_client": ledger(scenario.early + SERVER_AFTER + CLIENT_MARKER if scenario.success else b""),
              "expected_backend_payload": ledger(CLIENT_MARKER if scenario.success else b"")}
    candidate = None
    started = time.monotonic()
    try:
        with ConnectBackend(scenario) as backend:
            port = free_port()
            candidate = Candidate(name, binary, port, synthetic_config(port, backend.port), go_ready=name == "go")
            with candidate, GoLoopbackBridge(port) as bridge:
                result["client"] = client_exchange(bridge.port, backend.target_port,
                                                   GO_OBSERVATION_TIMEOUT if name == "go" else IO_TIMEOUT)
                require(backend.done.wait(IO_TIMEOUT + 1), "backend exchange did not complete")
                require(candidate.process.poll() is None, "core exited during exchange")
            result["backend"] = dict(backend.evidence)
            validate(scenario, result["client"], result["backend"], rust=name == "rust")
            result["passed"] = True
    except (OSError, AssertionError, RuntimeError, subprocess.SubprocessError) as error:
        result["failure"] = failure(error)
    finally:
        if "backend" in locals():
            result["backend"] = dict(backend.evidence)
        result["core_returncode"] = (candidate.process.returncode if candidate is not None and hasattr(candidate, "process") else None)
        result["elapsed_seconds"] = time.monotonic() - started
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", required=True, type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    binaries = {"rust": args.rust_binary, "go": args.go_binary}
    report = {"schema_version": 1, "functional_action_retries": 0,
              "scope": "owned-loopback HTTP CONNECT response parsing; not throughput, TLS, device or long-run acceptance",
              "go_policy": "fixed Go accepts only 200; extensions and resource limits are actual observations, not joint compatibility passes",
              "binaries": {name: {"path": str(path), "sha256": sha256(path), "bytes": path.stat().st_size}
                           for name, path in binaries.items()}, "cases": [], "failures": []}
    with args.output.open("x", encoding="utf-8") as output:
        try:
            for scenario in scenarios():
                for name, binary in binaries.items():
                    result = run_case(binary, name, scenario)
                    report["cases"].append(result)
                    print(json.dumps({"kind": "OBSERVATION" if result["passed"] and result["classification"] == "go-observation" else "PASS" if result["passed"] else "FAIL",
                                      "case": scenario.name, "candidate": name, "failure": result["failure"]}), flush=True)
            report["binaries_unchanged"] = all(sha256(path) == report["binaries"][name]["sha256"]
                                                for name, path in binaries.items())
            require(report["binaries_unchanged"], "candidate binary changed during probe")
        except Exception as error:
            report["failures"].append(failure(error))
        finally:
            report["complete_without_failure"] = (len(report["cases"]) == 2 * len(scenarios())
                                                   and all(case["passed"] and case["core_returncode"] == 0 for case in report["cases"])
                                                   and report.get("binaries_unchanged", False) and not report["failures"])
            output.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return 0 if report["complete_without_failure"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
