#!/usr/bin/env python3
"""SS2022 outbound acceptance against fixed Go ac017cdd native listeners.

Only supplied binaries, synthetic credentials, and loopback endpoints are used.
No builds, downloads, external servers, real configuration, or request retries.
The Go client uses sing-shadowsocks2 v0.2.7; its native single-user listener uses
sing-shadowsocks v0.2.12. A separately labelled standalone fixture uses that
public Go server library to prove EIH and full-size Rust datagrams, beyond the
unmodified mihomo CLI's single-user listener and 16 KiB UDP receive buffers.
JSON/artifacts contain redacted results only; ephemeral configurations are never
retained. --go-only validates the same native fixtures without starting Rust.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import http_interop as http
import ss_interop as ss
import udp_interop as udp
from go_loopback import GoLoopbackBridge
from tcp_interop import (Candidate, binary_path, connect, emit, exact, free_port,
                         request_tunnel, require, socks_address)

GO_BASELINE = "ac017cdd"
CHACHA = "2022-blake3-chacha20-poly1305"
METHODS = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32, CHACHA: 32}
REJECT_TIMEOUT = 3.0
GO_REJECT_TIMEOUT = 6.0  # Go owns retries until its five-second dial context ends.
MAX_CASES = 192
FIXTURE_UDP_BUFFER = 131072


def new_password(method: str) -> str:
    return base64.b64encode(secrets.token_bytes(METHODS[method])).decode("ascii")


def validate_password(method: str, password: str) -> None:
    """Fixture guard matching the Rust contract, never a replacement wire test."""
    keys = password.split(":")
    if method not in METHODS or not 1 <= len(keys) <= 8 or (method == CHACHA and len(keys) != 1):
        raise ValueError("unsupported SS2022 method or identity chain")
    for key in keys:
        try:
            decoded = base64.b64decode(key, validate=True)
        except (ValueError, binascii.Error):
            raise ValueError("SS2022 fixture requires standard base64 keys") from None
        if len(decoded) != METHODS[method]:
            raise ValueError("SS2022 fixture key length differs from the method")


def backend_configuration(ready: int, endpoint: int, method: str, password: str, geo: int) -> str:
    validate_password(method, password)
    if ":" in password:
        raise ValueError("native Go single-user listener cannot validate EIH")
    return ss.backend_configuration(ready, endpoint, method, password, geo)


def frontend_configuration(port: int, endpoint: int, method: str, password: str, geo: int,
                           *, udp_enabled: bool = True, recovery: bool = False) -> str:
    # Do not normalize or hash keys. Invalid-key native validation deliberately
    # passes malformed strings through this same configuration builder.
    return ss.frontend_configuration(port, endpoint, method, password, geo,
                                     udp_enabled=udp_enabled, recovery=recovery)


class FragmentedSocket:
    """Transparent socket view limiting ciphertext transfers to seven bytes."""
    def __init__(self, endpoint, *, reads=True, writes=True):
        self.endpoint = endpoint
        self.reads, self.writes = reads, writes

    def recv_into(self, buffer):
        return self.endpoint.recv_into(buffer[:7] if self.reads else buffer)

    def send(self, buffer):
        return self.endpoint.send(buffer[:7] if self.writes else buffer)

    def __getattr__(self, name):
        return getattr(self.endpoint, name)


class FragmentedBridge(GoLoopbackBridge):
    """Bounded response fragmentation with the same UDP source reservations.

    The pinned native Go server reads its fixed request header with one Read,
    so fragment responses only; splitting requests would test a Go limitation.
    """
    def _open_upstream(self):
        endpoint, reservations, connected = super()._open_upstream()
        endpoint.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return FragmentedSocket(endpoint, writes=False), reservations, connected

    def _accept(self, pairs):
        super()._accept(pairs)
        for pair in pairs:
            if not isinstance(pair.client, FragmentedSocket):
                pair.client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                pair.client = FragmentedSocket(pair.client, reads=False)


def configure_udp_socket(endpoint: socket.socket) -> None:
    # macOS defaults may reject valid large UDP datagrams at the fixture's own
    # sendto. Change only this owned socket, never host settings or candidates.
    endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, FIXTURE_UDP_BUFFER)
    endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, FIXTURE_UDP_BUFFER)
    require(endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) >= 65507,
            "fixture UDP send buffer cannot hold the intended maximum datagram")


class Association(udp.Association):
    def __enter__(self):
        association = super().__enter__()
        try:
            require(self.socket is not None, "SS2022 association has no client socket")
            configure_udp_socket(self.socket)
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return association

    def send(self, frame: bytes, source: socket.socket | None = None) -> None:
        try:
            super().send(frame, source)
        except OSError as error:
            endpoint = self.socket if source is None else source
            size = endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) if endpoint else 0
            raise AssertionError(f"fixture SOCKS UDP client sendto failed: errno={error.errno}, "
                                 f"bytes={len(frame)}, sndbuf={size}") from error


class UdpOrigin(udp.EchoEndpoint):
    """Mandatory IPv4/IPv6 bounded echo fixture; IPv6 failure is not skipped."""
    def __init__(self, host: str = "127.0.0.1"):
        self.host = host

    def __enter__(self):
        self.socket = socket.socket(socket.AF_INET6 if ":" in self.host else socket.AF_INET,
                                    socket.SOCK_DGRAM)
        try:
            self.socket.bind((self.host, 0))
            self.socket.settimeout(0.1)
            configure_udp_socket(self.socket)
            self.port = self.socket.getsockname()[1]
            self.stopped = threading.Event()
            self.lock = threading.Lock()
            self.received = 0
            self.last_peer = None
            self.thread = threading.Thread(target=self.serve, name="ss2022-udp-origin", daemon=True)
            self.thread.start()
        except BaseException:
            self.socket.close()
            raise
        return self


def udp_case(port: int, origin: UdpOrigin, payload: bytes, *, host: str | None = None) -> None:
    before = origin.count()
    with Association(port) as association:
        association.send(udp.datagram(origin.host if host is None else host, origin.port, payload))
        reply = association.receive()
        actual_length = len(reply[2]) if reply is not None else None
        require(reply == (origin.host, origin.port, payload),
                "SS2022 UDP reply target, payload, or datagram boundary differs: "
                f"expected_bytes={len(payload)}, actual_bytes={actual_length}")
        require(association.receive(silence=True) is None, "SS2022 UDP returned a duplicate reply")
    require(origin.count() == before + 1, "SS2022 UDP origin packet count differs")


def multiple_targets(port: int, first: UdpOrigin, second: UdpOrigin) -> None:
    before = first.count(), second.count()
    expected = [(first.host, first.port, b"ss2022-target-one"),
                (second.host, second.port, b"ss2022-target-two")]
    with Association(port) as association:
        for host, target_port, payload in expected:
            association.send(udp.datagram(host, target_port, payload))
        actual = [association.receive(), association.receive()]
        require(sorted(actual) == sorted(expected), "SS2022 UDP targets crossed or packets changed")
        require(association.receive(silence=True) is None, "SS2022 UDP returned an extra target reply")
    require(first.count() == before[0] + 1 and second.count() == before[1] + 1,
            "SS2022 UDP origin target counts differ")


def udp_payload_limits(method: str, identities: int = 0) -> tuple[int, int]:
    # IPv4 SOCKS address: 7 bytes. AES wire = 16-byte session/packet header,
    # 11-byte request header, 7-byte address and 16-byte tag. Responses add
    # eight bytes for the client session ID. ChaCha adds a 24-byte nonce.
    nonce = 24 if method == CHACHA else 0
    request = 65507 - 50 - nonce - 16 * identities
    return min(65507 - 58 - nonce, request), request


def udp_bounds(port: int, origin: UdpOrigin, method: str, identities: int = 0) -> None:
    echo_maximum, request_maximum = udp_payload_limits(method, identities)
    udp_case(port, origin, bytes(index % 251 for index in range(echo_maximum)))
    before = origin.count()
    with Association(port) as association:
        association.send(udp.datagram(origin.host, origin.port, b'x' * (request_maximum + 1)))
        require(association.receive(silence=True) is None, "oversized SS2022 UDP returned a payload")
    require(origin.count() == before, "oversized SS2022 UDP was truncated, split, or sent DIRECT")


def large_datagram_observation(port: int, origin: UdpOrigin, size: int) -> dict[str, object]:
    payload = b'x' * size
    before = origin.count()
    with Association(port) as association:
        association.send(udp.datagram(origin.host, origin.port, payload))
        reply = association.receive(silence=True)
        require(reply is None or (reply[:2] == (origin.host, origin.port)
                                 and reply[2] == payload[:len(reply[2])]),
                "native Go large UDP probe returned a wrong target or corrupted prefix")
        require(association.receive(silence=True) is None, "native Go large UDP probe duplicated replies")
    return {"sent_bytes": size, "received_bytes": len(reply[2]) if reply else 0,
            "reply_received": reply is not None, "origin_packets": origin.count() - before,
            "source_verified": reply is not None,
            "whole_datagram_delivered": reply == (origin.host, origin.port, payload),
            "scope": "unmodified Go mihomo CLI capability; not a strict Rust size acceptance"}


def tcp_case(port: int, origin: ss.PayloadOrigin, **options) -> None:
    before = origin.count()
    ss.tcp_exchange(port, origin, **options)
    require(origin.count() == before + 1, "SS2022 TCP origin connection count differs")


def http_connect_case(port: int, origin: ss.PayloadOrigin) -> None:
    payload = b"ss2022-http-CONNECT\x00\xff"
    before = origin.count()
    with connect(port) as stream:
        reply = request_tunnel(stream, "http", "127.0.0.1", origin.port,
                               struct.pack("!I", len(payload)) + payload, half_close=False)
        require(bool(reply["accepted"]), "SS2022 HTTP CONNECT rejected a valid target")
        require(exact(stream, len(payload) + 5) == b"echo:" + payload, "SS2022 CONNECT changed bytes")
        require(stream.recv(1) == b"", "SS2022 CONNECT lost origin EOF")
    require(origin.count() == before + 1, "SS2022 CONNECT origin connection count differs")


def assert_closed(stream: socket.socket, *, timeout: float = REJECT_TIMEOUT) -> None:
    stream.settimeout(timeout)
    try:
        require(stream.recv(1) == b"", "SS2022 rejected route returned application bytes")
    except ConnectionResetError:
        pass


def negative_tcp(port: int, origin: ss.PayloadOrigin, *, timeout: float) -> dict[str, object]:
    before, started = origin.count(), time.monotonic()
    payload = b"ss2022-negative-never-reaches-origin"
    with connect(port) as stream:
        stream.settimeout(timeout)
        stream.sendall(b"\x05\x01\x00")
        require(exact(stream, 2) == b"\x05\x00", "SS2022 negative SOCKS negotiation failed")
        stream.sendall(b"\x05\x01\x00" + socks_address("127.0.0.1", origin.port)
                       + struct.pack("!I", len(payload)) + payload)
        deadline = time.monotonic() + timeout
        try:
            first = stream.recv(1)
            if first:
                require(first == b"\x05", "SS2022 negative SOCKS reply version differs")
                status, reserved, family = exact(stream, 3)
                require(status <= 8 and reserved == 0 and family in (1, 3, 4),
                        "SS2022 negative SOCKS reply is malformed")
                length = exact(stream, 1)[0] if family == 3 else (4 if family == 1 else 16)
                exact(stream, length + 2)
                remaining = deadline - time.monotonic()
                require(remaining > 0, "SS2022 negative route exceeded close deadline")
                assert_closed(stream, timeout=remaining)
        except ConnectionResetError:
            pass
    require(origin.count() == before, "SS2022 failed authentication reached origin or DIRECT")
    return {"peer_closed": True, "origin_reached": False,
            "seconds": round(time.monotonic() - started, 6)}


def negative_udp(port: int, origin: UdpOrigin) -> None:
    # Establish health immediately before the negative request. The candidate
    # receives exactly one request; no failed functional request is retried.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        control.settimeout(udp.UDP_TIMEOUT)
        control.sendto(b"ss2022-negative-control", (origin.host, origin.port))
        payload, peer = control.recvfrom(128)
        require(payload == b"ss2022-negative-control" and peer == (origin.host, origin.port),
                "SS2022 negative UDP origin control failed")
    before = origin.count()
    with Association(port) as association:
        association.send(udp.datagram(origin.host, origin.port, b"ss2022-forbidden"))
        require(association.receive(silence=True) is None, "SS2022 rejected UDP returned a reply")
    require(origin.count() == before, "SS2022 rejected UDP reached origin or DIRECT")


def policy_probe(port: int, origin: UdpOrigin) -> dict[str, object]:
    with Association(port) as association:
        before = origin.count()
        association.send(udp.datagram(origin.host, origin.port, b"ss2022-policy-first"))
        first = association.receive(silence=True)
        after_first = origin.count()
        require(first in (None, (origin.host, origin.port, b"ss2022-policy-first")),
                "SS2022 policy returned corrupted first datagram")
        association.send(udp.datagram("localhost", origin.port, b"ss2022-policy-recovery"))
        second = association.receive(silence=True)
        after_second = origin.count()
        require(second in (None, (origin.host, origin.port, b"ss2022-policy-recovery")),
                "SS2022 policy returned corrupted recovery datagram")
    require(after_first - before == int(first is not None), "SS2022 policy first origin count differs")
    require(after_second - after_first == int(second is not None), "SS2022 policy recovery count differs")
    return {"first_delivered": first is not None, "origin_reached_first": after_first != before,
            "direct_recovery_delivered": second is not None}


def rust_policy(port: int, origin: UdpOrigin) -> dict[str, object]:
    result = policy_probe(port, origin)
    require(not result["first_delivered"] and not result["origin_reached_first"],
            "Rust SS2022 unusable UDP route must fail closed")
    require(result["direct_recovery_delivered"], "Rust SS2022 failure poisoned later DIRECT routing")
    return result


def invalid_native_configuration(go: Path, method: str, geo: int) -> None:
    """Go -t must reject malformed keys without ever opening a candidate."""
    length = METHODS[method]
    invalid = ["", "!invalid-base64!", base64.b64encode(bytes(length - 1)).decode("ascii")]
    with tempfile.TemporaryDirectory(prefix="mihomo-ss2022-invalid-") as directory:
        path = Path(directory)
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith(("CLASH_", "MIHOMO_"))
                       and key.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
        environment["NO_PROXY"] = "*"
        for password in invalid:
            text = frontend_configuration(free_port(), free_port(), method, password, geo)
            (path / "config.yaml").write_text(text, encoding="utf-8")
            result = subprocess.run([str(go), "-t", "-d", str(path)], cwd=path, env=environment,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=6, check=False)
            require(result.returncode != 0, "Go config-test accepted malformed SS2022 key")


def write_fixture_configuration(directory: Path, method: str, keys: list[str]) -> Path:
    validate_password(method, ':'.join(keys))
    path = directory / "fixture.json"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        json.dump({"method": method, "keys": keys, "ready": str(directory / "ready.json")}, file)
    return path


class LibraryFixture:
    """One private bounded Go public-library server process; no builds here."""
    def __init__(self, binary: Path, method: str, keys: list[str]):
        self.binary, self.method, self.keys = binary, method, keys

    def __enter__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="mihomo-go-ss2022-library-")
        directory = Path(self.directory.name)
        try:
            config = write_fixture_configuration(directory, self.method, self.keys)
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith(("CLASH_", "MIHOMO_"))
                           and key.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
            environment["NO_PROXY"] = "*"
            self.process = subprocess.Popen([str(self.binary), "--config", str(config)],
                                            cwd=directory, env=environment, stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                require(self.process.poll() is None, "Go library fixture exited before readiness")
                ready = directory / "ready.json"
                if ready.is_file():
                    try:
                        data = json.loads(ready.read_text(encoding="ascii"))
                    except (ValueError, OSError):
                        pass  # Readiness publication may still be in progress.
                    else:
                        require(set(data) == {"port", "key_count"}
                                and type(data["port"]) is int and 1 <= data["port"] <= 65535
                                and data["key_count"] == len(self.keys), "Go library fixture readiness metadata differs")
                        self.port = data["port"]
                        return self
                time.sleep(0.01)
            raise AssertionError("Go library fixture did not become ready within five seconds")
        except BaseException:
            self.__exit__(sys.exc_info()[0], None, None)
            raise

    def __exit__(self, exception_type, *_):
        try:
            process = getattr(self, "process", None)
            if process is not None:
                if process.poll() is None:
                    process.send_signal(signal.SIGTERM)
                try:
                    result = process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
                    raise AssertionError("Go library fixture required forced termination") from None
                if exception_type is None:
                    require(result == 0, "Go library fixture exited unsuccessfully")
        finally:
            self.directory.cleanup()


def prepare_artifact_directory(path: Path | None) -> Path | None:
    if path is None:
        return None
    path = path.expanduser().resolve()
    path.mkdir(mode=0o700, parents=False, exist_ok=False)
    return path


def write_report(path: Path, summary: dict[str, object]) -> None:
    path.write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8")


class Report:
    def __init__(self):
        self.cases = []
        self.failed = self.passed = self.policy_failed = self.policy_passed = self.observations = 0

    def case(self, name, action, *, category="strict"):
        require(category in ("strict", "rust-policy", "observation"), "unknown SS2022 report category")
        require(len(self.cases) < MAX_CASES, "SS2022 acceptance case bound exceeded")
        started = time.monotonic()
        try:
            values = action()
        except (AssertionError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            if category == "rust-policy":
                self.policy_failed += 1
            else:
                self.failed += 1
            record = {"case": name, "category": category, "status": "FAIL", "error": str(error)}
        else:
            status = "PASS"
            if category == "observation":
                self.observations += 1
                status = "OBSERVATION"
            elif category == "rust-policy":
                self.policy_passed += 1
            else:
                self.passed += 1
            record = {"case": name, "category": category, "status": status}
            if isinstance(values, dict):
                record["values"] = values
        record["seconds"] = round(time.monotonic() - started, 6)
        self.cases.append(record)
        emit(record["status"], **{key: value for key, value in record.items() if key != "status"})

    def summary(self, *, go_only: bool) -> dict[str, object]:
        return {"go_baseline": GO_BASELINE, "go_only": go_only,
                "strict_passed": self.passed, "strict_failed": self.failed,
                "rust_policy_passed": self.policy_passed, "rust_policy_failed": self.policy_failed,
                "observations": self.observations, "cases": self.cases,
                "scope": "SS2022 Go/Rust outbounds to native single-user Go inbound",
                "native_eih_tested": False, "rust_inbound_tested": False,
                "eih_limitation": "native Go listener has no MultiService or identity users",
                "library_fixture_scope": "separate public Go service/relay implementation; not mihomo CLI acceptance",
                "library_fixture_cases": sum(case["case"].startswith("ss2022-library/") for case in self.cases),
                "library_eih_strict_passed": sum(case["case"].startswith("ss2022-library/")
                                                 and "/eih-" in case["case"] and case["status"] == "PASS"
                                                 for case in self.cases),
                "go_client_library": "sing-shadowsocks2 v0.2.7",
                "go_server_library": "sing-shadowsocks v0.2.12"}


def run_suite(report: Report, binaries: dict[str, Path], go: Path, geo: int) -> None:
    with contextlib.ExitStack() as fixtures:
        origin = fixtures.enter_context(ss.PayloadOrigin())
        half = fixtures.enter_context(ss.PayloadOrigin(half_close=True))
        banner = fixtures.enter_context(ss.PayloadOrigin(banner=True))
        web = fixtures.enter_context(http.RawOrigin("ss2022-origin"))
        first = fixtures.enter_context(UdpOrigin())
        second = fixtures.enter_context(UdpOrigin())
        ipv6 = fixtures.enter_context(UdpOrigin("::1"))
        for method in METHODS:
            password, wrong = new_password(method), new_password(method)
            ready, endpoint = free_port(), free_port()
            while ready == endpoint:
                endpoint = free_port()
            backend = backend_configuration(ready, endpoint, method, password, geo)
            with Candidate("go-ss2022-backend", go, ready, backend, go_ready=True), \
                    GoLoopbackBridge(endpoint) as bridge, FragmentedBridge(endpoint) as fragmented:
                for name, binary in binaries.items():
                    label = f"ss2022/{method}/{name}-outbound-to-native-go"

                    def run(action, *, transport="tcp", user=password, enabled=True, recovery=False):
                        port = free_port()
                        # SS2022 UDP is native UDP, never TCP encapsulation. A
                        # TCP-only loopback bridge must not receive UDP packets.
                        upstream = endpoint if transport == "udp" else (fragmented.port if transport == "fragmented" else bridge.port)
                        config = frontend_configuration(port, upstream, method, user, geo,
                                                        udp_enabled=enabled, recovery=recovery)
                        with Candidate(name, binary, port, config, go_ready=name == "go"):
                            return action(port)

                    def streams(port):
                        tcp_case(port, origin)
                        tcp_case(port, origin, host="localhost")
                        tcp_case(port, origin, large=True)
                        tcp_case(port, banner)
                        http_connect_case(port, origin)
                    report.case(label + "/socks-http-domain-large-and-server-first", lambda: run(streams))
                    report.case(label + "/tcp-write-half-close", lambda: run(lambda port: tcp_case(port, half)))
                    report.case(label + "/tcp-fragmented-ciphertext-response",
                                lambda: run(lambda port: tcp_case(port, origin), transport="fragmented"))

                    def forward(port):
                        http.upload(port, web, chunked=False)
                        http.upload(port, web, chunked=True)
                        http.chunked_response(port, web)
                    report.case(label + "/http-forward-streaming-and-trailers", lambda: run(forward))

                    def packets(port):
                        udp_case(port, first, b"ss2022-udp\x00\xff")
                        udp_case(port, ipv6, b"ss2022-ipv6")
                        udp_case(port, first, b"domain", host="localhost")
                        udp_case(port, first, b"")
                        udp_case(port, first, bytes(index % 251 for index in range(8192)))
                    report.case(label + "/udp-ipv4-ipv6-domain-empty-large-preserves-datagrams",
                                lambda: run(packets, transport="udp"))
                    report.case(label + "/udp-same-association-multiple-targets",
                                lambda: run(lambda port: multiple_targets(port, first, second), transport="udp"))
                    def native_large(port):
                        maximum, request_maximum = udp_payload_limits(method)
                        return {"32768": large_datagram_observation(port, first, 32768),
                                "maximum_reply": large_datagram_observation(port, first, maximum),
                                "one_over_request": large_datagram_observation(port, first, request_maximum + 1)}
                    report.case(label + "/native-go-large-udp-capability-with-full-size-probes",
                                lambda: run(native_large, transport="udp"), category="observation")
                    timeout = GO_REJECT_TIMEOUT if name == "go" else REJECT_TIMEOUT
                    report.case(label + "/wrong-key-tcp-eof-no-origin",
                                lambda: run(lambda port: negative_tcp(port, origin, timeout=timeout), user=wrong))
                    report.case(label + "/wrong-key-udp-no-origin",
                                lambda: run(lambda port: negative_udp(port, first), user=wrong, transport="udp"))
                    for variant, key, enabled in [("wrong-key", wrong, True), ("udp-false", wrong, False)]:
                        action = rust_policy if name == "rust" else policy_probe
                        report.case(label + f"/{variant}-per-packet-direct-recovery",
                                    lambda action=action, key=key, enabled=enabled: run(
                                        lambda port: action(port, first), user=key, enabled=enabled,
                                        recovery=True, transport="udp"),
                                    category="rust-policy" if name == "rust" else "observation")
                    report.case(label + "/go-config-test-rejects-malformed-keys",
                                lambda: invalid_native_configuration(go, method, geo))


def run_library_suite(report: Report, binaries: dict[str, Path], fixture_binary: Path, geo: int) -> None:
    """Separate independent Go-library proof, including full-size Rust and EIH."""
    with contextlib.ExitStack() as fixtures:
        origin = fixtures.enter_context(ss.PayloadOrigin())
        banner = fixtures.enter_context(ss.PayloadOrigin(banner=True))
        half = fixtures.enter_context(ss.PayloadOrigin(half_close=True))
        first = fixtures.enter_context(UdpOrigin())
        second = fixtures.enter_context(UdpOrigin())
        ipv6 = fixtures.enter_context(UdpOrigin("::1"))
        for method in METHODS:
            for key_count in ([1] if method == CHACHA else [1, 2, 8]):
                keys = [new_password(method) for _ in range(key_count)]
                password = ':'.join(keys)
                for name, binary in binaries.items():
                    label = f"ss2022-library/{method}/{name}/{'scalar' if key_count == 1 else f'eih-{key_count - 1}'}"

                    def run(action, *, user=password):
                        # Each group owns a fresh backend. This also bounds the
                        # public library's NAT/session maps to that group's
                        # fixed packet count, including an eight-key chain.
                        with LibraryFixture(fixture_binary, method, keys) as backend:
                            port = free_port()
                            config = frontend_configuration(port, backend.port, method, user, geo)
                            with Candidate(name, binary, port, config, go_ready=name == "go"):
                                return action(port)

                    def streams(port):
                        tcp_case(port, origin)
                        tcp_case(port, banner)
                        tcp_case(port, half)
                        tcp_case(port, origin, large=True)
                        http_connect_case(port, origin)
                    report.case(label + "/tcp-large-banner-half-close-and-http", lambda: run(streams))

                    def packets(port):
                        # One association traverses every relay. Keeping it
                        # open also proves destinations are per datagram.
                        expected = [(first.host, first.port, b""),
                                    (second.host, second.port, b"library-target-two"),
                                    (first.host, first.port, bytes(index % 251 for index in range(8192)))]
                        before = first.count(), second.count()
                        with Association(port) as association:
                            for host, destination, payload in expected:
                                association.send(udp.datagram(host, destination, payload))
                                require(association.receive() == (host, destination, payload),
                                        "Go library UDP changed datagram target, empty payload or bytes")
                            require(association.receive(silence=True) is None, "Go library UDP duplicated replies")
                        require(first.count() == before[0] + 2 and second.count() == before[1] + 1,
                                "Go library UDP origin packet counts differ")
                    report.case(label + "/udp-empty-large-and-same-association-targets", lambda: run(packets))

                    def full_size(port):
                        udp_case(port, first, bytes(index % 251 for index in range(32768)))
                        udp_bounds(port, first, method, key_count - 1)
                    if name == "rust":
                        report.case(label + "/full-size-udp-and-strict-maximum-bound", lambda: run(full_size))
                    else:
                        report.case(label + "/go-cli-large-datagram-ingress-capability",
                                    lambda: run(lambda port: large_datagram_observation(port, first, 32768)),
                                    category="observation")

                    wrong_keys = list(keys)
                    wrong_keys[-1] = new_password(method)
                    timeout = GO_REJECT_TIMEOUT if name == "go" else REJECT_TIMEOUT
                    report.case(label + "/wrong-user-key-eof-and-zero-udp-origin",
                                lambda: run(lambda port: (negative_tcp(port, origin, timeout=timeout),
                                                         negative_udp(port, first)), user=':'.join(wrong_keys)))
                    if key_count > 1:
                        wrong_identity = [new_password(method), *keys[1:]]
                        report.case(label + "/wrong-first-identity-key-eof-and-zero-udp-origin",
                                    lambda: run(lambda port: (negative_tcp(port, origin, timeout=timeout),
                                                             negative_udp(port, first)), user=':'.join(wrong_identity)))
                    if key_count == 1:
                        report.case(label + "/udp-ipv6-and-domain",
                                    lambda: run(lambda port: (udp_case(port, ipv6, b"library-ipv6"),
                                                             udp_case(port, first, b"library-domain", host="localhost"))))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--go-fixture-binary", required=True, type=binary_path,
                        help="separately built pinned public-library SS2022 fixture")
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--artifact-dir", type=Path, help="optional new directory; must not exist")
    args = parser.parse_args()
    if args.go_only == (args.rust_binary is not None):
        parser.error("supply --rust-binary, or --go-only without a Rust binary")
    try:
        artifacts = prepare_artifact_directory(args.artifact_dir)
    except OSError as error:
        parser.error(f"artifact directory must be new: {error}")
    binaries = {"go": args.go_binary}
    if args.rust_binary is not None:
        binaries["rust"] = args.rust_binary
    report = Report()
    emit("SCOPE", go_baseline=GO_BASELINE, methods=list(METHODS), native_go_single_user=True,
         native_eih_tested=False, rust_inbound_tested=False, go_only=args.go_only,
         go_library_fixture=True, go_library_eih_hops=[1, 7],
         functional_request_retries=False, native_failures_are_not_skips=True,
         udp_policy="measured per method; observations do not count as strict passes")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as disabled_geo:
            disabled_geo.bind(("127.0.0.1", 0))
            run_suite(report, binaries, args.go_binary, disabled_geo.getsockname()[1])
            run_library_suite(report, binaries, args.go_fixture_binary, disabled_geo.getsockname()[1])
    except (AssertionError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report.case("ss2022-fixture-or-candidate-lifecycle", lambda: (_ for _ in ()).throw(error))
    summary = report.summary(go_only=args.go_only)
    try:
        if args.json_output is not None:
            write_report(args.json_output, summary)
        if artifacts is not None:
            write_report(artifacts / "summary.json", summary)
    except OSError as error:
        report.case("ss2022-report-write", lambda: (_ for _ in ()).throw(error))
    emit("SUMMARY", **{key: value for key, value in report.summary(go_only=args.go_only).items() if key != "cases"})
    return int(bool(report.failed or report.policy_failed))


if __name__ == "__main__":
    sys.exit(main())
