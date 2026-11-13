#!/usr/bin/env python3
"""Native Trojan outbound acceptance against fixed Go ac017cdd listeners.

Supplied binaries only: no builds, downloads, external nodes, subscriptions or
system trust changes. Rust and Go frontends use the same synthetic configs and
Go's actual TLS/Trojan or WSS/Trojan inbound. This does not test a Rust inbound.
A bounded transparent GoLoopbackBridge reserves the Go source port in UDP to
avoid Go's cross-protocol loopback-port false positive; it never retries data.
All keys/configs are private temporary files. Optional artifacts contain only
redacted case results. Empty UDP and >8192-byte split datagrams are strict
wire expectations; any Go baseline difference remains a failure/observation,
never a successful echo inferred from silence.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time

import http_interop as http
import ss_interop as ss
import udp_interop as udp
from go_loopback import GoLoopbackBridge
from tcp_interop import (Candidate, binary_path, connect, emit, exact, free_port,
                         request_tunnel, require, socks_address)
from tls_interop import Certificates, SERVER_NAME

GO_BASELINE = "ac017cdd"
WS_PATH = "/synthetic-trojan"
MAX_PACKET = 8192
MAX_DATAGRAM = 65507
REJECT_TIMEOUT = 2.0
# Go tunnel.retry owns retries until its 5s dial context expires. The fixture
# sends one request and requires actual EOF within this bounded allowance.
GO_REJECT_TIMEOUT = 6.0
MAX_CASES = 256


def backend_configuration(ready: int, endpoint: int, password: str, geo: int,
                          certificates: Certificates, *, ws: bool = False) -> str:
    listener: dict[str, object] = {
        "name": "trojan-loopback-fixture", "type": "trojan", "listen": "127.0.0.1",
        "port": str(endpoint), "users": [
            {"username": "fixture", "password": password},
            {"username": "fixture-empty", "password": ""}],
        # The native Go loader accepts inline PEM, avoiding paths outside -d.
        "certificate": certificates.certificate.read_text(encoding="ascii"),
        "private-key": certificates.key.read_text(encoding="ascii"),
    }
    if ws:
        listener["ws-path"] = WS_PATH
    return ss.safe_configuration(ready, geo) + "listeners: " + json.dumps([listener]) + "\n"


def frontend_configuration(port: int, endpoint: int, password: str, geo: int,
                           *, extra: dict[str, object] | None = None) -> str:
    node: dict[str, object] = {
        "name": "trojan-upstream", "type": "trojan", "server": "127.0.0.1",
        "port": endpoint, "password": password, "sni": SERVER_NAME,
        "skip-cert-verify": True, "udp": True,
    }
    node.update(extra or {})
    return (ss.safe_configuration(port, geo, rules=("MATCH,trojan-upstream",))
            + "proxies: " + json.dumps([node]) + "\n")


def trust_environment(certificates: Certificates) -> dict[str, str]:
    # Go's platform verifier otherwise ignores SSL_CERT_FILE on macOS. This
    # override is passed to Candidate's child only, never os.environ/system CA.
    return {"SSL_CERT_FILE": str(certificates.root),
            "SSL_CERT_DIR": str(certificates.trust_directory),
            "GODEBUG": "x509sslcertoverrideplatform=1"}


def request_header(password: str, command: int, host: str, port: int) -> bytes:
    require(command in (1, 3), "unsupported Trojan fixture command")
    return (hashlib.sha224(password.encode("utf-8")).hexdigest().encode("ascii")
            + b"\r\n" + bytes([command]) + socks_address(host, port) + b"\r\n")


def packet_frames(host: str, port: int, payload: bytes) -> list[bytes]:
    require(len(payload) <= MAX_DATAGRAM, "synthetic UDP payload exceeds its bound")
    address = socks_address(host, port)
    parts = [payload[index:index + MAX_PACKET] for index in range(0, len(payload), MAX_PACKET)] or [b""]
    return [address + struct.pack("!H", len(part)) + b"\r\n" + part for part in parts]


def read_packet(stream: socket.socket) -> tuple[str, int, bytes]:
    family = exact(stream, 1)[0]
    require(family in (1, 4), "Trojan UDP response must contain an IP address, not a domain")
    host = str(ipaddress.ip_address(exact(stream, 4 if family == 1 else 16)))
    port, length = struct.unpack("!HH", exact(stream, 4))
    require(length <= MAX_PACKET, "Trojan UDP frame exceeds 8192 bytes")
    require(exact(stream, 2) == b"\r\n", "Trojan UDP frame delimiter differs")
    return host, port, exact(stream, length)


def assert_packets(expected: list[tuple[str, int, bytes]], actual: list[tuple[str, int, bytes]],
                   origin_delta: int) -> None:
    # A multiset catches duplicate, crossed, missing and reassembled datagrams.
    require(sorted(actual) == sorted(expected), "UDP datagram count, source target, or bytes differ")
    require(origin_delta == len(expected), "UDP origin packet count differs")


class UdpOrigin(udp.EchoEndpoint):
    """Existing bounded UDP echo with an explicit, mandatory IPv6 alternative."""
    def __init__(self, host: str = "127.0.0.1"):
        self.host = host

    def __enter__(self) -> UdpOrigin:
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        self.socket = socket.socket(family, socket.SOCK_DGRAM)
        try:
            self.socket.bind((self.host, 0))
            self.socket.settimeout(0.1)
            self.port = self.socket.getsockname()[1]
            self.stopped = threading.Event()
            self.lock = threading.Lock()
            self.received = 0
            self.last_peer = None
            self.thread = threading.Thread(target=self.serve, name="trojan-udp-origin", daemon=True)
            self.thread.start()
        except BaseException:
            self.socket.close()
            raise
        return self


def udp_case(port: int, origin: UdpOrigin, payload: bytes, *, host: str | None = None) -> None:
    target = origin.host if host is None else host
    before = origin.count()
    parts = [payload[index:index + MAX_PACKET] for index in range(0, len(payload), MAX_PACKET)] or [b""]
    expected = [(origin.host, origin.port, part) for part in parts]
    with udp.Association(port) as association:
        association.send(udp.datagram(target, origin.port, payload))
        actual = [association.receive() for _ in parts]
        assert_packets(expected, actual, origin.count() - before)
        # No duplicate/reassembled third reply is allowed. This silence is
        # supplementary to exact replies, target identity and origin counts.
        require(association.receive(silence=True) is None, "UDP returned an extra datagram")
    peer = origin.peer()
    require(peer[0] == origin.host and 1 <= peer[1] <= 65535, "UDP origin source escaped loopback")


def multiple_targets(port: int, first: UdpOrigin, second: UdpOrigin) -> None:
    before = first.count(), second.count()
    expected = [(first.host, first.port, b"trojan-target-one"),
                (second.host, second.port, b"trojan-target-two")]
    with udp.Association(port) as association:
        for host, target_port, payload in expected:
            association.send(udp.datagram(host, target_port, payload))
        actual = [association.receive(), association.receive()]
        assert_packets(expected, actual, first.count() - before[0] + second.count() - before[1])
        require(first.count() == before[0] + 1 and second.count() == before[1] + 1,
                "UDP packets crossed origin targets")


def tcp_case(port: int, origin: ss.PayloadOrigin, **options: object) -> None:
    before = origin.count()
    ss.tcp_exchange(port, origin, **options)
    require(origin.count() == before + 1, "TCP origin connection count differs")


def http_connect_case(port: int, origin: ss.PayloadOrigin) -> None:
    payload = b"native-trojan-http-CONNECT\x00\xff"
    before = origin.count()
    with connect(port) as stream:
        reply = request_tunnel(stream, "http", "127.0.0.1", origin.port,
                               struct.pack("!I", len(payload)) + payload, half_close=False)
        require(bool(reply["accepted"]), "valid HTTP CONNECT was rejected")
        require(exact(stream, len(payload) + 5) == b"echo:" + payload, "HTTP CONNECT lost application bytes")
        require(stream.recv(1) == b"", "HTTP CONNECT lost origin EOF")
    require(origin.count() == before + 1, "HTTP CONNECT origin connection count differs")


def assert_closed(stream: socket.socket, *, timeout: float = REJECT_TIMEOUT) -> None:
    stream.settimeout(timeout)
    try:
        require(stream.recv(1) == b"", "rejected route returned application bytes")
    except ConnectionResetError:
        pass  # Actual peer reset is positive evidence; a timeout is a failure.


def negative_tcp(port: int, origin: ss.PayloadOrigin, *, timeout: float | None = None) -> dict[str, object]:
    before = origin.count()
    started = time.monotonic()
    timeout = REJECT_TIMEOUT if timeout is None else timeout
    payload = b"trojan-negative-must-not-reach-origin"
    with connect(port) as stream:
        stream.settimeout(timeout)
        stream.sendall(b"\x05\x01\x00")
        require(exact(stream, 2) == b"\x05\x00", "negative fixture SOCKS negotiation failed")
        stream.sendall(b"\x05\x01\x00" + socks_address("127.0.0.1", origin.port)
                       + struct.pack("!I", len(payload)) + payload)
        deadline = time.monotonic() + timeout
        try:
            first = stream.recv(1)
            if first:
                require(first == b"\x05", "negative SOCKS reply version differs")
                status, reserved, family = exact(stream, 3)
                require(status <= 8 and reserved == 0, "negative SOCKS reply is malformed")
                require(family in (1, 3, 4), "negative SOCKS reply address type differs")
                length = exact(stream, 1)[0] if family == 3 else (4 if family == 1 else 16)
                exact(stream, length + 2)
                remaining = deadline - time.monotonic()
                require(remaining > 0, "negative route failed its close deadline")
                assert_closed(stream, timeout=remaining)
        except ConnectionResetError:
            pass
    require(origin.count() == before, "failed Trojan authentication/TLS reached the origin")
    return {"peer_closed": True, "origin_reached": False,
            "seconds": round(time.monotonic() - started, 6)}


def negative_udp(port: int, origin: UdpOrigin) -> None:
    # Establish direct origin health with a distinct control packet immediately
    # before testing rejection. No candidate request is retried.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        control.settimeout(udp.UDP_TIMEOUT)
        control.sendto(b"negative-udp-positive-control", (origin.host, origin.port))
        payload, peer = control.recvfrom(128)
        require(payload == b"negative-udp-positive-control" and peer == (origin.host, origin.port),
                "negative UDP origin positive control failed")
    before = origin.count()
    with udp.Association(port) as association:
        association.send(udp.datagram(origin.host, origin.port, b"must-not-arrive"))
        require(association.receive(silence=True) is None, "rejected Trojan UDP returned a datagram")
    require(origin.count() == before, "rejected Trojan UDP reached the origin")


def prepare_artifact_directory(path: Path | None) -> Path | None:
    if path is None:
        return None
    path = path.expanduser().resolve()
    path.mkdir(mode=0o700, parents=False, exist_ok=False)
    return path


def write_report(path: Path, summary: dict[str, object]) -> None:
    # No production data, configuration, temporary PEM, keys or subprocess logs.
    path.write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8")


class Report:
    def __init__(self):
        self.cases: list[dict[str, object]] = []
        self.passed = 0
        self.failed = 0
        self.policy_passed = 0
        self.policy_failed = 0
        self.observations = 0

    def case(self, name, action, *, category="strict"):
        require(category in ("strict", "rust-policy", "observation"), "unknown report category")
        require(len(self.cases) < MAX_CASES, "native Trojan case bound exceeded")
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
                "scope": "Rust/Go outbounds to native Go Trojan TLS/WSS inbound; no Rust inbound",
                "go_policy_difference": "udp:false skips unsupported rule and falls back to DIRECT; Rust rejects"}


def run_suite(report: Report, binaries: dict[str, Path], go: Path, geo: int) -> None:
    with contextlib.ExitStack() as fixtures:
        certificates = fixtures.enter_context(Certificates())
        origin = fixtures.enter_context(ss.PayloadOrigin())
        banner = fixtures.enter_context(ss.PayloadOrigin(banner=True))
        half = fixtures.enter_context(ss.PayloadOrigin(half_close=True))
        web = fixtures.enter_context(http.RawOrigin("trojan-origin"))
        first = fixtures.enter_context(UdpOrigin())
        second = fixtures.enter_context(UdpOrigin())
        ipv6 = fixtures.enter_context(UdpOrigin("::1"))
        password = "synthetic-trojan-" + secrets.token_hex(12)
        for ws in (False, True):
            ready, endpoint = free_port(), free_port()
            while ready == endpoint:
                endpoint = free_port()
            backend = backend_configuration(ready, endpoint, password, geo, certificates, ws=ws)
            with Candidate("go-trojan-backend", go, ready, backend, go_ready=True), GoLoopbackBridge(endpoint) as bridge:
                for name, binary in binaries.items():
                    label = f"trojan/{'wss' if ws else 'tls'}/{name}-outbound-to-native-go"
                    base = {"network": "ws", "ws-opts": {"path": WS_PATH,
                            "headers": {"Host": SERVER_NAME, "X-Synthetic": "trojan-fixture"}}} if ws else {}

                    def run(action, *, changes=None, user=password, trusted=False):
                        port = free_port()
                        config = frontend_configuration(port, bridge.port, user, geo, extra={**base, **(changes or {})})
                        environment = trust_environment(certificates) if trusted else None
                        with Candidate(name, binary, port, config, environment=environment, go_ready=name == "go"):
                            return action(port)

                    def streams(port):
                        tcp_case(port, origin)
                        tcp_case(port, origin, host="localhost")
                        tcp_case(port, origin, large=True)
                        tcp_case(port, banner)
                        http_connect_case(port, origin)

                    report.case(label + "/socks-http-domain-large-fragmented-banner", lambda: run(streams))
                    if not ws:
                        # WebSocket is message framed and does not carry TCP
                        # write-half-close; test the native TLS transport here.
                        report.case(label + "/tcp-write-half-close", lambda: run(lambda port: tcp_case(port, half)))

                    def forward(port):
                        http.upload(port, web, chunked=False)
                        http.upload(port, web, chunked=True)
                        http.chunked_response(port, web)
                    report.case(label + "/http-forward-streaming-and-trailers", lambda: run(forward))

                    def packets(port):
                        udp_case(port, first, b"trojan-udp\x00\xff")
                        udp_case(port, ipv6, b"trojan-ipv6")
                        udp_case(port, first, b"")
                        udp_case(port, first, bytes(index % 251 for index in range(8192)))
                        udp_case(port, first, bytes(index % 251 for index in range(8193)))
                    report.case(label + "/udp-ipv4-ipv6-empty-8192-8193-split", lambda: run(packets))
                    report.case(label + "/udp-same-association-multiple-targets",
                                lambda: run(lambda port: multiple_targets(port, first, second)))
                    report.case(label + "/empty-password-tcp-and-udp",
                                lambda: run(lambda port: (tcp_case(port, origin), udp_case(port, first, b"empty-password")), user=""))
                    report.case(label + "/verified-child-root",
                                lambda: run(lambda port: (tcp_case(port, origin), udp_case(port, first, b"verified-root")),
                                            changes={"skip-cert-verify": False}, trusted=True))
                    reject_timeout = GO_REJECT_TIMEOUT if name == "go" else REJECT_TIMEOUT
                    report.case(label + "/untrusted-root-rejected-with-eof",
                                lambda: run(lambda port: negative_tcp(port, origin, timeout=reject_timeout), changes={"skip-cert-verify": False}))
                    report.case(label + "/wrong-servername-rejected-with-eof",
                                lambda: run(lambda port: negative_tcp(port, origin, timeout=reject_timeout),
                                            changes={"skip-cert-verify": False, "sni": "wrong.synthetic.test"}, trusted=True))
                    report.case(label + "/wrong-password-tcp-eof-and-no-udp-origin",
                                lambda: run(lambda port: (negative_tcp(port, origin), negative_udp(port, first)), user="incorrect-synthetic"))
                    if name == "rust":
                        report.case(label + "/udp-requires-explicit-opt-in",
                                    lambda: run(lambda port: (tcp_case(port, origin), negative_udp(port, first)),
                                                changes={"udp": False}), category="rust-policy")
                    else:
                        def go_udp_disabled(port):
                            # Deliberately invalid auth rules out successful
                            # Trojan forwarding: TCP must close without an
                            # origin connection, while UDP still echoes exactly.
                            rejection = negative_tcp(port, origin)
                            udp_case(port, first, b"go-udp-disabled-direct-fallback")
                            return {"udp_false_delivered": True, "origin_packets_verified": 1,
                                    "invalid_password_tcp_rejected": rejection,
                                    "origin_peer": first.peer(),
                                    "routing": "Go skips unsupported UDP rule, then falls back to DIRECT",
                                    "counted_as_strict_pass": False}
                        report.case(label + "/go-udp-false-direct-fallback",
                                    lambda: run(go_udp_disabled, changes={"udp": False}, user="incorrect-synthetic"),
                                    category="observation")
                    for variant, alpn in [("empty", []), ("custom", ["synthetic/1", "http/1.1"] if ws else ["synthetic/1"])]:
                        report.case(label + f"/explicit-alpn-{variant}",
                                    lambda protocols=alpn: run(lambda port: (tcp_case(port, origin), udp_case(port, first, b"alpn-options")),
                                                               changes={"alpn": protocols}))
                    if ws:
                        report.case(label + "/early-data-sec-websocket-protocol",
                                    lambda: run(lambda port: (tcp_case(port, origin, large=True), udp_case(port, first, b"ws-early-data")),
                                                changes={"ws-opts": {"path": WS_PATH, "headers": {"Host": SERVER_NAME},
                                                                     "max-early-data": 128, "early-data-header-name": "Sec-WebSocket-Protocol"}}))
                        report.case(label + "/early-data-partial-header-followed-by-frames",
                                    lambda: run(lambda port: (tcp_case(port, origin, large=True), udp_case(port, first, b"ws-partial-early-data")),
                                                changes={"ws-opts": {"path": WS_PATH,
                                                                     "max-early-data": 32, "early-data-header-name": "Sec-WebSocket-Protocol"}}))
                    else:
                        report.case(label + "/default-sni-ip-certificate-verification",
                                    lambda: run(lambda port: tcp_case(port, origin),
                                                changes={"sni": "", "skip-cert-verify": False}, trusted=True))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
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
    emit("SCOPE", go_baseline=GO_BASELINE, native_go_trojan=True, tls_mandatory=True,
         transports=["tls", "wss"], grpc_tested=False, rust_inbound_tested=False,
         go_only=args.go_only, loopback_source_reserved=True,
         datagram_semantics="8193 bytes become two independent same-target datagrams; no reassembly",
         native_failures_are_not_skips=True)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as disabled_geo:
            disabled_geo.bind(("127.0.0.1", 0))
            run_suite(report, binaries, args.go_binary, disabled_geo.getsockname()[1])
    except (AssertionError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report.case("trojan-fixture-or-candidate-lifecycle", lambda: (_ for _ in ()).throw(error))
    summary = report.summary(go_only=args.go_only)
    try:
        if args.json_output is not None:
            write_report(args.json_output, summary)
        if artifacts is not None:
            write_report(artifacts / "summary.json", summary)
    except OSError as error:
        report.case("trojan-report-write", lambda: (_ for _ in ()).throw(error))
    emit("SUMMARY", **{key: value for key, value in report.summary(go_only=args.go_only).items() if key != "cases"})
    return int(bool(report.failed or report.policy_failed))


if __name__ == "__main__":
    sys.exit(main())
