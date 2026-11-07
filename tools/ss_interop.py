#!/usr/bin/env python3
"""Classic Shadowsocks AEAD outbound acceptance against fixed Go SS listeners.

Only synthetic credentials and loopback endpoints are used. The backend is
always the supplied Go binary's native Shadowsocks listener; this tool does
not claim Go-to-Rust SS server interoperability. --go-only validates fixtures
without starting Rust. Python's standard library is sufficient; this tool
never builds, downloads, or reads production configuration.
"""

from __future__ import annotations

import argparse
import contextlib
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
import udp_interop as udp
from tcp_interop import Candidate, Checks, binary_path, configuration, connect, emit, exact, free_port, require, socks_address, socks5_reply


CIPHERS = ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305")
MAX_TRANSFER = 131072
TCP_TIMEOUT = 3.0
BANNER = b"ss-origin-banner-before-client-application-data"


class PayloadOrigin:
    """One owned thread, one active socket, and a fixed-size payload protocol."""

    def __init__(self, *, half_close: bool = False, banner: bool = False):
        self.half_close, self.banner = half_close, banner
        self.lock = threading.Lock()
        self.active: socket.socket | None = None
        self.accepted = 0

    def __enter__(self) -> PayloadOrigin:
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.serve, name="ss-payload-origin", daemon=True)
        self.thread.start()
        return self

    def count(self) -> int:
        with self.lock:
            return self.accepted

    def serve(self) -> None:
        while not self.stopped.is_set():
            try:
                stream, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                self.active = stream
                self.accepted += 1
            try:
                with stream:
                    stream.settimeout(TCP_TIMEOUT)
                    if self.banner:
                        stream.sendall(BANNER)
                    length = struct.unpack("!I", exact(stream, 4))[0]
                    require(length <= MAX_TRANSFER, "application fixture length exceeds its bound")
                    payload = exact(stream, length)
                    if self.half_close:
                        require(stream.recv(1) == b"", "write-half-close was not propagated")
                    response = b"echo:" + payload
                    for offset in range(0, len(response), 251):
                        stream.sendall(response[offset:offset + 251])
            except (OSError, AssertionError, ValueError):
                # Failed/aborted connections remain local to this fixture.
                pass
            finally:
                with self.lock:
                    self.active = None

    def __exit__(self, exception_type: object, *_: object) -> None:
        self.stopped.set()
        self.listener.close()
        with self.lock:
            if self.active is not None:
                with contextlib.suppress(OSError):
                    self.active.shutdown(socket.SHUT_RDWR)
                self.active.close()
        self.thread.join(2.0)
        if exception_type is None:
            require(not self.thread.is_alive(), "payload origin did not stop within its deadline")


def safe_configuration(port: int, disabled_geo_port: int, *, rules: tuple[str, ...] = ("MATCH,DIRECT",)) -> str:
    text = configuration(port, rules=rules)
    text += "find-process-mode: off\nntp: {enable: false}\n"
    # No GEO rules/providers/UI are enabled. These defensive URLs additionally
    # ensure an accidental geo-resource initialization cannot contact the web.
    text += "geox-url: " + json.dumps({key: f"http://127.0.0.1:{disabled_geo_port}/disabled" for key in ("geoip", "geosite", "mmdb", "asn")}) + "\n"
    return text


def backend_configuration(ready: int, ss_port: int, cipher: str, password: str, disabled_geo_port: int) -> str:
    text = safe_configuration(ready, disabled_geo_port)
    text += "listeners: " + json.dumps([{
        "name": "ss-loopback-fixture", "type": "shadowsocks", "listen": "127.0.0.1",
        "port": str(ss_port), "cipher": cipher, "password": password, "udp": True,
    }]) + "\n"
    return text


def frontend_configuration(
    port: int,
    ss_port: int,
    cipher: str,
    password: str,
    disabled_geo_port: int,
    *,
    udp_enabled: bool = True,
    recovery: bool = False,
) -> str:
    rules = ("DOMAIN,localhost,DIRECT", "MATCH,choice") if recovery else ("MATCH,choice",)
    text = safe_configuration(port, disabled_geo_port, rules=rules)
    text += "proxies: " + json.dumps([{
        "name": "ss-upstream", "type": "ss", "server": "127.0.0.1", "port": ss_port,
        "cipher": cipher, "password": password, "udp": udp_enabled,
    }]) + "\n"
    text += "proxy-groups: " + json.dumps([{"name": "choice", "type": "select", "proxies": ["ss-upstream", "REJECT"]}]) + "\n"
    return text


def tunnel(stream: socket.socket, host: str, port: int, early: bytes = b"", *, fragmented: bool = False) -> None:
    stream.settimeout(TCP_TIMEOUT)
    stream.sendall(b"\x05\x01\x00")
    require(exact(stream, 2) == b"\x05\x00", "frontend SOCKS5 negotiation failed")
    request = b"\x05\x01\x00" + socks_address(host, port) + early
    if fragmented:
        for offset in range(0, len(request), 997):
            stream.sendall(request[offset:offset + 997])
    else:
        stream.sendall(request)
    require(bool(socks5_reply(stream)["accepted"]), "frontend rejected a valid local target")


def tcp_exchange(port: int, origin: PayloadOrigin, *, host: str = "127.0.0.1", large: bool = False) -> None:
    payload = bytes(index % 251 for index in range(70001)) if large else b"ss-early-payload\x00\xff"
    application = struct.pack("!I", len(payload)) + payload
    with connect(port) as stream:
        tunnel(stream, host, origin.port, b"" if origin.banner else application, fragmented=large)
        if origin.banner:
            require(exact(stream, len(BANNER)) == BANNER, "server-first banner required a client application write")
            stream.sendall(application)
        if origin.half_close:
            stream.shutdown(socket.SHUT_WR)
        require(exact(stream, len(payload) + 5) == b"echo:" + payload, "SS altered or truncated stream bytes")
        require(stream.recv(1) == b"", "origin EOF did not reach the client")


def wrong_tcp_password(port: int, origin: PayloadOrigin) -> dict[str, object]:
    before = origin.count()
    payload = b"wrong-password-must-not-reach-origin"
    with connect(port) as stream:
        tunnel(stream, "127.0.0.1", origin.port, struct.pack("!I", len(payload)) + payload)
        stream.settimeout(0.3)
        try:
            result = stream.recv(1)
            require(result == b"", "wrong SS password returned application bytes")
            closed = True
        except ConnectionResetError:
            closed = True
        except socket.timeout:
            closed = False
    require(origin.count() == before, "failed SS authentication fell through to DIRECT")
    return {"closed_within_300ms": closed, "origin_reached": False}


def wrong_udp_password(port: int, echo: udp.EchoEndpoint) -> None:
    with udp.Association(port) as association:
        before = echo.count()
        association.send(udp.datagram("127.0.0.1", echo.port, b"wrong-password-no-fallback"))
        require(association.receive(silence=True) is None, "wrong SS password returned a UDP payload")
        require(echo.count() == before, "wrong SS password fell through to DIRECT")


def udp_policy_probe(port: int, echo: udp.EchoEndpoint) -> dict[str, object]:
    with udp.Association(port) as association:
        first, second = b"ss-policy-first", b"ss-policy-direct-recovery"
        before = echo.count()
        association.send(udp.datagram("127.0.0.1", echo.port, first))
        reply = association.receive(silence=True)
        require(reply is None or reply == ("127.0.0.1", echo.port, first), "policy probe returned corrupted first UDP payload")
        reached = echo.count() != before
        association.send(udp.datagram("localhost", echo.port, second))
        recovery = association.receive(silence=True)
        require(recovery is None or recovery == ("127.0.0.1", echo.port, second), "policy probe returned corrupted recovery payload")
        return {"first_delivered": reply is not None, "origin_reached_first": reached, "direct_recovery_delivered": recovery is not None}


def rust_udp_policy(port: int, echo: udp.EchoEndpoint) -> dict[str, object]:
    result = udp_policy_probe(port, echo)
    require(not result["first_delivered"] and not result["origin_reached_first"], "unusable SS UDP route must fail closed")
    require(bool(result["direct_recovery_delivered"]), "failed SS route must not poison later per-packet DIRECT routing")
    return result


def observe(checks: Checks, name: str, values: dict[str, object]) -> None:
    checks.observations += 1
    differs = "rust" in values and "go" in values and values["rust"] != values["go"]
    checks.differences += int(differs)
    emit("OBSERVATION", case=name, values=values, different=differs, counted_as_strict_pass=False)


def wait_for_ss_listener(port: int) -> None:
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.02)
    raise AssertionError("Go native SS listener did not bind its loopback port")


def run_suite(checks: Checks, policies: Checks, binaries: dict[str, Path], go: Path, disabled_geo_port: int) -> None:
    with contextlib.ExitStack() as fixtures:
        origin = fixtures.enter_context(PayloadOrigin())
        half_close = fixtures.enter_context(PayloadOrigin(half_close=True))
        banner = fixtures.enter_context(PayloadOrigin(banner=True))
        http_origin = fixtures.enter_context(http.RawOrigin("ss-origin"))
        echo = fixtures.enter_context(udp.EchoEndpoint())
        for cipher in CIPHERS:
            password = secrets.token_urlsafe(24)
            ready, ss_port = free_port(), free_port()
            while ss_port == ready:
                ss_port = free_port()
            backend = backend_configuration(ready, ss_port, cipher, password, disabled_geo_port)
            with Candidate("go-ss-backend", go, ready, backend):
                wait_for_ss_listener(ss_port)
                timings: dict[str, object] = {}
                failed_route_policies: dict[str, object] = {}
                disabled_policies: dict[str, object] = {}
                for name, binary in binaries.items():
                    port = free_port()
                    while port in (ready, ss_port):
                        port = free_port()
                    config = frontend_configuration(port, ss_port, cipher, password, disabled_geo_port)
                    label = f"ss/{cipher}/{name}-outbound-to-go-inbound"
                    with Candidate(name, binary, port, config):
                        checks.case(f"{label}/tcp-ipv4-early", lambda: tcp_exchange(port, origin))
                        checks.case(f"{label}/tcp-localhost", lambda: tcp_exchange(port, origin, host="localhost"))
                        checks.case(f"{label}/tcp-fragmented-first-payload-over-64k", lambda: tcp_exchange(port, origin, large=True))
                        checks.case(f"{label}/tcp-write-half-close", lambda: tcp_exchange(port, half_close))
                        checks.case(f"{label}/tcp-server-first-banner", lambda: tcp_exchange(port, banner))
                        checks.case(f"{label}/http-streaming-content-length", lambda: http.upload(port, http_origin, chunked=False))
                        checks.case(f"{label}/http-streaming-chunked-trailers", lambda: http.upload(port, http_origin, chunked=True))
                        checks.case(f"{label}/http-response-trailers", lambda: http.chunked_response(port, http_origin))
                        for case, host, payload in [
                            ("ipv4", "127.0.0.1", b"ss-udp\x00\xff"),
                            ("domain", "localhost", b"ss-domain"),
                            ("empty", "127.0.0.1", b""),
                            ("8192", "127.0.0.1", bytes(index % 251 for index in range(8192))),
                        ]:
                            checks.case(f"{label}/udp-{case}", lambda h=host, p=payload: udp.ordinary_exchange(port, echo, False, h, p))

                    wrong = frontend_configuration(port, ss_port, cipher, secrets.token_urlsafe(24), disabled_geo_port, recovery=True)
                    with Candidate(name, binary, port, wrong):
                        result = checks.case(f"{label}/tcp-wrong-password-no-direct-fallback", lambda: wrong_tcp_password(port, origin))
                        if result is not None:
                            timings[name] = result
                        checks.case(f"{label}/udp-wrong-password-no-direct-fallback", lambda: wrong_udp_password(port, echo))
                        # Fixed Go pins UDP NAT selection for this tuple after
                        # its first packet; Rust deliberately routes each packet.
                        if name == "rust":
                            result = policies.case(f"rust-policy/{cipher}/udp-wrong-password-per-packet-recovery", lambda: rust_udp_policy(port, echo))
                        else:
                            result = udp_policy_probe(port, echo)
                        if result is not None:
                            failed_route_policies[name] = result

                    disabled = frontend_configuration(port, ss_port, cipher, password, disabled_geo_port, udp_enabled=False, recovery=True)
                    with Candidate(name, binary, port, disabled):
                        # Go tunnel.go skips adapters without UDP support and
                        # finally defaults to DIRECT; this is an explicit Rust
                        # fail-closed policy divergence, not a weakened check.
                        if name == "rust":
                            result = policies.case(f"rust-policy/{cipher}/udp-disabled-no-direct-fallback-and-recovery", lambda: rust_udp_policy(port, echo))
                        else:
                            result = udp_policy_probe(port, echo)
                        if result is not None:
                            disabled_policies[name] = result
                observe(checks, f"ss/{cipher}/wrong-password-close-timing", timings)
                observe(checks, f"ss/{cipher}/udp-failed-route-per-packet-recovery", failed_route_policies)
                observe(checks, f"ss/{cipher}/udp-disabled-fail-closed", disabled_policies)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    args = parser.parse_args()
    if not args.go_only and args.rust_binary is None:
        parser.error("--rust-binary is required unless --go-only is selected")
    binaries = {"go": args.go_binary}
    if not args.go_only:
        binaries["rust"] = args.rust_binary
    checks = Checks()
    policies = Checks()
    emit("SCOPE", backend="fixed Go native Shadowsocks listener", rust_ss_inbound_tested=False,
         go_only=args.go_only, ciphers=CIPHERS)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as disabled_geo:
            disabled_geo.bind(("127.0.0.1", 0))
            run_suite(checks, policies, binaries, args.go_binary, disabled_geo.getsockname()[1])
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="ss-fixture-or-candidate-lifecycle", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed,
         rust_policy_passed=policies.passed, rust_policy_failed=policies.failed,
         observations=checks.observations, observed_differences=checks.differences)
    return 1 if checks.failed or policies.failed else 0


if __name__ == "__main__":
    sys.exit(main())
