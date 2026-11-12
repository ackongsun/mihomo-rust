#!/usr/bin/env python3
"""SOCKS5 UDP loopback acceptance and fixed Go/Rust interoperability.

All configurations are synthetic. No build, download, real subscription or
external endpoint is used. A single bounded echo thread serves all cases.
Strict checks cover common wire behavior and authenticated proxy chains in
both Go UDP outbound -> Rust inbound and Rust outbound -> Go inbound directions.
Association ownership, endpoint filtering, datagram bounds and per-datagram
policy differences are reported separately as observations, never as strict
Go equivalence. The 60-second idle TTL is exercised by Rust virtual-clock tests,
not by adding a minute-long wall-clock delay to this tool.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import ipaddress
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Callable

from tcp_interop import (
    AUTH_PASS,
    AUTH_USER,
    Candidate,
    Checks,
    binary_path,
    configuration,
    connect,
    emit,
    exact,
    free_port,
    require,
    socks_address,
    socks5_reply,
)


MAX_DATAGRAM = 65535
UDP_TIMEOUT = 2.0
SILENCE_TIMEOUT = 0.25
ASSOCIATION_BUDGET = 64
RELAY_SOURCE_DROP_BUDGET = 16


def datagram(host: str, port: int, payload: bytes) -> bytes:
    frame = b"\x00\x00\x00" + socks_address(host, port) + payload
    require(len(frame) <= MAX_DATAGRAM, "synthetic datagram exceeds its bound")
    return frame


def parse_datagram(frame: bytes) -> tuple[str, int, bytes]:
    require(4 <= len(frame) <= MAX_DATAGRAM, "invalid UDP reply length")
    require(frame[:3] == b"\x00\x00\x00", "invalid UDP reply RSV/FRAG")
    family, offset = frame[3], 4
    if family in (1, 4):
        length = 4 if family == 1 else 16
        require(len(frame) >= offset + length + 2, "truncated UDP reply IP")
        host = str(ipaddress.ip_address(frame[offset:offset + length]))
        offset += length
    else:
        require(family == 3 and len(frame) > offset, "invalid UDP reply address family")
        length = frame[offset]
        offset += 1
        require(length > 0 and len(frame) >= offset + length + 2, "truncated UDP reply domain")
        host = frame[offset:offset + length].decode("ascii")
        offset += length
    port = struct.unpack("!H", frame[offset:offset + 2])[0]
    return host, port, frame[offset + 2:]


def udp_socket() -> socket.socket:
    endpoint = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    endpoint.bind(("127.0.0.1", 0))
    endpoint.settimeout(UDP_TIMEOUT)
    return endpoint


class EchoEndpoint:
    """Exactly one fixture thread, one socket, and a bounded last-peer record."""

    def __enter__(self) -> EchoEndpoint:
        self.socket = udp_socket()
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.stopped = threading.Event()
        self.lock = threading.Lock()
        self.received = 0
        self.last_peer: tuple[str, int] | None = None
        self.thread = threading.Thread(target=self.serve, name="udp-interop-echo", daemon=True)
        self.thread.start()
        return self

    def serve(self) -> None:
        while not self.stopped.is_set():
            try:
                payload, peer = self.socket.recvfrom(MAX_DATAGRAM)
                with self.lock:
                    self.received += 1
                    self.last_peer = peer
                self.socket.sendto(payload, peer)
            except socket.timeout:
                continue
            except OSError:
                return

    def count(self) -> int:
        with self.lock:
            return self.received

    def peer(self) -> tuple[str, int]:
        with self.lock:
            require(self.last_peer is not None, "echo has not received a packet")
            return self.last_peer

    def __exit__(self, *_: object) -> None:
        self.stopped.set()
        self.socket.close()
        self.thread.join(2.0)
        require(not self.thread.is_alive(), "UDP echo fixture did not stop")


class Association:
    def __init__(self, port: int, *, authenticated: bool = False, allow_reject: bool = False):
        self.port = port
        self.authenticated = authenticated
        self.allow_reject = allow_reject
        self.control: socket.socket | None = None
        self.socket: socket.socket | None = None
        self.endpoint: tuple[str, int] | None = None
        self.accepted = False
        self.unexpected_relay_packets = 0
        self.last_unexpected_relay: tuple[str, int] | None = None

    def __enter__(self) -> Association:
        try:
            self.control = connect(self.port)
            method = 2 if self.authenticated else 0
            self.control.sendall(bytes([5, 1, method]))
            require(exact(self.control, 2) == bytes([5, method]), "UDP method negotiation differs")
            if self.authenticated:
                user, password = AUTH_USER.encode(), AUTH_PASS.encode()
                self.control.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
                require(exact(self.control, 2) == b"\x01\x00", "UDP authentication failed")
            self.control.sendall(b"\x05\x03\x00" + socks_address("0.0.0.0", 0))
            reply = socks5_reply(self.control)
            self.accepted = bool(reply["accepted"])
            if not self.accepted:
                require(self.allow_reject, "UDP ASSOCIATE was rejected")
                return self
            host, port = reply["bound"]
            require(int(port) != 0, "UDP ASSOCIATE returned a zero BND port")
            address = ipaddress.ip_address(str(host))
            require(address.version == 4, "IPv4 fixture received a non-IPv4 relay endpoint")
            if address.is_unspecified:
                host = "127.0.0.1"
            require(ipaddress.ip_address(str(host)).is_loopback, "relay BND escaped loopback")
            self.endpoint = str(host), int(port)
            self.socket = udp_socket()
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def close_control(self) -> None:
        if self.control is not None:
            self.control.close()
            self.control = None

    def __exit__(self, *_: object) -> None:
        self.close_control()
        if self.socket is not None:
            self.socket.close()
            self.socket = None

    def send(self, frame: bytes, source: socket.socket | None = None) -> None:
        require(self.endpoint is not None, "association has no UDP endpoint")
        source = self.socket if source is None else source
        require(source is not None, "association has no client UDP socket")
        source.sendto(frame, self.endpoint)

    def receive(self, source: socket.socket | None = None, *, silence: bool = False) -> tuple[str, int, bytes] | None:
        source = self.socket if source is None else source
        require(source is not None, "association has no client UDP socket")
        require(self.endpoint is not None, "association has no expected relay endpoint")
        previous = source.gettimeout()
        deadline = time.monotonic() + (SILENCE_TIMEOUT if silence else UDP_TIMEOUT)
        dropped = 0
        accepted_source = False
        try:
            while True:
                remaining = deadline - time.monotonic()
                try:
                    if remaining <= 0:
                        raise socket.timeout("UDP receive deadline expired")
                    source.settimeout(remaining)
                    frame, sender = source.recvfrom(MAX_DATAGRAM)
                except socket.timeout as error:
                    if silence:
                        return None
                    raise socket.timeout(
                        f"UDP relay receive timed out: expected={self.endpoint}, "
                        f"ignored_packets={dropped}, last_unexpected={self.last_unexpected_relay}"
                    ) from error
                except ConnectionRefusedError:
                    if silence:
                        return None
                    raise
                if sender == self.endpoint:
                    accepted_source = True
                    return parse_datagram(frame)
                # A reused client port may receive a delayed old-association
                # reply. Like a SOCKS client, accept only this association's
                # BND source; never parse or deliver an unrelated datagram.
                dropped += 1
                self.unexpected_relay_packets += 1
                self.last_unexpected_relay = sender
                if dropped >= RELAY_SOURCE_DROP_BUDGET:
                    if silence:
                        raise AssertionError("UDP relay source-drop budget exhausted before silence could be established")
                    raise socket.timeout(
                        f"UDP relay source-drop budget exhausted: actual={sender}, "
                        f"expected={self.endpoint}, ignored_packets={dropped}"
                    )
        finally:
            source.settimeout(previous)
            if dropped:
                emit("FIXTURE_SOURCE_FILTER", actual=self.last_unexpected_relay,
                     expected=self.endpoint, client=source.getsockname(),
                     ignored_packets=dropped, accepted_relay_source=accepted_source)

    def exchange(self, echo: EchoEndpoint, payload: bytes, *, host: str = "127.0.0.1") -> bytes:
        self.send(datagram(host, echo.port, payload))
        reply = self.receive()
        require(reply is not None, "UDP relay omitted its reply")
        address, port, received = reply
        require(address == "127.0.0.1" and port == echo.port, "UDP reply lost the actual origin endpoint")
        require(received == payload, "UDP payload was altered or truncated")
        return received


def fixture_checks() -> None:
    for host in ["127.0.0.1", "::1", "localhost"]:
        for payload in [b"", b"synthetic\x00\xff"]:
            require(parse_datagram(datagram(host, 32123, payload)) == (host, 32123, payload), "UDP framing roundtrip failed")
    for frame in [b"", b"\x00\x00\x01\x01", b"\x01\x00\x00\x01", b"\x00\x00\x00\x01\x7f"]:
        try:
            parse_datagram(frame)
        except AssertionError:
            continue
        raise AssertionError("fixture parser accepted a malformed UDP frame")


def ordinary_exchange(port: int, echo: EchoEndpoint, authenticated: bool, host: str, payload: bytes) -> None:
    with Association(port, authenticated=authenticated) as association:
        association.exchange(echo, payload, host=host)


def malformed_then_valid(port: int, echo: EchoEndpoint, authenticated: bool) -> None:
    with Association(port, authenticated=authenticated) as association, udp_socket() as other:
        frame = datagram("127.0.0.1", echo.port, b"bad-must-not-pin")
        for index in [0, 1, 2]:
            malformed = bytearray(frame)
            malformed[index] = 1
            association.send(bytes(malformed), other)
            require(association.receive(other, silence=True) is None, "malformed UDP packet produced a response")
        association.exchange(echo, b"good-after-invalid-source-port")


def wrong_authentication(port: int) -> None:
    with connect(port) as control:
        control.sendall(b"\x05\x01\x02")
        require(exact(control, 2) == b"\x05\x02", "UDP authentication was not requested")
        user, password = AUTH_USER.encode(), b"incorrect"
        control.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
        require(exact(control, 2) == b"\x01\x01", "invalid UDP credentials were accepted")


def rejected_packet(port: int, echo: EchoEndpoint) -> None:
    with Association(port) as association:
        before = echo.count()
        association.send(datagram("127.0.0.1", echo.port, b"must-not-reach-origin"))
        require(association.receive(silence=True) is None, "rejected UDP route produced a response")
        require(echo.count() == before, "rejected UDP route reached the origin")


def strict_suite(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    for name, binary in binaries.items():
        for authenticated in [False, True]:
            port = free_port()
            with Candidate(name, binary, port, configuration(port, authenticated=authenticated), go_ready=name == "go"):
                for case, host, payload in [
                    ("ipv4", "127.0.0.1", b"udp-echo\x00\xff"),
                    ("domain-localhost", "localhost", b"domain-echo"),
                    ("empty-payload", "127.0.0.1", b""),
                ]:
                    checks.case(f"udp/{name}/{'auth' if authenticated else 'open'}/{case}", lambda h=host, p=payload: ordinary_exchange(port, echo, authenticated, h, p))
                checks.case(f"udp/{name}/{'auth' if authenticated else 'open'}/bad-rsv-frag-cannot-pin", lambda: malformed_then_valid(port, echo, authenticated))
                if authenticated:
                    checks.case(f"udp/{name}/wrong-auth", lambda: wrong_authentication(port))
        for target in ["DIRECT", "REJECT", "REJECT-DROP"]:
            port = free_port()
            config = configuration(port, rules=("MATCH,choice",))
            config += "proxy-groups: " + json.dumps([{"name": "choice", "type": "select", "proxies": [target]}]) + "\n"
            with Candidate(name, binary, port, config, go_ready=name == "go"):
                checks.case(f"udp/{name}/select-{target.lower()}", lambda t=target: ordinary_exchange(port, echo, False, "127.0.0.1", b"selected") if t == "DIRECT" else rejected_packet(port, echo))


def chain_check(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    pairs = [("go", "go")] if "rust" not in binaries else [("go", "rust"), ("rust", "go"), ("rust", "rust")]
    for frontend_name, backend_name in pairs:
        backend_port, frontend_port = free_port(), free_port()
        while frontend_port == backend_port:
            frontend_port = free_port()
        config = configuration(frontend_port, rules=("MATCH,choice",))
        config += "proxies: " + json.dumps([{
            "name": "upstream", "type": "socks5", "server": "127.0.0.1", "port": backend_port,
            "username": AUTH_USER, "password": AUTH_PASS, "udp": True,
        }]) + "\n"
        config += "proxy-groups: " + json.dumps([{"name": "choice", "type": "select", "proxies": ["upstream"]}]) + "\n"
        with contextlib.ExitStack() as stack:
            stack.enter_context(Candidate(backend_name, binaries[backend_name], backend_port, configuration(backend_port, authenticated=True), go_ready=backend_name == "go"))
            stack.enter_context(Candidate(frontend_name, binaries[frontend_name], frontend_port, config, go_ready=frontend_name == "go"))
            for case, host, payload in [
                ("domain", "localhost", b"udp-authenticated-chain"),
                ("ipv4", "127.0.0.1", b"udp-proxy-ipv4\x00\xff"),
                ("empty", "127.0.0.1", b""),
                ("8192-bytes", "127.0.0.1", bytes(index % 251 for index in range(8192))),
            ]:
                checks.case(f"udp/chain/{frontend_name}-outbound-to-{backend_name}-inbound/auth-{case}", lambda h=host, p=payload: ordinary_exchange(frontend_port, echo, False, h, p))


def network_port_rules(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    # Hold the real UDP sender for both lanes. Its port is independent of the
    # control TCP peer, public listener, relay endpoint and wrapped destination.
    with udp_socket() as sender:
        source_port = sender.getsockname()[1]
        port = free_port()
        while port in (source_port, echo.port):
            port = free_port()
        different_source = source_port - 1
        different_listener = port - 1
        scenarios = [
            ("network-udp", "NETWORK,UDP,DIRECT", "REJECT", True),
            ("network-tcp-nonmatch", "NETWORK,tcp,REJECT", "DIRECT", True),
            ("network-udp-reject", "NETWORK,udp,REJECT", "DIRECT", False),
            ("destination-exact", f"DST-PORT,{echo.port},DIRECT", "REJECT", True),
            ("destination-union", f"DST-PORT,0/{echo.port}/65535,DIRECT", "REJECT", True),
            ("destination-reversed", f"DST-PORT,{echo.port}-{echo.port - 1},DIRECT", "REJECT", True),
            ("destination-nonmatch", f"DST-PORT,{echo.port - 1},DIRECT", "REJECT", False),
            ("source-exact", f"SRC-PORT,{source_port},DIRECT", "REJECT", True),
            ("source-nonmatch", f"SRC-PORT,{different_source},DIRECT", "REJECT", False),
            ("inbound-exact", f"IN-PORT,{port},DIRECT", "REJECT", True),
            ("inbound-nonmatch", f"IN-PORT,{different_listener},DIRECT", "REJECT", False),
        ]
        for scenario, rule, fallback, allowed in scenarios:
            config = configuration(port, rules=(rule, f"MATCH,{fallback}"))
            for name, binary in binaries.items():
                with Candidate(name, binary, port, config, go_ready=name == "go"):
                    def exercise() -> None:
                        with Association(port) as association:
                            marker = f"ports/{scenario}/{name}".encode()
                            before = echo.count()
                            association.send(datagram("127.0.0.1", echo.port, marker), source=sender)
                            if allowed:
                                received = association.receive(source=sender)
                                require(received == ("127.0.0.1", echo.port, marker), "port rule lost or changed UDP payload")
                            else:
                                require(association.receive(source=sender, silence=True) is None, "rejected UDP port rule delivered a reply")
                                require(echo.count() == before, "rejected UDP port rule leaked a packet to origin")
                    checks.case(f"udp-rules/{scenario}/{name}", exercise)


def failed_proxy_then_direct(port: int, echo: EchoEndpoint) -> None:
    with Association(port) as association:
        before = echo.count()
        association.send(datagram("127.0.0.1", echo.port, b"proxy-failure-must-not-fall-through"))
        require(association.receive(silence=True) is None, "failed or disabled UDP proxy produced a response")
        require(echo.count() == before, "failed or disabled UDP proxy leaked directly to origin")
        association.exchange(echo, b"direct-after-proxy-failure", host="localhost")


def proxy_failure_checks(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    if "rust" not in binaries:
        return
    backend_port = free_port()
    with Candidate("go", binaries["go"], backend_port, configuration(backend_port, authenticated=True), go_ready=True):
        for case, overrides in [
            ("udp-disabled", {"udp": False}),
            ("unreachable", {"port": free_port()}),
            ("wrong-proxy-auth", {"password": "incorrect"}),
        ]:
            frontend_port = free_port()
            while frontend_port in (backend_port, overrides.get("port")):
                frontend_port = free_port()
            node = {
                "name": "upstream", "type": "socks5", "server": "127.0.0.1", "port": backend_port,
                "username": AUTH_USER, "password": AUTH_PASS, "udp": True,
            }
            node.update(overrides)
            config = configuration(frontend_port, rules=("DOMAIN,localhost,DIRECT", "MATCH,upstream"))
            config += "proxies: " + json.dumps([node]) + "\n"
            with Candidate("rust", binaries["rust"], frontend_port, config):
                checks.case(f"udp/rust/proxy-failure/{case}/no-direct-fallback-and-recovery", lambda: failed_proxy_then_direct(frontend_port, echo))


def no_association(port: int, echo: EchoEndpoint) -> dict[str, object]:
    with udp_socket() as client:
        client.sendto(datagram("127.0.0.1", echo.port, b"without-control"), ("127.0.0.1", port))
        client.settimeout(SILENCE_TIMEOUT)
        try:
            frame, _ = client.recvfrom(MAX_DATAGRAM)
            delivered = parse_datagram(frame)[2] == b"without-control"
        except (socket.timeout, ConnectionRefusedError):
            delivered = False
    return {"delivered_without_association": delivered}


def closed_association(port: int, echo: EchoEndpoint) -> dict[str, object]:
    with Association(port, authenticated=True) as association:
        association.exchange(echo, b"before-control-close")
        association.close_control()
        time.sleep(0.1)
        association.send(datagram("127.0.0.1", echo.port, b"after-control-close"))
        reply = association.receive(silence=True)
        return {"delivered_after_tcp_close": reply is not None}


def changed_source(port: int, echo: EchoEndpoint) -> dict[str, object]:
    with Association(port, authenticated=True) as association, udp_socket() as other:
        association.exchange(echo, b"pin-client-port")
        association.send(datagram("127.0.0.1", echo.port, b"different-client-port"), other)
        reply = association.receive(other, silence=True)
        association.exchange(echo, b"original-port-still-live")
        return {"other_client_port_accepted": reply is not None}


def stranger_reply(port: int, echo: EchoEndpoint) -> dict[str, object]:
    with Association(port, authenticated=True) as association, udp_socket() as stranger:
        association.exchange(echo, b"register-allowed-peer")
        stranger.sendto(b"uninvited-origin-payload", echo.peer())
        reply = association.receive(silence=True)
        association.exchange(echo, b"known-origin-still-live")
        return {"uninvited_remote_reflected": reply is not None}


def large_datagram(port: int, echo: EchoEndpoint) -> dict[str, object]:
    payload = bytes(index % 251 for index in range(24000))
    with Association(port, authenticated=True) as association:
        baseline = payload[:8192]
        association.exchange(echo, baseline)
        try:
            association.send(datagram("127.0.0.1", echo.port, payload))
        except OSError as error:
            if error.errno != errno.EMSGSIZE:
                raise
            # macOS may cap local UDP sends below Go's 16 KiB receive buffer.
            # This is a host limitation before either proxy receives the test,
            # never evidence that candidate oversize handling passed.
            return {"oversize_exercised": False, "reason": "local-send-EMSGSIZE", "requested_bytes": len(payload), "baseline_complete_bytes": len(baseline)}
        reply = association.receive()
        require(reply is not None, "large UDP packet had no reply")
        received = reply[2]
        require(received == payload[:len(received)], "large datagram was corrupted")
        return {"oversize_exercised": True, "sent_bytes": len(payload), "received_bytes": len(received), "complete": received == payload, "baseline_complete_bytes": len(baseline)}


def per_packet_rules(port: int, echo: EchoEndpoint) -> dict[str, object]:
    with Association(port, authenticated=True) as association:
        association.exchange(echo, b"first-target-direct")
        association.send(datagram("localhost", echo.port, b"second-target-rejected"))
        reply = association.receive(silence=True)
        association.exchange(echo, b"direct-target-still-live")
        return {"later_rejected_target_delivered": reply is not None}


def association_budget(port: int) -> dict[str, object]:
    with contextlib.ExitStack() as stack:
        accepted = 0
        for _ in range(ASSOCIATION_BUDGET + 1):
            association = stack.enter_context(Association(port, authenticated=True, allow_reject=True))
            accepted += int(association.accepted)
        return {"requested": ASSOCIATION_BUDGET + 1, "accepted": accepted}


def observation(checks: Checks, name: str, probe: Callable[[], dict[str, object]]) -> dict[str, object]:
    try:
        return probe()
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case=name, error=str(error))
        return {"error": str(error)}


def policy_suite(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    values: dict[str, dict[str, object]] = {case: {} for case in ["no-association", "tcp-close", "changed-source-port", "stranger-reply", "large-datagram", "association-budget", "per-packet-rules"]}
    for name, binary in binaries.items():
        port = free_port()
        with Candidate(name, binary, port, configuration(port, authenticated=True), go_ready=name == "go"):
            for case, probe, secure in [
                ("no-association", lambda: no_association(port, echo), lambda result: not result["delivered_without_association"]),
                ("tcp-close", lambda: closed_association(port, echo), lambda result: not result["delivered_after_tcp_close"]),
                ("changed-source-port", lambda: changed_source(port, echo), lambda result: not result["other_client_port_accepted"]),
                ("stranger-reply", lambda: stranger_reply(port, echo), lambda result: not result["uninvited_remote_reflected"]),
                ("large-datagram", lambda: large_datagram(port, echo), lambda result: not result["oversize_exercised"] or result["complete"]),
            ]:
                result = observation(checks, f"udp/{name}/{case}", probe)
                values[case][name] = result
                if name == "rust" and "error" not in result and not secure(result):
                    checks.failed += 1
                    emit("FAIL", case=f"udp/rust/{case}", error="Rust resource or association policy was not enforced")
        # Use a fresh candidate so recently closed associations cannot affect
        # the exact admission-boundary observation.
        port = free_port()
        with Candidate(name, binary, port, configuration(port, authenticated=True), go_ready=name == "go"):
            result = observation(checks, f"udp/{name}/association-budget", lambda: association_budget(port))
            values["association-budget"][name] = result
            if name == "rust" and "error" not in result and result["accepted"] != ASSOCIATION_BUDGET:
                checks.failed += 1
                emit("FAIL", case="udp/rust/association-budget", error=f"Rust did not enforce its {ASSOCIATION_BUDGET}-association admission budget")
        port = free_port()
        with Candidate(name, binary, port, configuration(port, authenticated=True, rules=("DOMAIN,localhost,REJECT", "MATCH,DIRECT")), go_ready=name == "go"):
            result = observation(checks, f"udp/{name}/per-packet-rules", lambda: per_packet_rules(port, echo))
            values["per-packet-rules"][name] = result
            if name == "rust" and "error" not in result and result["later_rejected_target_delivered"]:
                checks.failed += 1
                emit("FAIL", case="udp/rust/per-packet-rules", error="a prior DIRECT target bypassed a later destination's REJECT rule")
    for case, result in values.items():
        if len(binaries) == 1:
            checks.observations += 1
            emit("OBSERVATION", case=f"udp-policy/{case}", different=False, comparable=False, values=result, counted_as_strict_pass=False)
        else:
            checks.observe(f"udp-policy/{case}", result)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--go-only", action="store_true", help="validate fixtures against Go before the Rust UDP binary exists")
    args = parser.parse_args()
    if args.go_only == (args.rust_binary is not None):
        parser.error("supply --rust-binary for the full suite, or --go-only without a Rust binary")
    binaries = {"go": args.go_binary}
    if args.rust_binary is not None:
        binaries = {"rust": args.rust_binary, **binaries}
    checks = Checks()
    try:
        fixture_checks()
        with EchoEndpoint() as echo:
            strict_suite(checks, binaries, echo)
            network_port_rules(checks, binaries, echo)
            chain_check(checks, binaries, echo)
            proxy_failure_checks(checks, binaries, echo)
            policy_suite(checks, binaries, echo)
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="udp-fixture-or-cleanup", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed, observations=checks.observations, observed_differences=checks.differences, go_only=args.go_only)
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
