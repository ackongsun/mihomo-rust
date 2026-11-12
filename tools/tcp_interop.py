#!/usr/bin/env python3
"""Local TCP acceptance and Rust/Go interoperability checks.

Only the Python standard library is required. The supplied binaries must
already exist; this script never builds, downloads, or reads user config.
All configurations are synthetic and all dialable endpoints are loopback.

Strict PASS cases cover application behavior, authentication, early payload,
write-half-close, handshake replies, rejection, bounded DROP cancellation, and
NETWORK/source/destination/inbound-port rules over real accepted TCP flows.
The hosts cross-check remains an OBSERVATION and is not included in the strict
interoperability count.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable

from go_loopback import _reserve_udp


SOCKET_TIMEOUT = 12.0
START_TIMEOUT = 15.0
STOP_TIMEOUT = 5.0
MAX_PAYLOAD = 65536
AUTH_USER = "interop"
AUTH_PASS = "synthetic-password"
SOCKS4_USER = "userid"
PORT_ALLOCATION_ATTEMPTS = 32


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def emit(kind: str, **fields: object) -> None:
    print(json.dumps({"kind": kind, **fields}, sort_keys=True), flush=True)


def exact(stream: socket.socket, length: int) -> bytes:
    result = bytearray()
    while len(result) < length:
        chunk = stream.recv(length - len(result))
        require(bool(chunk), "unexpected EOF during proxy handshake")
        result.extend(chunk)
    return bytes(result)


def http_head(stream: socket.socket) -> tuple[int, bytes]:
    head = bytearray()
    while not head.endswith(b"\r\n\r\n"):
        require(len(head) < 8192, "proxy response head exceeds 8192 bytes")
        head.extend(exact(stream, 1))
    status_line = bytes(head).split(b"\r\n", 1)[0].split(b" ", 2)
    require(len(status_line) >= 2, "malformed HTTP response status line")
    require(status_line[0] in (b"HTTP/1.0", b"HTTP/1.1"), "wrong HTTP version")
    return int(status_line[1]), bytes(head)


def remaining(stream: socket.socket, *, allow_reset: bool = False) -> bytes:
    result = bytearray()
    while True:
        try:
            chunk = stream.recv(4096)
        except ConnectionResetError:
            if allow_reset:
                break
            raise
        if not chunk:
            break
        result.extend(chunk)
        require(len(result) <= MAX_PAYLOAD, "unexpectedly large tunnel response")
    return bytes(result)


def socks_address(host: str, port: int) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        encoded = host.encode("ascii")
        require(0 < len(encoded) <= 255, "invalid synthetic domain")
        return b"\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", port)
    return bytes([1 if ip.version == 4 else 4]) + ip.packed + struct.pack("!H", port)


def socks5_reply(stream: socket.socket) -> dict[str, object]:
    version, status, reserved, family = exact(stream, 4)
    require(version == 5 and reserved == 0, "invalid SOCKS5 reply header")
    if family in (1, 4):
        raw = exact(stream, 4 if family == 1 else 16)
        host = str(ipaddress.ip_address(raw))
    elif family == 3:
        host = exact(stream, exact(stream, 1)[0]).decode("ascii")
    else:
        raise AssertionError("invalid SOCKS5 reply address family")
    port = struct.unpack("!H", exact(stream, 2))[0]
    return {"status": status, "bound": [host, port], "accepted": status == 0}


def connect(port: int) -> socket.socket:
    stream = socket.create_connection(("127.0.0.1", port), timeout=SOCKET_TIMEOUT)
    stream.settimeout(SOCKET_TIMEOUT)
    return stream


def request_tunnel(
    stream: socket.socket,
    protocol: str,
    host: str,
    port: int,
    payload: bytes,
    *,
    authenticated: bool = False,
    half_close: bool = True,
    http_version: str = "1.1",
) -> dict[str, object]:
    """Pipeline payload with the request; optionally close only the write half."""
    if protocol == "socks5":
        method = 2 if authenticated else 0
        stream.sendall(bytes([5, 1, method]))
        require(exact(stream, 2) == bytes([5, method]), "SOCKS5 method negotiation differs")
        if authenticated:
            user, password = AUTH_USER.encode(), AUTH_PASS.encode()
            stream.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
            require(exact(stream, 2) == b"\x01\x00", "SOCKS5 authentication did not succeed")
        request = b"\x05\x01\x00" + socks_address(host, port)
    elif protocol == "socks4":
        ip = ipaddress.IPv4Address(host)
        user = SOCKS4_USER.encode() if authenticated else b""
        request = b"\x04\x01" + struct.pack("!H", port) + ip.packed + user + b"\x00"
    elif protocol == "http":
        authorization = ""
        if authenticated:
            token = base64.b64encode(f"{AUTH_USER}:{AUTH_PASS}".encode()).decode()
            authorization = f"Proxy-Authorization: Basic {token}\r\n"
        request = (
            f"CONNECT {host}:{port} HTTP/{http_version}\r\nHost: {host}:{port}\r\n"
            f"{authorization}\r\n"
        ).encode()
    else:
        raise AssertionError("unknown test protocol")
    stream.sendall(request + payload)
    if half_close:
        stream.shutdown(socket.SHUT_WR)
    if protocol == "socks5":
        return socks5_reply(stream)
    if protocol == "socks4":
        reply = exact(stream, 8)
        require(reply[0] == 0, "invalid SOCKS4 reply version")
        return {"status": reply[1], "accepted": reply[1] == 90}
    status, head = http_head(stream)
    version = head.split(b" ", 1)[0].decode("ascii")
    return {"status": status, "accepted": status == 200, "version": version}


def exchange(
    proxy_port: int,
    protocol: str,
    target_port: int,
    *,
    host: str = "127.0.0.1",
    authenticated: bool = False,
    expected: bool | None = True,
    http_version: str = "1.1",
    bound_client: socket.socket | None = None,
) -> dict[str, object]:
    payload = b"early-payload-before-proxy-reply\x00\xff"
    # A source-port rule needs ownership of the reservation through connect,
    # rather than releasing a discovered port and racing to bind it again.
    with (bound_client if bound_client is not None else connect(proxy_port)) as stream:
        if bound_client is not None:
            reserved_source = stream.getsockname()
            require(reserved_source[1] != 0, "source port was not reserved before candidate startup")
            stream.settimeout(SOCKET_TIMEOUT)
            stream.connect(("127.0.0.1", proxy_port))
            require(stream.getsockname() == reserved_source, "connect changed the reserved source endpoint")
        result = request_tunnel(stream, protocol, host, target_port, payload, authenticated=authenticated, http_version=http_version)
        data = remaining(stream, allow_reset=expected is not True)
    require(data in (b"", b"echo:" + payload), "tunnel returned corrupted or unexpected data")
    delivered = data == b"echo:" + payload
    if expected is True:
        require(bool(result["accepted"]), "proxy rejected a valid request")
        require(delivered, "early payload or half-close response was lost")
    elif expected is False:
        require(not delivered and data == b"", "rejected route reached the target")
    result["delivered"] = delivered
    return result


class EchoEndpoint:
    """One bounded thread; replies only after receiving the client's EOF."""

    def __enter__(self) -> EchoEndpoint:
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.serve, name="interop-echo", daemon=True)
        self.thread.start()
        return self

    def serve(self) -> None:
        while not self.stopped.is_set():
            try:
                stream, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with stream:
                stream.settimeout(SOCKET_TIMEOUT)
                try:
                    payload = remaining(stream)
                    stream.sendall(b"echo:" + payload)
                except (OSError, AssertionError):
                    # A failed/cancelled test connection must not kill the
                    # fixture or grow an unbounded per-connection task list.
                    continue

    def __exit__(self, *_: object) -> None:
        self.stopped.set()
        self.listener.close()
        self.thread.join(SOCKET_TIMEOUT + 1)
        require(not self.thread.is_alive(), "local echo fixture did not stop")


def free_port() -> int:
    # Go mixed listeners also bind UDP. Keep TCP held while probing both UDP
    # families, then release every reservation before the caller starts its
    # listener. This remains a probe, not an atomic cross-process allocation.
    for _ in range(PORT_ALLOCATION_ATTEMPTS):
        udp_reservations = []
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_reservation:
                tcp_reservation.bind(("127.0.0.1", 0))
                port = tcp_reservation.getsockname()[1]
                udp_reservations = _reserve_udp(port)
                return port
        except OSError:
            continue
        finally:
            for reservation in udp_reservations:
                reservation.close()
    raise AssertionError("no TCP and IPv4/IPv6 UDP port available after 32 attempts")


def configuration(
    port: int,
    *,
    authenticated: bool = False,
    rules: tuple[str, ...] = ("MATCH,DIRECT",),
    mode: str = "rule",
    upstream: tuple[str, int] | None = None,
) -> str:
    # JSON scalars and sequences are valid YAML. These keys are identical for
    # both candidates; no production configuration or subscription is loaded.
    lines = [
        f"mixed-port: {port}",
        "allow-lan: false",
        "bind-address: 127.0.0.1",
        f"mode: {mode}",
        "log-level: silent",
        "geo-auto-update: false",
        "dns: {enable: false}",
        "profile: {store-selected: false, store-fake-ip: false}",
        "rules: " + json.dumps(rules),
    ]
    if authenticated:
        lines.append("authentication: " + json.dumps([f"{AUTH_USER}:{AUTH_PASS}", f"{SOCKS4_USER}:"]))
    if upstream is not None:
        protocol, upstream_port = upstream
        node = {
            "name": "upstream",
            "type": protocol,
            "server": "127.0.0.1",
            "port": upstream_port,
            "username": AUTH_USER,
            "password": AUTH_PASS,
        }
        lines += [
            "proxies: " + json.dumps([node]),
            "proxy-groups: " + json.dumps([{"name": "choice", "type": "select", "proxies": ["upstream", "REJECT"]}]),
        ]
    return "\n".join(lines) + "\n"


class Candidate:
    def __init__(self, name: str, binary: Path, port: int, config: str, *, environment: dict[str, str] | None = None, go_ready: bool = False):
        self.name, self.binary, self.port, self.config = name, binary, port, config
        self.environment = environment or {}
        self.go_ready = go_ready

    def __enter__(self) -> Candidate:
        self.directory = tempfile.TemporaryDirectory(prefix=f"mihomo-{self.name}-interop-")
        directory = Path(self.directory.name)
        (directory / "config.yaml").write_text(self.config, encoding="utf-8")
        # Explicit -d chooses only this synthetic config. Remove environment
        # overrides which Go would otherwise apply on top of the fixture.
        environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith(("CLASH_", "MIHOMO_"))
            and key.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
        }
        environment["NO_PROXY"] = "*"
        environment.update(self.environment)
        command = [str(self.binary), "-d", str(directory)]
        if self.go_ready:
            # Go opens listeners before provider/profile initialization and
            # tunnel.OnRunning. Its native hook runs after that entire phase.
            # This fixed relative command uses only our private working dir.
            command += ["-post-up", "printf ready > candidate.ready"]
        try:
            self.process = subprocess.Popen(
                command,
                cwd=directory,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + START_TIMEOUT
            while time.monotonic() < deadline:
                require(self.process.poll() is None, f"{self.name} exited before listening (code {self.process.returncode})")
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=0.1):
                        marker = directory / "candidate.ready"
                        if not self.go_ready or (marker.is_file() and marker.read_bytes() == b"ready"):
                            return self
                except OSError:
                    pass
                time.sleep(0.02)
            raise AssertionError(f"{self.name} did not become ready within {START_TIMEOUT:g}s")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exception_type: object, *_: object) -> None:
        # __enter__ also calls this method while handling startup failure, so
        # sys.exc_info covers that path even when its explicit arguments are None.
        original_failure = exception_type is not None or sys.exc_info()[0] is not None
        failure: BaseException | None = None
        try:
            process = getattr(self, "process", None)
            if process is not None:
                if process.poll() is None:
                    process.send_signal(signal.SIGTERM)
                forced_kill = False
                try:
                    returncode = process.wait(timeout=STOP_TIMEOUT)
                except subprocess.TimeoutExpired:
                    forced_kill = True
                    try:
                        process.kill()
                    finally:
                        # Always reap after attempting a kill, while preserving
                        # the cleanup deadline if the process cannot be reaped.
                        returncode = process.wait(timeout=STOP_TIMEOUT)
                require(not forced_kill, f"{self.name} required SIGKILL after SIGTERM timed out")
                require(returncode == 0, f"{self.name} exited with code {returncode} during shutdown")
        except BaseException as error:
            failure = error
        finally:
            try:
                self.directory.cleanup()
            except BaseException as error:
                if failure is None:
                    failure = error
        if failure is not None and not original_failure:
            raise failure


class Checks:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0
        self.observations = 0
        self.differences = 0

    def case(self, name: str, check: Callable[[], object]) -> object | None:
        try:
            result = check()
        except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
            self.failed += 1
            emit("FAIL", case=name, error=str(error))
            return None
        self.passed += 1
        emit("PASS", case=name)
        return result

    def observe(self, name: str, values: dict[str, object]) -> None:
        self.observations += 1
        differs = values.get("rust") != values.get("go")
        self.differences += int(differs)
        emit("OBSERVATION", case=name, different=differs, values=values, counted_as_strict_pass=False)


def authentication_failure(port: int, protocol: str, target_port: int) -> None:
    with connect(port) as stream:
        if protocol == "socks5":
            stream.sendall(b"\x05\x01\x02")
            require(exact(stream, 2) == b"\x05\x02", "SOCKS5 did not request configured authentication")
            stream.sendall(b"\x01\x07interop\x09incorrect")
            require(exact(stream, 2) == b"\x01\x01", "SOCKS5 accepted invalid credentials")
        elif protocol == "socks4":
            stream.sendall(b"\x04\x01" + struct.pack("!H", target_port) + b"\x7f\x00\x00\x01unknown\x00")
            require(exact(stream, 8)[1] == 93, "SOCKS4 accepted unknown USERID")
        else:
            token = base64.b64encode(b"interop:incorrect").decode()
            stream.sendall(f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nProxy-Authorization: Basic {token}\r\n\r\n".encode())
            require(http_head(stream)[0] == 403, "HTTP proxy accepted invalid credentials")


def missing_http_auth(port: int, target_port: int) -> None:
    with connect(port) as stream:
        stream.sendall(f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n\r\n".encode())
        status, head = http_head(stream)
        require(status == 407, "HTTP proxy did not challenge missing credentials")
        require(b"proxy-authenticate:" in head.lower(), "HTTP 407 omitted authentication challenge")


def self_checks(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    for name, binary in binaries.items():
        for authenticated in (False, True):
            port = free_port()
            with Candidate(name, binary, port, configuration(port, authenticated=authenticated), go_ready=name == "go"):
                for protocol in ("socks4", "socks5", "http"):
                    checks.case(
                        f"self/{name}/{protocol}/{'auth' if authenticated else 'open'}/early-half-close",
                        lambda p=protocol: exchange(port, p, echo.port, authenticated=authenticated),
                    )
                if authenticated:
                    for protocol in ("socks4", "socks5", "http"):
                        checks.case(f"self/{name}/{protocol}/bad-auth", lambda p=protocol: authentication_failure(port, p, echo.port))
                    checks.case(f"self/{name}/http/missing-auth", lambda: missing_http_auth(port, echo.port))


def chain_checks(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    for frontend_name, backend_name in (("rust", "go"), ("go", "rust")):
        for protocol in ("socks5", "http"):
            backend_port, frontend_port = free_port(), free_port()
            while frontend_port == backend_port:
                frontend_port = free_port()
            with contextlib.ExitStack() as stack:
                stack.enter_context(Candidate(backend_name, binaries[backend_name], backend_port, configuration(backend_port, authenticated=True), go_ready=backend_name == "go"))
                stack.enter_context(Candidate(frontend_name, binaries[frontend_name], frontend_port, configuration(frontend_port, rules=("MATCH,choice",), upstream=(protocol, backend_port)), go_ready=frontend_name == "go"))
                checks.case(
                    f"chain/{frontend_name}-to-{backend_name}/{protocol}/auth-select-domain-early-half-close",
                    lambda: exchange(frontend_port, "socks5", echo.port, host="localhost"),
                )


def route_checks(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    scenarios = [
        ("domain", "rule", ("DOMAIN,localhost,DIRECT", "MATCH,REJECT"), (("localhost", True), ("127.0.0.1", False))),
        ("suffix", "rule", ("DOMAIN-SUFFIX,localhost,REJECT", "MATCH,DIRECT"), (("localhost", False), ("sub.localhost", False), ("127.0.0.1", True))),
        ("ip-literal", "rule", ("IP-CIDR,127.0.0.0/8,DIRECT", "MATCH,REJECT"), (("127.0.0.1", True),)),
        ("ip-resolve-localhost", "rule", ("IP-CIDR,127.0.0.0/8,DIRECT", "MATCH,REJECT"), (("localhost", True),)),
        ("no-resolve", "rule", ("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,REJECT"), (("127.0.0.1", True), ("unresolved.invalid", False))),
        ("direct-mode", "direct", ("MATCH,REJECT",), (("127.0.0.1", True),)),
        ("empty-rules", "rule", (), (("127.0.0.1", True),)),
    ]
    for scenario, mode, rules, requests in scenarios:
        # Reuse the same port and exact YAML bytes sequentially for both
        # binaries; only their isolated temporary run directory differs.
        port = free_port()
        config = configuration(port, mode=mode, rules=rules)
        for name, binary in binaries.items():
            with Candidate(name, binary, port, config, go_ready=name == "go"):
                for host, expected in requests:
                    checks.case(f"routing/{scenario}/{name}/{host}", lambda h=host, e=expected: exchange(port, "socks5", echo.port, host=h, expected=e))


def network_port_checks(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    different_destination = 1 if echo.port != 1 else 2
    lower, upper = max(0, echo.port - 1), min(65535, echo.port + 1)
    scenarios = [
        ("network-tcp", ("NETWORK,tCp,DIRECT", "MATCH,REJECT"), True),
        ("network-udp-does-not-match-tcp", ("NETWORK,UDP,REJECT", "MATCH,DIRECT"), True),
        ("network-tcp-reject", ("NETWORK,TCP,REJECT", "MATCH,DIRECT"), False),
        ("destination-single", (f"DST-PORT,{echo.port},DIRECT", "MATCH,REJECT"), True),
        ("destination-union", (f"DST-PORT,0/{echo.port}/65535,DIRECT", "MATCH,REJECT"), True),
        ("destination-range", (f"DST-PORT,{lower}-{upper},DIRECT", "MATCH,REJECT"), True),
        ("destination-reversed-range", (f"DST-PORT,{upper}-{lower},DIRECT", "MATCH,REJECT"), True),
        ("destination-full-range", ("DST-PORT,0-65535,DIRECT", "MATCH,REJECT"), True),
        ("destination-does-not-match", (f"DST-PORT,{different_destination},REJECT", "MATCH,DIRECT"), True),
        ("destination-reject", (f"DST-PORT,{echo.port},REJECT", "MATCH,DIRECT"), False),
        ("inbound-listener", ("IN-PORT,{inbound},DIRECT", "MATCH,REJECT"), True),
        ("inbound-does-not-match", ("IN-PORT,{other_inbound},REJECT", "MATCH,DIRECT"), True),
        ("inbound-reject", ("IN-PORT,{inbound},REJECT", "MATCH,DIRECT"), False),
    ]
    for scenario, rules, expected in scenarios:
        port = free_port()
        # Both candidates use this exact configuration. IN-PORT names the
        # listener, not the target echo port or the client's ephemeral port.
        config = configuration(port, rules=tuple(rule.format(inbound=port, other_inbound=port % 65535 + 1) for rule in rules))
        for name, binary in binaries.items():
            with Candidate(name, binary, port, config, go_ready=name == "go"):
                for protocol in ("socks4", "socks5", "http"):
                    checks.case(
                        f"routing-metadata/{scenario}/{name}/{protocol}",
                        lambda p=protocol: exchange(port, p, echo.port, expected=expected),
                    )
    source_port_checks(checks, binaries, echo)


def source_port_checks(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    protocols = ("socks4", "socks5", "http")
    for scenario, target, expected in [("source-union", "DIRECT", True), ("source-reject", "REJECT", False), ("source-does-not-match", "REJECT", True)]:
        with contextlib.ExitStack() as reservations:
            clients = {}
            for name in binaries:
                for protocol in protocols:
                    stream = reservations.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                    stream.bind(("127.0.0.1", 0))
                    clients[name, protocol] = stream
            # Each lane keeps a different bound socket. Reconnecting with one
            # released source port would depend on OS-specific TIME_WAIT reuse.
            # The shared union gives both candidates identical YAML and the
            # same match contract over all of the still-owned source ports.
            ports = [stream.getsockname()[1] for stream in clients.values()]
            decoy = reservations.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            decoy.bind(("127.0.0.1", 0))
            require(decoy.getsockname()[1] not in ports, "decoy source reservation overlaps a client")
            payload = str(decoy.getsockname()[1]) if scenario == "source-does-not-match" else "/".join(map(str, ports))
            fallback = "REJECT" if target == "DIRECT" else "DIRECT"
            port = free_port()
            config = configuration(port, rules=(f"SRC-PORT,{payload},{target}", f"MATCH,{fallback}"))
            for name, binary in binaries.items():
                with Candidate(name, binary, port, config, go_ready=name == "go"):
                    for protocol in protocols:
                        checks.case(
                            f"routing-metadata/{scenario}/{name}/{protocol}",
                            lambda p=protocol, client=clients[name, protocol]: exchange(port, p, echo.port, expected=expected, bound_client=client),
                        )


def failed_dial_reply(port: int, protocol: str, target_port: int) -> None:
    with connect(port) as stream:
        # With no payload or half-close, require the successful protocol reply
        # promptly, independently of a possibly blocked loopback connect.
        stream.settimeout(1.0)
        result = request_tunnel(stream, protocol, "127.0.0.1", target_port, b"", half_close=False)
        require(bool(result["accepted"]), "dial failure must follow a successful protocol handshake")
        require(result["status"] == (0 if protocol == "socks5" else 200), "dial failure changed the handshake status")
        stream.settimeout(SOCKET_TIMEOUT)
        require(remaining(stream, allow_reset=True) == b"", "dial failure returned data after the successful reply")


def bound_address_reply(port: int, target_port: int) -> None:
    result = exchange(port, "socks5", target_port)
    require(result["bound"] == ["127.0.0.1", port], "SOCKS5 BND must identify the inbound listener")


def no_data_reject(port: int, protocol: str, target_port: int) -> None:
    with connect(port) as stream:
        stream.settimeout(1.0)
        result = request_tunnel(stream, protocol, "127.0.0.1", target_port, b"", half_close=False)
        require(bool(result["accepted"]), "REJECT must follow a successful protocol handshake")
        require(remaining(stream) == b"", "REJECT must produce EOF without tunnel data")


def drop_and_shutdown(name: str, binary: Path, protocol: str, target_port: int) -> None:
    port = free_port()
    stream = None
    try:
        with Candidate(name, binary, port, configuration(port, rules=("MATCH,REJECT-DROP",)), go_ready=name == "go"):
            stream = connect(port)
            stream.settimeout(1.0)
            result = request_tunnel(stream, protocol, "127.0.0.1", target_port, b"", half_close=False)
            require(bool(result["accepted"]), "REJECT-DROP must follow a successful protocol handshake")
            # Do not send payload or SHUT_WR: either can cause Go's dropConn
            # write side to finish before its default 60-second read delay.
            stream.settimeout(0.3)
            try:
                stream.recv(1)
            except socket.timeout:
                pass
            else:
                raise AssertionError("idle REJECT-DROP ended before the short delay observation")
        # Candidate shutdown must finish without SIGKILL. Reaping the process
        # must also close the pending DROP connection, without waiting 60s.
        stream.settimeout(1.0)
        try:
            require(stream.recv(1) == b"", "shutdown left an active DROP tunnel")
        except ConnectionResetError:
            pass
    finally:
        if stream is not None:
            stream.close()


def http_version_success(port: int, target_port: int, version: str, authenticated: bool) -> None:
    result = exchange(port, "http", target_port, authenticated=authenticated, http_version=version)
    require(result["version"] == f"HTTP/{version}", "CONNECT success did not preserve the request HTTP version")


def http_version_auth_failure(port: int, target_port: int, version: str, missing: bool) -> None:
    authorization = ""
    if not missing:
        token = base64.b64encode(b"interop:incorrect").decode()
        authorization = f"Proxy-Authorization: Basic {token}\r\n"
    with connect(port) as stream:
        stream.sendall(f"CONNECT 127.0.0.1:{target_port} HTTP/{version}\r\n{authorization}\r\n".encode())
        status, head = http_head(stream)
    require(status == (407 if missing else 403), "HTTP auth failure returned the wrong status")
    require(head.startswith(f"HTTP/{version} ".encode()), "HTTP auth failure did not preserve the request version")
    if missing:
        require(b"proxy-authenticate:" in head.lower(), "HTTP 407 omitted authentication challenge")


def contract_checks(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    # The original three wire observations are now hard requirements against
    # the fixed Go baseline, individually asserted for both implementations.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as failed_endpoint:
        failed_endpoint.bind(("127.0.0.1", 0))
        target_port = failed_endpoint.getsockname()[1]
        for name, binary in binaries.items():
            port = free_port()
            with Candidate(name, binary, port, configuration(port), go_ready=name == "go"):
                checks.case(f"contract/{name}/socks5/bound-is-inbound-listener", lambda: bound_address_reply(port, echo.port))
                for protocol in ("socks5", "http"):
                    checks.case(f"contract/{name}/{protocol}/success-before-dial-failure", lambda p=protocol: failed_dial_reply(port, p, target_port))
    for name, binary in binaries.items():
        port = free_port()
        with Candidate(name, binary, port, configuration(port, rules=("MATCH,REJECT",)), go_ready=name == "go"):
            for protocol in ("socks4", "socks5", "http"):
                checks.case(f"contract/{name}/{protocol}/no-data-reject-success-then-eof", lambda p=protocol: no_data_reject(port, p, echo.port))
        for protocol in ("socks4", "socks5", "http"):
            checks.case(f"contract/{name}/{protocol}/idle-drop-delay-and-shutdown", lambda p=protocol: drop_and_shutdown(name, binary, p, echo.port))
        for authenticated in (False, True):
            port = free_port()
            with Candidate(name, binary, port, configuration(port, authenticated=authenticated), go_ready=name == "go"):
                for version in ("1.0", "1.1"):
                    checks.case(f"contract/{name}/http-{version}/{'auth' if authenticated else 'open'}/success-version", lambda v=version: http_version_success(port, echo.port, v, authenticated))
                    if authenticated:
                        for missing in (False, True):
                            checks.case(f"contract/{name}/http-{version}/{'missing' if missing else 'bad'}-auth-version", lambda v=version, m=missing: http_version_auth_failure(port, echo.port, v, m))


def observations(checks: Checks, binaries: dict[str, Path], echo: EchoEndpoint) -> None:
    hosts: dict[str, object] = {}
    rules = ("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,REJECT")
    for name, binary in binaries.items():
        port = free_port()
        with Candidate(name, binary, port, configuration(port, rules=rules), go_ready=name == "go"):
            result = exchange(port, "socks5", echo.port, host="localhost", expected=None)
            hosts[name] = {"delivered": result["delivered"]}
    checks.observe("no-resolve/localhost-built-in-hosts", hosts)


def binary_path(value: str) -> Path:
    binary = Path(value).expanduser().resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise argparse.ArgumentTypeError("binary must be an existing executable file")
    return binary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", required=True, type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    args = parser.parse_args()
    binaries = {"rust": args.rust_binary, "go": args.go_binary}
    checks = Checks()
    try:
        with EchoEndpoint() as echo:
            self_checks(checks, binaries, echo)
            chain_checks(checks, binaries, echo)
            route_checks(checks, binaries, echo)
            network_port_checks(checks, binaries, echo)
            contract_checks(checks, binaries, echo)
            observations(checks, binaries, echo)
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="fixture-or-observation", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed, observations=checks.observations, observed_differences=checks.differences)
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
