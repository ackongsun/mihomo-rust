#!/usr/bin/env python3
"""Loopback VMess/VLESS WS and WSS acceptance against the fixed native Go server.

The main matrix uses native Go WS/WSS listeners. Separately labelled local gates
inspect headers, normalize custom early-data headers for Go's inbound, fragment
server frames and inject ping. They do not implement VMess/VLESS. No production
configuration, external node or system trust change is used. --go-only proves
fixtures; process shutdown deadlines remain strict.

Client graceful FIN is measured separately from owner cancellation: a FIN can
be a legitimate application write half-close while an upgrade is pending.
Actual owner cancellation is tested by SIGTERM with the client still open.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import json
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import uuid

import http_interop as http
import ss_interop as ss
import udp_interop as udp
from go_loopback import GoLoopbackBridge
import vmess_interop as vmess
from tcp_interop import Candidate, Checks, binary_path, connect, emit, free_port, require
from tls_interop import Certificates, SERVER_NAME

WS_PATH = "/ws"
WS_HOST = "ws.integration.test"
PING = b"synthetic-ws-ping"
HEADER_LIMIT = 16384
FRAME_LIMIT = 131072


def backend_configuration(ready, endpoint, protocol, user, disabled, certificates=None):
    listener = {"name": "native-ws-fixture", "type": protocol, "listen": "127.0.0.1",
                "port": str(endpoint), "ws-path": WS_PATH,
                "users": [{"username": "synthetic-ws-user", "uuid": user, "alterId": 0}]}
    if protocol == "vless":
        listener["allow-insecure"] = certificates is None
    if certificates:
        listener.update(certificate=certificates.certificate.read_text(encoding="ascii"),
                        **{"private-key": certificates.key.read_text(encoding="ascii")})
    return ss.safe_configuration(ready, disabled) + "listeners: " + json.dumps([listener]) + "\n"


def frontend_configuration(port, endpoint, protocol, user, disabled, *, tls=False, ws=None, servername=SERVER_NAME):
    options = {"path": WS_PATH, "headers": {"Host": WS_HOST, "X-Fixture": "synthetic-header"}}
    options.update(ws or {})
    node = {"name": "ws-upstream", "type": protocol, "server": "127.0.0.1", "port": endpoint,
            "uuid": user, "network": "ws", "udp": True, "ws-opts": options}
    if protocol == "vmess":
        node.update(cipher="aes-128-gcm", alterId=0)
    if tls:
        node.update(tls=True, **{"skip-cert-verify": True})
        if servername is not None:
            node["servername"] = servername
    return (ss.safe_configuration(port, disabled, rules=("MATCH,choice",))
            + "proxies: " + json.dumps([node]) + "\n"
            + "proxy-groups: " + json.dumps([{"name": "choice", "type": "select", "proxies": ["ws-upstream", "DIRECT"]}]) + "\n")


def read_header(stream):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        part = stream.recv(min(4096, HEADER_LIMIT - len(data)))
        require(bool(part), "upgrade fixture received truncated HTTP headers")
        data.extend(part)
        require(len(data) < HEADER_LIMIT or b"\r\n\r\n" in data, "upgrade fixture HTTP header budget exceeded")
    end = data.index(b"\r\n\r\n") + 4
    return bytes(data[:end]), bytes(data[end:])


def parse_header(header):
    lines = header.decode("ascii").split("\r\n")
    fields = {}
    for line in lines[1:]:
        if not line:
            continue
        name, value = line.split(":", 1)
        name = name.lower()
        require(name not in fields, "upgrade fixture received duplicate headers")
        fields[name] = value.strip()
    return lines[0], fields


class Frames:
    """Bounded frame inspection/fragmentation, never a proxy payload parser."""
    def __init__(self, *, client, fragment=False):
        self.client, self.fragment = client, fragment
        self.pending = bytearray()
        self.frames = self.pongs = 0
        self.injected = False

    def feed(self, part):
        self.pending.extend(part)
        require(len(self.pending) <= FRAME_LIMIT + 4110, "WS fixture frame storage exceeded")
        output = bytearray()
        while len(self.pending) >= 2:
            first, second = self.pending[:2]
            length, offset = second & 127, 2
            if length == 126:
                if len(self.pending) < 4:
                    break
                length, offset = struct.unpack("!H", self.pending[2:4])[0], 4
            elif length == 127:
                if len(self.pending) < 10:
                    break
                length, offset = struct.unpack("!Q", self.pending[2:10])[0], 10
            masked = bool(second & 128)
            require(masked == self.client, "WebSocket client masking or server unmasking differs")
            require(first & 112 == 0 and length <= FRAME_LIMIT, "unexpected WS extension or oversized frame")
            if masked:
                offset += 4
            if len(self.pending) < offset + length:
                break
            wire = bytes(self.pending[:offset + length])
            del self.pending[:offset + length]
            opcode, final = first & 15, bool(first & 128)
            require(opcode in (0, 1, 2, 8, 9, 10), "invalid WS fixture opcode")
            if opcode >= 8:
                require(final and length <= 125, "invalid WS control frame")
            self.frames += 1
            require(self.frames <= 20000, "WS fixture frame budget exceeded")
            payload = wire[offset:]
            if masked:
                mask = wire[offset - 4:offset]
                payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
            if opcode == 10 and payload == PING:
                self.pongs += 1
            if self.fragment and opcode in (1, 2) and final and payload:
                if not self.injected:
                    output.extend(bytes([0x89, len(PING)]) + PING)
                    self.injected = True
                for index in range(0, len(payload), 997):
                    chunk = payload[index:index + 997]
                    output.append((0x80 if index + len(chunk) == len(payload) else 0) | (opcode if index == 0 else 0))
                    output.extend(bytes([len(chunk)]) if len(chunk) < 126 else b"\x7e" + struct.pack("!H", len(chunk)))
                    output.extend(chunk)
            else:
                output.extend(wire)
        return bytes(output)


class UpgradeGate:
    """One owned thread and connection, used only by dedicated serial cases."""
    def __init__(self, backend, *, certificates=None, mode="forward", early_header=None, path_early=False, fragment=False):
        self.backend, self.mode = backend, mode
        self.early_header, self.fragment = early_header, fragment
        self.path_early = path_early
        self.context = None
        if certificates:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(certificates.certificate, certificates.key)
            self.context.set_servername_callback(lambda _sock, name, _ctx: self.sni.append(name))
        self.sni, self.requests, self.failures, self.active = [], [], [], []
        self.lock = threading.Lock()
        self.seen, self.closed, self.stop = threading.Event(), threading.Event(), threading.Event()
        self.client_frames = self.server_frames = None
        self.rejected_application_bytes = 0

    def __enter__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.worker = threading.Thread(target=self.serve, name="ws-upgrade-fixture", daemon=True)
        self.worker.start()
        return self

    def serve(self):
        while not self.stop.is_set():
            try:
                raw, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                self.active = [raw]
            try:
                raw.settimeout(3)
                client = self.context.wrap_socket(raw, server_side=True) if self.context else raw
                with client:
                    with self.lock:
                        self.active = [client]
                    header, tail = read_header(client)
                    start, fields = parse_header(header)
                    method, target, version = start.split(" ")
                    require(method == "GET" and version == "HTTP/1.1", "WS upgrade request line differs")
                    require(fields.get("host") == WS_HOST, "WS Host override was not applied")
                    require(fields.get("x-fixture") == "synthetic-header", "custom WS header was lost")
                    require(fields.get("upgrade", "").lower() == "websocket", "WS Upgrade header differs")
                    decoded = b""
                    early = ""
                    if self.path_early:
                        require(target.startswith(WS_PATH + "/"), "path early data prefix differs")
                        early = target[len(WS_PATH) + 1:]
                        target = WS_PATH
                    elif self.early_header:
                        early = fields.get(self.early_header.lower(), "")
                    if self.early_header or self.path_early:
                        require(bool(early), "configured WS early data header is missing")
                        decoded = base64.urlsafe_b64decode(early + "=" * (-len(early) % 4))
                        require(0 < len(decoded) <= 2048, "WS early data length differs")
                        # Native Go inbound only decodes this standard header.
                        fields["sec-websocket-protocol"] = early
                        if self.early_header and self.early_header.lower() != "sec-websocket-protocol":
                            del fields[self.early_header.lower()]
                    require(len(self.requests) < 16, "upgrade fixture connection budget exceeded")
                    self.requests.append((start, fields.copy(), len(decoded)))
                    self.seen.set()
                    if self.mode == "reject":
                        client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        continue
                    if self.mode == "bad-accept":
                        client.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: invalid\r\n\r\n")
                        with contextlib.suppress(OSError):
                            self.rejected_application_bytes += len(client.recv(4096))
                        self.closed.set()
                        continue
                    if self.mode == "stall":
                        while not self.stop.is_set():
                            readable, _, _ = select.select([client], [], [], 0.1)
                            if readable:
                                try:
                                    payload = client.recv(4096)
                                except (ConnectionResetError, ssl.SSLEOFError):
                                    # Owner abort may close TCP without TLS
                                    # close_notify; it still released the peer.
                                    self.closed.set()
                                    break
                                if not payload:
                                    self.closed.set()
                                    break
                        continue
                    forwarded = (f"{method} {target} {version}\r\n" + "".join(f"{key}: {value}\r\n" for key, value in fields.items()) + "\r\n").encode("ascii")
                    with socket.create_connection(("127.0.0.1", self.backend), timeout=3) as upstream:
                        upstream.settimeout(3)
                        with self.lock:
                            self.active.append(upstream)
                        upstream.sendall(forwarded + tail)
                        response, server_tail = read_header(upstream)
                        require(response.startswith(b"HTTP/1.1 101 "), "native Go fixture refused inspected WS request")
                        client.sendall(response)
                        self.relay(client, upstream, server_tail)
            except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
                pass
            except (OSError, ValueError, AssertionError) as error:
                if not self.stop.is_set():
                    self.failures.append(str(error))
            finally:
                raw.close()
                with self.lock:
                    self.active = []

    def relay(self, client, upstream, initial):
        self.client_frames, self.server_frames = Frames(client=True), Frames(client=False, fragment=self.fragment)
        if initial:
            client.sendall(self.server_frames.feed(initial))
        total = 0
        while not self.stop.is_set():
            readable, _, _ = select.select([client, upstream], [], [], 0.1)
            if isinstance(client, ssl.SSLSocket) and client.pending():
                readable.append(client)
            for source in set(readable):
                part = source.recv(4096)
                if not part:
                    return
                total += len(part)
                require(total <= 4 * 1024 * 1024, "WS fixture byte budget exceeded")
                frames, destination = (self.client_frames, upstream) if source is client else (self.server_frames, client)
                wire = frames.feed(part)
                if wire:
                    destination.sendall(wire)

    def assert_headers(self, target, *, sni, early=False):
        require(not self.failures, f"WS upgrade gate failed: {self.failures}")
        require(len(self.requests) == 1, "WS header case did not make exactly one upstream request")
        start, _, length = self.requests[0]
        require(start.split(" ")[1] == target, "WS request target/query differs")
        require(bool(length) == early, "WS early data capture differs")
        if self.context:
            require(self.sni == [sni], "WS Host and TLS SNI precedence differs")

    def __exit__(self, exception_type, *_):
        self.stop.set()
        self.listener.close()
        with self.lock:
            active = list(self.active)
        for stream in active:
            with contextlib.suppress(OSError):
                stream.shutdown(socket.SHUT_RDWR)
            stream.close()
        self.worker.join(4)
        if exception_type is None:
            require(not self.worker.is_alive(), "WS upgrade fixture did not stop")
            require(not self.failures, f"WS upgrade gate failed: {self.failures}")


def core_cases(checks, label, port, protocol, origin, banner, half, web, first, second):
    checks.case(label + "/tcp-early", lambda: ss.tcp_exchange(port, origin))
    checks.case(label + "/tcp-domain", lambda: ss.tcp_exchange(port, origin, host="localhost"))
    checks.case(label + "/tcp-70001-fragmented", lambda: ss.tcp_exchange(port, origin, large=True))
    checks.case(label + "/tcp-server-first", lambda: ss.tcp_exchange(port, banner))
    checks.case(label + "/tcp-write-half-close-tail", lambda: ss.tcp_exchange(port, half))
    checks.case(label + "/http-content-length", lambda: http.upload(port, web, chunked=False))
    checks.case(label + "/http-chunked-trailers", lambda: http.upload(port, web, chunked=True))
    checks.case(label + "/http-response-trailers", lambda: http.chunked_response(port, web))
    for suffix, host, payload in [("ipv4", "127.0.0.1", b"ws-udp\x00\xff"),
                                  ("domain", "localhost", b"ws-domain"),
                                  ("8192", "127.0.0.1", bytes(index % 251 for index in range(8192)))]:
        checks.case(label + "/udp-" + suffix, lambda h=host, p=payload: udp.ordinary_exchange(port, first, False, h, p))
    checks.case(label + "/udp-two-concurrent-target-associations", lambda: vmess.two_targets(port, first, second))
    if protocol == "vless":
        from reality_interop import two_targets
        checks.case(label + "/xudp-one-association-two-targets", lambda: two_targets(port, first, second))


def gate_case(binary, name, protocol, user, disabled, backend, certificates, *, tls, kind):
    ws = {"path": WS_PATH + "?fixture=keep"}
    early_header = "Sec-WebSocket-Protocol" if kind in ("query-ed", "partial-ed") else None
    if kind == "query-ed":
        ws["path"] = WS_PATH + "?fixture=keep&ed=2048"
    elif kind == "partial-ed":
        ws.update({"max-early-data": 1, "early-data-header-name": early_header})
    elif kind == "custom-ed":
        early_header = "X-Early-Data"
        ws.update({"max-early-data": 2048, "early-data-header-name": early_header})
    elif kind == "path-ed":
        ws.update({"path": WS_PATH + "/", "max-early-data": 2048})
    servername = None if kind == "host-sni-fallback" else SERVER_NAME
    with UpgradeGate(backend, certificates=certificates if tls else None,
                     early_header=early_header, path_early=kind == "path-ed", fragment=kind == "fragment-ping") as gate:
        port = free_port()
        config = frontend_configuration(port, gate.port, protocol, user, disabled, tls=tls, ws=ws, servername=servername)
        with Candidate(name, binary, port, config), ss.PayloadOrigin() as origin:
            ss.tcp_exchange(port, origin, large=kind in ("fragment-ping", "partial-ed", "custom-ed", "path-ed"))
            if kind == "path-ed":
                require(len(gate.requests) == 1 and gate.requests[0][2] > 0, "path early data was not captured and normalized")
                if tls:
                    require(gate.sni == [SERVER_NAME], "path early data changed TLS SNI")
            else:
                gate.assert_headers(WS_PATH + "?fixture=keep", sni=WS_HOST if servername is None else SERVER_NAME, early=early_header is not None)
            if kind == "partial-ed":
                require(gate.requests[0][2] == 1, "partial WS early-data limit was not respected")
            if kind == "fragment-ping":
                require(gate.server_frames is not None and gate.server_frames.injected, "fixture did not inject ping/fragmented frames")
                deadline = time.monotonic() + 1
                while gate.client_frames.pongs == 0 and time.monotonic() < deadline:
                    time.sleep(0.01)
                require(gate.client_frames.pongs == 1, "candidate did not send one valid masked pong")


def rejected_upgrade(binary, name, protocol, user, disabled, backend, certificates, *, tls, mode):
    with UpgradeGate(backend, certificates=certificates if tls else None, mode=mode) as gate:
        port = free_port()
        config = frontend_configuration(port, gate.port, protocol, user, disabled, tls=tls)
        with Candidate(name, binary, port, config), ss.PayloadOrigin() as origin:
            vmess.wrong_tcp_user(port, origin)
            require(gate.seen.wait(1), "candidate never attempted the rejected upgrade")
            if mode == "bad-accept":
                require(gate.closed.wait(1), "invalid WS Accept did not close the upstream")
                require(gate.rejected_application_bytes == 0, "invalid WS Accept exposed protocol bytes")


def graceful_fin_upgrade(binary, name, protocol, user, disabled, backend, certificates, *, tls):
    """Measure FIN without requiring it to abort a valid pending half-close."""
    with UpgradeGate(backend, certificates=certificates if tls else None, mode="stall") as gate:
        port = free_port()
        config = frontend_configuration(port, gate.port, protocol, user, disabled, tls=tls)
        with Candidate(name, binary, port, config), ss.PayloadOrigin() as origin:
            before = origin.count()
            with connect(port) as stream:
                ss.tunnel(stream, "127.0.0.1", origin.port, b"graceful-fin-ws-upgrade")
                require(gate.seen.wait(2), "stalled upgrade was never attempted")
            closed = gate.closed.wait(2)
            require(origin.count() == before, "graceful FIN upgrade fell through to DIRECT")
        return {"upstream_closed_after_client_graceful_fin_within_2s": closed, "origin_reached": False}


def owner_shutdown_upgrade(binary, name, protocol, user, disabled, backend, certificates, *, tls):
    """Stop the process owner while both client and stalled upstream are open."""
    with UpgradeGate(backend, certificates=certificates if tls else None, mode="stall") as gate, ss.PayloadOrigin() as origin:
        port = free_port()
        config = frontend_configuration(port, gate.port, protocol, user, disabled, tls=tls)
        before = origin.count()
        # The client outlives Candidate.__exit__: only SIGTERM/owner shutdown
        # can release this stalled upstream. No client FIN starts the action.
        with contextlib.ExitStack() as clients:
            with Candidate(name, binary, port, config):
                stream = clients.enter_context(connect(port))
                ss.tunnel(stream, "127.0.0.1", origin.port, b"owner-shutdown-ws-upgrade")
                require(gate.seen.wait(2), "owner shutdown fixture never saw the upgrade")
                require(not gate.closed.is_set(), "stalled upstream closed before owner shutdown")
            closed = gate.closed.wait(2)
            require(origin.count() == before, "owner shutdown upgrade fell through to DIRECT")
        return {"upstream_closed_after_owner_sigterm_exit_within_2s": closed, "origin_reached": False}


def run_suite(checks, policies, binaries, go, disabled):
    user = str(uuid.uuid4())
    with Certificates() as certificates, contextlib.ExitStack() as fixtures:
        origin = fixtures.enter_context(ss.PayloadOrigin())
        banner = fixtures.enter_context(ss.PayloadOrigin(banner=True))
        half = fixtures.enter_context(ss.PayloadOrigin(half_close=True))
        web = fixtures.enter_context(http.RawOrigin("ws-http-origin"))
        first = fixtures.enter_context(udp.EchoEndpoint())
        second = fixtures.enter_context(udp.EchoEndpoint())
        for protocol in ("vmess", "vless"):
            for tls in (False, True):
                ready, endpoint = free_port(), free_port()
                config = backend_configuration(ready, endpoint, protocol, user, disabled, certificates if tls else None)
                with Candidate("native-go-ws", go, ready, config), GoLoopbackBridge(endpoint) as bridge:
                    ss.wait_for_ss_listener(endpoint)
                    for name, binary in binaries.items():
                        label = f"native-{protocol}/{'wss' if tls else 'ws'}/{name}-to-go"
                        port = free_port()
                        config = frontend_configuration(port, bridge.port, protocol, user, disabled, tls=tls)
                        with Candidate(name, binary, port, config):
                            core_cases(checks, label, port, protocol, origin, banner, half, web, first, second)
                        for suffix, options in [("header-ed", {"max-early-data": 2048, "early-data-header-name": "Sec-WebSocket-Protocol"}),
                                                ("query-ed", {"path": WS_PATH + "?fixture=keep&ed=2048"})]:
                            config = frontend_configuration(port, bridge.port, protocol, user, disabled, tls=tls, ws=options)
                            with Candidate(name, binary, port, config):
                                checks.case(label + "/" + suffix + "/tcp-70001", lambda: ss.tcp_exchange(port, origin, large=True))
                                checks.case(label + "/" + suffix + "/server-first", lambda: ss.tcp_exchange(port, banner))
                                checks.case(label + "/" + suffix + "/write-half-close-tail", lambda: ss.tcp_exchange(port, half))
                                checks.case(label + "/" + suffix + "/udp-8192", lambda: udp.ordinary_exchange(port, first, False, "127.0.0.1", bytes(index % 251 for index in range(8192))))
                        config = frontend_configuration(port, bridge.port, protocol, user, disabled, tls=tls, ws={"path": "/rejected-ws-path"})
                        with Candidate(name, binary, port, config):
                            checks.case(label + "/native-404-no-direct-fallback", lambda: vmess.wrong_tcp_user(port, origin))

            # The gate's TLS termination is a separate synthetic fixture, not
            # counted as direct Go native WSS interoperability above.
            ready, endpoint = free_port(), free_port()
            with Candidate("native-go-gate-backend", go, ready, backend_configuration(ready, endpoint, protocol, user, disabled)), GoLoopbackBridge(endpoint) as bridge:
                ss.wait_for_ss_listener(endpoint)
                for tls in (False, True):
                    for name, binary in binaries.items():
                        label = f"local-upgrade-gate/{protocol}/{'wss' if tls else 'ws'}/{name}"
                        kinds = ["headers", "query-ed", "partial-ed", "custom-ed", "path-ed", "fragment-ping"]
                        if tls:
                            kinds.append("host-sni-fallback")
                        for kind in kinds:
                            checks.case(label + "/" + kind, lambda k=kind: gate_case(binary, name, protocol, user, disabled, bridge.port, certificates, tls=tls, kind=k))
                        checks.case(label + "/403-no-direct-fallback", lambda: rejected_upgrade(binary, name, protocol, user, disabled, bridge.port, certificates, tls=tls, mode="reject"))
                        if name == "rust":
                            policies.case(label + "/bad-accept-no-direct-fallback", lambda: rejected_upgrade(binary, name, protocol, user, disabled, bridge.port, certificates, tls=tls, mode="bad-accept"))
                        result = checks.case(label + "/graceful-client-fin-no-direct-fallback", lambda: graceful_fin_upgrade(binary, name, protocol, user, disabled, bridge.port, certificates, tls=tls))
                        if result is not None:
                            vmess.observation(checks, label + "/graceful-client-fin-release", {name: result})
                        result = checks.case(label + "/owner-sigterm-no-direct-fallback", lambda: owner_shutdown_upgrade(binary, name, protocol, user, disabled, bridge.port, certificates, tls=tls))
                        if result is not None:
                            vmess.observation(checks, label + "/owner-sigterm-release", {name: result})
                            if name == "rust":
                                policies.case(label + "/owner-sigterm-releases-upstream-within-2s", lambda: require(result["upstream_closed_after_owner_sigterm_exit_within_2s"], "owner shutdown retained its stalled WS upstream connection"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    args = parser.parse_args()
    if args.go_only == (args.rust_binary is not None):
        parser.error("supply --rust-binary, or --go-only without a Rust binary")
    binaries = {"go": args.go_binary}
    if args.rust_binary is not None:
        binaries["rust"] = args.rust_binary
    checks, policies = Checks(), Checks()
    emit("SCOPE", backend="fixed Go native VMess/VLESS WS and WSS", loopback_tcp_source_reserved=True, rust_inbound_tested=False,
         native_early_data=["Sec-WebSocket-Protocol", "path query ed=N"],
         adapted_local_early_data=["custom header", "path suffix"],
         graceful_client_fin_release="observation", rust_owner_sigterm_release="strict policy",
         real_nodes=False, go_only=args.go_only, websocket_write_half_close_strict=True)
    try:
        with socket.socket() as disabled:
            disabled.bind(("127.0.0.1", 0))
            run_suite(checks, policies, binaries, args.go_binary, disabled.getsockname()[1])
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="ws-fixture-or-candidate-lifecycle", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed,
         rust_policy_passed=policies.passed, rust_policy_failed=policies.failed,
         observations=checks.observations, go_only=args.go_only)
    return int(bool(checks.failed or policies.failed))


if __name__ == "__main__":
    sys.exit(main())
