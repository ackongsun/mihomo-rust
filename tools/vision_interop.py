#!/usr/bin/env python3
"""Ordinary TLS VLESS Vision acceptance with native Go and synthetic endpoints.

The native server uses an ephemeral CA-signed certificate and Vision user.
GoLoopbackBridge preserves its TCP source port in both UDP families; Go's
loopback detector stays enabled. Inner TLS raw handoff is proved by matching
whole encrypted inner records against transparent outer-wire record hashes.
TLS 1.2 inner streams must retain outer TLS, and outer TLS 1.2 is measured
separately without relaxing Rust's TLS 1.3 requirement. No builds or real nodes.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import http_interop as http
import reality_interop as reality
import ss_interop as ss
import udp_interop as udp
import vmess_interop as vmess
from go_loopback import GoLoopbackBridge
from tcp_interop import Candidate, Checks, binary_path, connect, emit, free_port, require
from tls_interop import Certificates, SERVER_NAME

VISION = "xtls-rprx-vision"
CLIENT_HELLO_LIMIT = 8192


def clienthello_server_name(wire):
    """Return (complete, SNI) from bounded, possibly fragmented TLS records."""
    handshake = bytearray()
    offset = 0
    while offset < len(wire):
        if len(wire) - offset < 5:
            return False, None
        require(wire[offset] == 22, "ClientHello capture received a non-handshake record")
        length = int.from_bytes(wire[offset + 3:offset + 5], "big")
        require(0 < length <= CLIENT_HELLO_LIMIT, "ClientHello TLS record exceeds capture budget")
        if len(wire) - offset - 5 < length:
            return False, None
        handshake.extend(wire[offset + 5:offset + 5 + length])
        require(len(handshake) <= CLIENT_HELLO_LIMIT, "ClientHello handshake exceeds capture budget")
        offset += 5 + length
        if len(handshake) < 4:
            continue
        require(handshake[0] == 1, "first TLS handshake is not ClientHello")
        body_length = int.from_bytes(handshake[1:4], "big")
        require(38 <= body_length <= CLIENT_HELLO_LIMIT - 4, "ClientHello declared length is invalid")
        if len(handshake) < body_length + 4:
            continue
        body = handshake[4:4 + body_length]
        cursor = 34

        def take(count):
            nonlocal cursor
            require(cursor + count <= len(body), "ClientHello field is truncated")
            value = body[cursor:cursor + count]
            cursor += count
            return value

        session_length = take(1)[0]
        require(session_length <= 32, "ClientHello session ID is invalid")
        take(session_length)
        cipher_length = int.from_bytes(take(2), "big")
        require(cipher_length >= 2 and cipher_length % 2 == 0, "ClientHello cipher list is invalid")
        take(cipher_length)
        compression_length = take(1)[0]
        require(compression_length > 0, "ClientHello compression list is invalid")
        take(compression_length)
        if cursor == len(body):
            return True, None
        extension_length = int.from_bytes(take(2), "big")
        require(cursor + extension_length == len(body), "ClientHello extension length differs")
        server_name = None
        seen_sni = False
        while cursor < len(body):
            kind = int.from_bytes(take(2), "big")
            extension = take(int.from_bytes(take(2), "big"))
            if kind != 0:
                continue
            require(not seen_sni and len(extension) >= 2, "ClientHello SNI extension is invalid")
            seen_sni = True
            require(int.from_bytes(extension[:2], "big") == len(extension) - 2, "ClientHello SNI list length differs")
            name_offset = 2
            while name_offset < len(extension):
                require(name_offset + 3 <= len(extension), "ClientHello SNI entry is truncated")
                name_type = extension[name_offset]
                name_length = int.from_bytes(extension[name_offset + 1:name_offset + 3], "big")
                name_offset += 3
                require(name_length > 0 and name_offset + name_length <= len(extension), "ClientHello SNI name is truncated")
                if name_type == 0:
                    require(server_name is None, "ClientHello repeats a host SNI entry")
                    server_name = extension[name_offset:name_offset + name_length].decode("ascii")
                name_offset += name_length
        return True, server_name
    return False, None


def peek_clienthello_server_name(stream):
    """Inspect without consuming bytes needed by the original SSL socket."""
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        readable, _, _ = select.select([stream], [], [], min(0.05, max(0, deadline - time.monotonic())))
        if not readable:
            continue
        wire = stream.recv(CLIENT_HELLO_LIMIT, socket.MSG_PEEK)
        require(bool(wire), "TLS peer closed before ClientHello")
        complete, name = clienthello_server_name(wire)
        if complete:
            return name
        require(len(wire) < CLIENT_HELLO_LIMIT, "ClientHello capture budget exhausted")
        # Already peeked bytes remain readable; wait briefly for another
        # bounded fragment instead of spinning on the same partial prefix.
        time.sleep(0.002)
    raise AssertionError("ClientHello did not complete within the capture deadline")


def backend_configuration(ready, endpoint, user, disabled, certificates, *, flow=VISION):
    listener = {"name": "native-tls-vision", "type": "vless", "listen": "127.0.0.1",
                "port": str(endpoint), "users": [{"uuid": user, "flow": flow}],
                "certificate": certificates.certificate.read_text(encoding="ascii"),
                "private-key": certificates.key.read_text(encoding="ascii")}
    return ss.safe_configuration(ready, disabled) + "listeners: " + json.dumps([listener]) + "\n"


def frontend_configuration(port, endpoint, user, disabled, *, flow=VISION, skip=True, servername=SERVER_NAME):
    node = {"name": "vision", "type": "vless", "server": "127.0.0.1", "port": endpoint,
            "uuid": user, "tls": True, "servername": servername, "skip-cert-verify": skip,
            "flow": flow, "udp": True}
    return (ss.safe_configuration(port, disabled, rules=("MATCH,choice",))
            + "proxies: " + json.dumps([node]) + "\n"
            + "proxy-groups: " + json.dumps([{"name": "choice", "type": "select", "proxies": ["vision", "DIRECT"]}]) + "\n")


def trust_environment(certificates):
    return {"SSL_CERT_FILE": str(certificates.root), "SSL_CERT_DIR": str(certificates.trust_directory)}


class RecordHashes:
    """Bounded inner ciphertext records; never retains application plaintext."""
    def __init__(self):
        self.pending = bytearray()
        self.application = set()
        self.wire_records = {}
        self.wire_bytes = 0
        self.records = 0

    def feed(self, data):
        self.pending.extend(data)
        require(len(self.pending) <= 16645 + 8192, "TLS record audit storage exceeded")
        while len(self.pending) >= 5:
            content_type = self.pending[0]
            length = int.from_bytes(self.pending[3:5], "big")
            require(content_type in (20, 21, 22, 23) and length <= 16640, "TLS record audit received an invalid header")
            if len(self.pending) < 5 + length:
                return
            record = bytes(self.pending[:5 + length])
            del self.pending[:5 + length]
            self.records += 1
            require(self.records <= 128, "TLS record audit count exceeded")
            if content_type == 23:
                digest = hashlib.sha256(record).digest()
                self.application.add(digest)
                if digest not in self.wire_records:
                    self.wire_bytes += len(record)
                    require(self.wire_bytes <= 128 * 1024, "inner TLS ciphertext record budget exceeded")
                    self.wire_records[digest] = record


class WireAudit:
    """One connection/thread with two fixed-budget 96KiB ciphertext windows.

    Vision may switch midway through an inner record. The outer raw wire is
    consequently not required to start at a TLS record header after switching.
    """
    def __init__(self, backend):
        self.backend = backend
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.active = []
        self.failure = None
        self.client, self.server = bytearray(), bytearray()

    def __enter__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.worker = threading.Thread(target=self.serve, name="vision-wire-audit", daemon=True)
        self.worker.start()
        return self

    def serve(self):
        try:
            client = None
            while not self.stop.is_set():
                try:
                    client, _ = self.listener.accept()
                    break
                except socket.timeout:
                    pass
            if client is None:
                return
            with client, socket.create_connection(("127.0.0.1", self.backend), timeout=3) as server:
                client.settimeout(3)
                server.settimeout(3)
                with self.lock:
                    self.active = [client, server]
                total = 0
                while not self.stop.is_set():
                    readable, _, _ = select.select([client, server], [], [], 0.1)
                    for source in readable:
                        data = source.recv(8192)
                        if not data:
                            return
                        total += len(data)
                        require(total <= 1024 * 1024, "TLS wire audit transfer budget exceeded")
                        with self.lock:
                            window = self.client if source is client else self.server
                            window.extend(data)
                            if len(window) > 96 * 1024:
                                del window[:-96 * 1024]
                        (server if source is client else client).sendall(data)
        except (ConnectionResetError, BrokenPipeError):
            pass
        except (OSError, AssertionError) as error:
            if not self.stop.is_set():
                self.failure = str(error)

    def matches(self, sent, received):
        with self.lock:
            return (sum(record in self.client for record in sent.wire_records.values()),
                    sum(record in self.server for record in received.wire_records.values()))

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
            require(not self.worker.is_alive() and self.failure is None, f"Vision wire audit failed: {self.failure}")


def inner_tls_records(port, endpoint, version):
    """MemoryBIO exposes exact inner ciphertext records without key logging."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = version
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    secure = context.wrap_bio(incoming, outgoing, server_hostname=reality.SNI)
    sent, received = RecordHashes(), RecordHashes()
    payload = bytes(index % 251 for index in range(70001))
    with connect(port) as stream:
        ss.tunnel(stream, "127.0.0.1", endpoint.port)

        def flush():
            while outgoing.pending:
                data = outgoing.read(min(outgoing.pending, 8192))
                sent.feed(data)
                stream.sendall(data)

        def feed():
            data = stream.recv(8192)
            require(bool(data), "Vision inner TLS ended before the complete reply")
            received.feed(data)
            incoming.write(data)

        while True:
            try:
                secure.do_handshake()
                flush()
                break
            except ssl.SSLWantReadError:
                flush()
                feed()
            except ssl.SSLWantWriteError:
                flush()
        application = len(payload).to_bytes(4, "big") + payload
        offset = 0
        while offset < len(application):
            try:
                offset += secure.write(application[offset:])
                flush()
            except ssl.SSLWantReadError:
                flush()
                feed()
        reply = bytearray()
        while len(reply) < len(payload) + 5:
            try:
                part = secure.read(len(payload) + 5 - len(reply))
                require(bool(part), "Vision inner TLS reply was truncated")
                reply.extend(part)
            except ssl.SSLWantReadError:
                flush()
                feed()
        require(reply == b"echo:" + payload, "Vision inner TLS changed the 70001-byte payload")
    return sent, received


def inner_handoff_case(binary, name, endpoint, user, disabled, directory, version):
    with reality.InnerTls(directory) as inner, WireAudit(endpoint) as audit:
        inner.context.minimum_version = inner.context.maximum_version = version
        port = free_port()
        config = frontend_configuration(port, audit.port, user, disabled)
        with Candidate(name, binary, port, config):
            sent, received = inner_tls_records(port, inner, version)
            client_raw, server_raw = audit.matches(sent, received)
            if version == ssl.TLSVersion.TLSv1_3:
                require(client_raw > 0 and server_raw > 0, "TLS1.3 inner records did not hand off raw in both directions")
            else:
                require(client_raw == 0 and server_raw == 0, "TLS1.2 inner records escaped the required outer TLS layer")
            return {"inner_version": version.name, "raw_client_record_matches": client_raw,
                    "raw_server_record_matches": server_raw, "payload_bytes": 70001}


class Tls12Capture:
    """Force TLS1.2 and record whether a client exposes any VLESS application."""
    def __init__(self, certificates):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = self.context.maximum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(certificates.certificate, certificates.key)
        self.context.set_servername_callback(lambda _sock, name, _context: self.sni.append(name))
        self.sni = []
        self.clienthello_sni = None
        self.clienthello_observed = False
        self.failure = None
        self.version = None
        self.application_bytes = 0
        self.active = None
        self.stop, self.done, self.attempted = threading.Event(), threading.Event(), threading.Event()

    def __enter__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.worker = threading.Thread(target=self.serve, name="vision-tls12-capture", daemon=True)
        self.worker.start()
        return self

    def serve(self):
        while not self.stop.is_set():
            try:
                raw, _ = self.listener.accept()
                break
            except socket.timeout:
                continue
            except OSError:
                return
        else:
            return
        self.active = raw
        self.attempted.set()
        try:
            raw.settimeout(2)
            self.clienthello_sni = peek_clienthello_server_name(raw)
            self.clienthello_observed = True
            with self.context.wrap_socket(raw, server_side=True) as secure:
                self.active = secure
                self.version = secure.version()
                self.application_bytes = len(secure.recv(8192))
        except (OSError, ssl.SSLError):
            pass
        except (AssertionError, ValueError) as error:
            self.failure = str(error)
        finally:
            raw.close()
            self.done.set()

    def __exit__(self, *_):
        self.stop.set()
        self.listener.close()
        if self.active:
            with contextlib.suppress(OSError):
                self.active.shutdown(socket.SHUT_RDWR)
            self.active.close()
        self.worker.join(3)
        require(not self.worker.is_alive(), "TLS1.2 capture did not stop")


def outer_tls12_case(binary, name, user, disabled, certificates):
    with Tls12Capture(certificates) as capture, ss.PayloadOrigin() as origin:
        port = free_port()
        with Candidate(name, binary, port, frontend_configuration(port, capture.port, user, disabled)):
            vmess.wrong_tcp_user(port, origin)
            require(capture.attempted.wait(2), "outer TLS1.2 fixture was never reached")
            require(capture.done.wait(2), "outer TLS1.2 fixture did not observe connection completion")
            require(capture.failure is None, f"outer TLS1.2 ClientHello capture failed: {capture.failure}")
            require(capture.clienthello_observed and capture.clienthello_sni == SERVER_NAME, "outer Vision ClientHello SNI was not configured")
            if capture.sni:
                require(capture.sni == [SERVER_NAME], "outer Vision TLS callback SNI differs from ClientHello")
            return {"negotiated_outer_version": capture.version,
                    "clienthello_sni": capture.clienthello_sni, "sni_callback_executed": bool(capture.sni),
                    "vless_application_bytes_exposed": capture.application_bytes,
                    "origin_reached": False}


def data_cases(checks, label, port, origin, banner, half, web, first, second):
    checks.case(label + "/tcp-early", lambda: ss.tcp_exchange(port, origin))
    checks.case(label + "/tcp-domain", lambda: ss.tcp_exchange(port, origin, host="localhost"))
    checks.case(label + "/tcp-70001-fragmented", lambda: ss.tcp_exchange(port, origin, large=True))
    checks.case(label + "/tcp-server-first", lambda: ss.tcp_exchange(port, banner))
    checks.case(label + "/tcp-half-close-tail", lambda: ss.tcp_exchange(port, half))
    checks.case(label + "/http-content-length", lambda: http.upload(port, web, chunked=False))
    checks.case(label + "/http-chunked-trailers", lambda: http.upload(port, web, chunked=True))
    checks.case(label + "/http-response-trailers", lambda: http.chunked_response(port, web))
    for suffix, host, payload in [("ipv4", "127.0.0.1", b"ordinary-tls-vision"),
                                  ("domain", "localhost", b"vision-domain"),
                                  ("8192", "127.0.0.1", bytes(index % 251 for index in range(8192)))]:
        checks.case(label + "/xudp-" + suffix, lambda h=host, p=payload: udp.ordinary_exchange(port, first, False, h, p))
    checks.case(label + "/xudp-one-association-two-targets", lambda: reality.two_targets(port, first, second))


def run_suite(checks, policies, binaries, go, disabled):
    user, wrong_user = str(uuid.uuid4()), str(uuid.uuid4())
    with Certificates() as certificates, tempfile.TemporaryDirectory(prefix="vision-inner-") as temp, contextlib.ExitStack() as fixtures:
        directory = Path(temp)
        origin = fixtures.enter_context(ss.PayloadOrigin())
        banner = fixtures.enter_context(ss.PayloadOrigin(banner=True))
        half = fixtures.enter_context(ss.PayloadOrigin(half_close=True))
        web = fixtures.enter_context(http.RawOrigin("ordinary-vision-http"))
        first, second = fixtures.enter_context(udp.EchoEndpoint()), fixtures.enter_context(udp.EchoEndpoint())
        ready, endpoint = free_port(), free_port()
        config = backend_configuration(ready, endpoint, user, disabled, certificates)
        with Candidate("native-go-tls-vision", go, ready, config), GoLoopbackBridge(endpoint) as bridge:
            ss.wait_for_ss_listener(endpoint)
            for name, binary in binaries.items():
                label = f"native-ordinary-tls-vision/{name}-to-go"
                port = free_port()
                with Candidate(name, binary, port, frontend_configuration(port, bridge.port, user, disabled)):
                    data_cases(checks, label, port, origin, banner, half, web, first, second)
                for version in [ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2]:
                    result = checks.case(label + "/inner-" + version.name + "-wire-handoff", lambda ver=version: inner_handoff_case(binary, name, bridge.port, user, disabled, directory, ver))
                    if result is not None:
                        emit("EVIDENCE", case=label + "/inner-" + version.name, **result)
                for suffix, changes, trusted, succeeds in [
                    ("verified-synthetic-ca", {"skip": False}, True, True),
                    ("verified-wrong-server-name", {"skip": False, "servername": "wrong.synthetic.test"}, True, False),
                    ("default-untrusted-ca", {"skip": False}, False, False),
                    ("wrong-uuid", {"user": wrong_user}, False, False),
                    ("no-flow-request-to-vision-user", {"flow": ""}, False, True),
                ]:
                    config = frontend_configuration(port, bridge.port, changes.get("user", user), disabled,
                                                    **{key: value for key, value in changes.items() if key != "user"})
                    if trusted and name == "go":
                        # Go on macOS does not use SSL_CERT_FILE for its system
                        # pool. Exercise its explicit app CA facility; Rust
                        # separately exercises native-root initialization.
                        config += "tls: " + json.dumps({"custom-certifactes": [certificates.root.read_text(encoding="ascii")]}) + "\n"
                    environment = trust_environment(certificates) if trusted and name == "rust" else None
                    with Candidate(name, binary, port, config, environment=environment):
                        if succeeds:
                            checks.case(label + "/" + suffix + "/tcp", lambda: ss.tcp_exchange(port, origin))
                            checks.case(label + "/" + suffix + "/xudp", lambda: reality.udp_case(port, first, b"verified-or-flow-compatible"))
                        else:
                            checks.case(label + "/" + suffix + "/tcp-no-direct-fallback", lambda: vmess.wrong_tcp_user(port, origin))
                            checks.case(label + "/" + suffix + "/udp-no-direct-fallback", lambda: vmess.wrong_udp_user(port, first))
                config = frontend_configuration(port, bridge.port, user, disabled, servername="wrong.synthetic.test")
                with Candidate(name, binary, port, config):
                    checks.case(label + "/skip-verification-wrong-name-explicitly-allowed", lambda: ss.tcp_exchange(port, origin))
        noflow = backend_configuration(ready, endpoint, user, disabled, certificates, flow="")
        with Candidate("native-go-tls-no-flow", go, ready, noflow), GoLoopbackBridge(endpoint) as bridge:
            ss.wait_for_ss_listener(endpoint)
            for name, binary in binaries.items():
                port = free_port()
                with Candidate(name, binary, port, frontend_configuration(port, bridge.port, user, disabled)):
                    checks.case(name + "/vision-request-to-no-flow-user/tcp-no-direct-fallback", lambda: vmess.wrong_tcp_user(port, origin))
                    checks.case(name + "/vision-request-to-no-flow-user/udp-no-direct-fallback", lambda: vmess.wrong_udp_user(port, first))
        for name, binary in binaries.items():
            result = checks.case(name + "/outer-tls12/no-direct-fallback-and-sni", lambda: outer_tls12_case(binary, name, user, disabled, certificates))
            if result is not None:
                vmess.observation(checks, name + "/outer-tls12/actual-go-or-rust-behavior", {name: result})
                if name == "rust":
                    policies.case(name + "/outer-tls12/no-vless-credentials-before-tls13", lambda: require(result["vless_application_bytes_exposed"] == 0, "Vision exposed VLESS bytes on an outer TLS1.2 transport"))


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
    emit("SCOPE", backend="native Go VLESS certificate TLS with Vision flow",
         reality=False, loopback_tcp_source_reserved=True, raw_handoff_proof="exact inner ciphertext record hashes",
         trusted_ca_setup={"go": "synthetic tls.custom-certifactes", "rust": "synthetic SSL_CERT_FILE"},
         rust_outer_tls13_requirement="strict regardless of Go behavior", go_only=args.go_only, real_nodes=False)
    try:
        with socket.socket() as disabled:
            disabled.bind(("127.0.0.1", 0))
            run_suite(checks, policies, binaries, args.go_binary, disabled.getsockname()[1])
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="vision-fixture-or-candidate-lifecycle", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed,
         rust_policy_passed=policies.passed, rust_policy_failed=policies.failed,
         observations=checks.observations, go_only=args.go_only)
    return int(bool(checks.failed or policies.failed))


if __name__ == "__main__":
    sys.exit(main())
