#!/usr/bin/env python3
"""Loopback TLS proxy acceptance with synthetic ephemeral certificates.

A single bounded TLS bridge thread wraps each candidate's real plain inbound.
The frontend is the other candidate's actual TLS outbound, including SOCKS5
UDP's TLS control channel. No real nodes, credentials or system CA changes.
"""
from __future__ import annotations

import argparse
import contextlib
import json
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

from tcp_interop import (
    AUTH_PASS, AUTH_USER, Candidate, Checks, EchoEndpoint, SOCKET_TIMEOUT,
    binary_path, configuration, emit, exchange, free_port, require,
)
from udp_interop import Association, EchoEndpoint as UdpEcho
from http_interop import RawOrigin, chunked_response, upload

SERVER_NAME = "tls.integration.test"


class Certificates:
    def __enter__(self) -> Certificates:
        self.directory = tempfile.TemporaryDirectory(prefix="mihomo-tls-cert-")
        directory = Path(self.directory.name)
        self.certificate, self.key = directory / "certificate.pem", directory / "key.pem"
        self.root, root_key = directory / "root.pem", directory / "root-key.pem"
        self.trust_directory = directory / "empty-trust-directory"
        self.trust_directory.mkdir()
        request, extensions = directory / "request.pem", directory / "extensions.cnf"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{SERVER_NAME},IP:127.0.0.1\n", encoding="ascii",
        )
        commands = [
            ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-sha256", "-days", "1", "-subj", "/CN=Synthetic TLS Test Root",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-keyout", str(root_key), "-out", str(self.root)],
            ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-subj", f"/CN={SERVER_NAME}", "-keyout", str(self.key), "-out", str(request)],
            ["x509", "-req", "-in", str(request), "-CA", str(self.root), "-CAkey", str(root_key),
             "-CAcreateserial", "-sha256", "-days", "1", "-extfile", str(extensions), "-out", str(self.certificate)],
        ]
        for arguments in commands:
            result = subprocess.run(["openssl", *arguments], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            require(result.returncode == 0, "synthetic certificate generation failed")
        return self

    def __exit__(self, *_: object) -> None:
        self.directory.cleanup()


class TlsBridge:
    """One owned thread, at most one TLS/backend pair, fixed 16KiB transfers."""
    def __init__(self, certificates: Certificates, backend: int, version: ssl.TLSVersion):
        self.backend, self.version = backend, version
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = self.context.maximum_version = version
        self.context.load_cert_chain(certificates.certificate, certificates.key)
        self.context.set_servername_callback(self.server_name)
        self.sni: list[str | None] = []
        self.handshakes: list[tuple[str, str | None]] = []
        self.application_bytes = 0
        self.failures: list[str] = []
        self.lock = threading.Lock()
        self.active: list[socket.socket] = []
        self.stopped = threading.Event()

    def server_name(self, _socket: ssl.SSLSocket, name: str | None, _context: ssl.SSLContext) -> None:
        with self.lock:
            require(len(self.sni) < 16, "TLS fixture handshake bound exceeded")
            self.sni.append(name)

    def __enter__(self) -> TlsBridge:
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, name="tls-interop-bridge", daemon=True)
        self.thread.start()
        return self

    def serve(self) -> None:
        while not self.stopped.is_set():
            try:
                raw, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            raw.settimeout(SOCKET_TIMEOUT)
            with self.lock:
                self.active = [raw]
            try:
                secure = self.context.wrap_socket(raw, server_side=True)
                with self.lock:
                    self.active = [secure]
                    require(len(self.handshakes) < 16, "TLS fixture connection bound exceeded")
                    self.handshakes.append((secure.version(), secure.selected_alpn_protocol()))
                with secure, socket.create_connection(("127.0.0.1", self.backend), timeout=SOCKET_TIMEOUT) as backend:
                    backend.settimeout(SOCKET_TIMEOUT)
                    with self.lock:
                        self.active.append(backend)
                    self.relay(secure, backend)
            except (ssl.SSLError, ConnectionError):
                # Expected when verification fails or a candidate cancels.
                pass
            except (OSError, AssertionError, ValueError) as error:
                if not self.stopped.is_set():
                    with self.lock:
                        self.failures.append(type(error).__name__)
            finally:
                raw.close()
                with self.lock:
                    self.active = []

    def relay(self, secure: ssl.SSLSocket, backend: socket.socket) -> None:
        read_client = True
        while not self.stopped.is_set():
            readable = [backend] + ([secure] if read_client else [])
            ready, _, _ = select.select(readable, [], [], 0.1)
            if read_client and (secure in ready or secure.pending()):
                data = secure.recv(16384)
                if data:
                    with self.lock:
                        self.application_bytes += len(data)
                        require(self.application_bytes <= 1048576, "TLS fixture byte bound exceeded")
                    backend.sendall(data)
                else:
                    read_client = False
                    backend.shutdown(socket.SHUT_WR)
            if backend in ready:
                data = backend.recv(16384)
                if data:
                    secure.sendall(data)
                else:
                    # The peer already sent close_notify for a half-close.
                    # unwrap sends ours and also waits for it on normal EOF.
                    try:
                        plain = secure.unwrap()
                        plain.close()
                    except (ssl.SSLError, OSError):
                        pass
                    return

    def assert_tls(self, expected_sni: str | None) -> None:
        with self.lock:
            require(not self.failures, f"TLS bridge failed: {self.failures}")
            require(bool(self.handshakes), "no TLS handshake completed")
            version = "TLSv1.2" if self.version == ssl.TLSVersion.TLSv1_2 else "TLSv1.3"
            require(all(item == (version, None) for item in self.handshakes), "TLS version or empty ALPN contract differs")
            require(self.sni and all(name == expected_sni for name in self.sni), "proxy ServerName/SNI differs")

    def __exit__(self, *_: object) -> None:
        self.stopped.set()
        self.listener.close()
        with self.lock:
            active = list(self.active)
        for stream in active:
            with contextlib.suppress(OSError):
                stream.shutdown(socket.SHUT_RDWR)
            stream.close()
        self.thread.join(SOCKET_TIMEOUT + 1)
        require(not self.thread.is_alive(), "TLS bridge did not stop within its deadline")
        require(not self.failures, f"TLS bridge failed: {self.failures}")


def frontend_config(port: int, bridge: int, protocol: str, *, verify: bool = False, wrong_auth: bool = False, udp: bool = False) -> str:
    node: dict[str, object] = {
        "name": "upstream", "type": protocol, "server": "127.0.0.1", "port": bridge,
        "tls": True, "username": AUTH_USER,
        "password": "incorrect" if wrong_auth else AUTH_PASS,
    }
    if not verify:
        node["skip-cert-verify"] = True
    if protocol == "http":
        node["sni"] = SERVER_NAME
    if udp:
        node["udp"] = True
    config = configuration(port, rules=("MATCH,choice",))
    config += "proxies: " + json.dumps([node]) + "\n"
    config += "proxy-groups: " + json.dumps([{"name": "choice", "type": "select", "proxies": ["upstream"]}]) + "\n"
    return config


def tcp_case(frontend: str, backend: str, binaries: dict[str, Path], certificates: Certificates, echo: EchoEndpoint, protocol: str, version: ssl.TLSVersion, *, verify: bool = False, wrong_auth: bool = False, trusted: bool = False) -> None:
    backend_port = free_port()
    with Candidate(backend, binaries[backend], backend_port, configuration(backend_port, authenticated=True)):
        with TlsBridge(certificates, backend_port, version) as bridge:
            frontend_port = free_port()
            while frontend_port in (backend_port, bridge.port):
                frontend_port = free_port()
            config = frontend_config(frontend_port, bridge.port, protocol, verify=verify, wrong_auth=wrong_auth)
            environment = {"SSL_CERT_FILE": str(certificates.root), "SSL_CERT_DIR": str(certificates.trust_directory)} if trusted else None
            with Candidate(frontend, binaries[frontend], frontend_port, config, environment=environment):
                exchange(frontend_port, "socks5", echo.port, expected=not ((verify and not trusted) or wrong_auth))
                if verify and not trusted:
                    with bridge.lock:
                        require(bridge.application_bytes == 0, "untrusted TLS connection transmitted proxy credentials or payload")
                        expected_sni = SERVER_NAME if protocol == "http" else None
                        require(bridge.sni and all(name == expected_sni for name in bridge.sni), "certificate rejection did not attempt TLS with the expected server name")
                else:
                    bridge.assert_tls(SERVER_NAME if protocol == "http" else None)


def udp_case(frontend: str, backend: str, binaries: dict[str, Path], certificates: Certificates, echo: UdpEcho, *, trusted: bool = False) -> None:
    backend_port = free_port()
    with Candidate(backend, binaries[backend], backend_port, configuration(backend_port, authenticated=True)):
        with TlsBridge(certificates, backend_port, ssl.TLSVersion.TLSv1_3) as bridge:
            frontend_port = free_port()
            while frontend_port in (backend_port, bridge.port):
                frontend_port = free_port()
            environment = {"SSL_CERT_FILE": str(certificates.root), "SSL_CERT_DIR": str(certificates.trust_directory)} if trusted else None
            with Candidate(frontend, binaries[frontend], frontend_port, frontend_config(frontend_port, bridge.port, "socks5", udp=True, verify=trusted), environment=environment):
                with Association(frontend_port) as association:
                    for payload in [b"TLS-control-UDP\x00\xff", b"", bytes(index % 251 for index in range(8192))]:
                        association.exchange(echo, payload, host="localhost")
                    bridge.assert_tls(None)


def forward_case(frontend: str, backend: str, binaries: dict[str, Path], certificates: Certificates, protocol: str) -> None:
    backend_port = free_port()
    with Candidate(backend, binaries[backend], backend_port, configuration(backend_port, authenticated=True)):
        with TlsBridge(certificates, backend_port, ssl.TLSVersion.TLSv1_3) as bridge, RawOrigin("tls-origin") as origin:
            frontend_port = free_port()
            while frontend_port in (backend_port, bridge.port):
                frontend_port = free_port()
            config = frontend_config(frontend_port, bridge.port, protocol)
            with Candidate(frontend, binaries[frontend], frontend_port, config):
                upload(frontend_port, origin, chunked=False)
                upload(frontend_port, origin, chunked=True)
                chunked_response(frontend_port, origin)
                bridge.assert_tls(SERVER_NAME if protocol == "http" else None)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    args = parser.parse_args()
    if args.go_only == (args.rust_binary is not None):
        parser.error("supply --rust-binary, or --go-only without a Rust binary")
    binaries = {"go": args.go_binary}
    if args.rust_binary is not None:
        binaries["rust"] = args.rust_binary
    pairs = [("go", "go")] if args.go_only else [("rust", "go"), ("go", "rust")]
    checks = Checks()
    try:
        with Certificates() as certificates, EchoEndpoint() as echo, UdpEcho() as udp_echo:
            for frontend, backend in pairs:
                for protocol in ["http", "socks5"]:
                    for version in [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3]:
                        checks.case(f"tls/{frontend}-to-{backend}/{protocol}/{version.name}/auth-early-payload-half-close", lambda f=frontend, b=backend, p=protocol, v=version: tcp_case(f, b, binaries, certificates, echo, p, v))
                    checks.case(f"tls/{frontend}-to-{backend}/{protocol}/default-rejects-untrusted-certificate", lambda f=frontend, b=backend, p=protocol: tcp_case(f, b, binaries, certificates, echo, p, ssl.TLSVersion.TLSv1_3, verify=True))
                    checks.case(f"tls/{frontend}-to-{backend}/{protocol}/bad-proxy-auth-no-direct-fallback", lambda f=frontend, b=backend, p=protocol: tcp_case(f, b, binaries, certificates, echo, p, ssl.TLSVersion.TLSv1_3, wrong_auth=True))
                    checks.case(f"tls/{frontend}-to-{backend}/{protocol}/http-forward/streaming-upload-and-trailers", lambda f=frontend, b=backend, p=protocol: forward_case(f, b, binaries, certificates, p))
                    if frontend == "rust":
                        checks.case(f"tls/{frontend}-to-{backend}/{protocol}/verified-native-root-from-child-environment", lambda b=backend, p=protocol: tcp_case("rust", b, binaries, certificates, echo, p, ssl.TLSVersion.TLSv1_3, verify=True, trusted=True))
                checks.case(f"tls/{frontend}-to-{backend}/socks5-udp/tls-control-auth-bnd-domain-empty-8192", lambda f=frontend, b=backend: udp_case(f, b, binaries, certificates, udp_echo))
                if frontend == "rust":
                    checks.case(f"tls/{frontend}-to-{backend}/socks5-udp/verified-native-root-from-child-environment", lambda b=backend: udp_case("rust", b, binaries, certificates, udp_echo, trusted=True))
    except (AssertionError, OSError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="tls-fixture-or-cleanup", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed, observations=checks.observations, observed_differences=checks.differences, go_only=args.go_only)
    return int(bool(checks.failed))


if __name__ == "__main__":
    sys.exit(main())
