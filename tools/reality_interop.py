#!/usr/bin/env python3
"""Loopback Reality/Vision acceptance against a supplied Go native VLESS server.

Uses ephemeral keys and a local TLS camouflage site. No download or build, no
external nodes. --go-only validates fixtures; empty XUDP is an observation
because the fixed Go server discards zero-length mux messages.
"""
import argparse
import base64
import contextlib
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import ss_interop as ss
import udp_interop as udp
from go_loopback import GoLoopbackBridge
from tls_interop import Certificates, SERVER_NAME
from tcp_interop import Candidate, Checks, binary_path, connect, emit, exact, free_port, require, socks_address

UUID = "e1f083aa-a0d0-4e68-bc37-56db920bdd29"
WRONG_UUID = "e1f083aa-a0d0-4e68-bc37-56db920bdd30"
MAPPED_UUID_TEXT = "synthetic-vless-text-user"
SHORT_ID = "0123456789abcdef"
SNI = "reality.test"


def run(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, timeout=10)


def keys():
    private = run("openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER")
    public = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=private, check=True, capture_output=True, timeout=10).stdout
    encode = lambda value: base64.urlsafe_b64encode(value[-32:]).rstrip(b"=").decode()
    return encode(private), encode(public)


class TlsSite:
    def __init__(self, directory):
        self.directory = directory
        self.active = None
        self.plaintext = bytearray()
        self.connections = 0

    def __enter__(self):
        cert, key = self.directory / "cert.pem", self.directory / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", f"/CN={SNI}", "-addext", f"subjectAltName=DNS:{SNI}"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = self.context.maximum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(cert, key)
        self.context.set_alpn_protocols(["h2", "http/1.1"])
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.serve, daemon=True)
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
            self.active = raw
            self.connections += 1
            try:
                raw.settimeout(0.5)
                with self.context.wrap_socket(raw, server_side=True) as tls:
                    self.active = tls
                    data = tls.recv(4096)
                    self.plaintext.extend(data[:4096 - len(self.plaintext)])
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except (OSError, ValueError):
                raw.close()
            finally:
                self.active = None

    def __exit__(self, *_):
        self.stop.set()
        self.listener.close()
        if self.active is not None:
            with contextlib.suppress(OSError):
                self.active.close()
        self.worker.join(2)
        require(not self.worker.is_alive(), "TLS camouflage worker did not stop")


def backend(ready, listener_port, site_port, private, disabled):
    config = ss.safe_configuration(ready, disabled)
    config += "listeners: " + json.dumps([{
        "name": "local-reality", "type": "vless", "listen": "127.0.0.1", "port": str(listener_port),
        "users": [{"uuid": UUID, "flow": "xtls-rprx-vision"}],
        "reality-config": {"dest": f"127.0.0.1:{site_port}", "private-key": private, "short-id": [SHORT_ID], "server-names": [SNI]},
    }]) + "\n"
    return config


def frontend(ready, listener_port, public, disabled, *, flow="", fingerprint="chrome", **changes):
    node = {"name": "reality", "type": "vless", "server": "127.0.0.1", "port": listener_port,
            "uuid": UUID, "tls": True, "servername": SNI, "client-fingerprint": fingerprint,
            "udp": True, "flow": flow, "reality-opts": {"public-key": public, "short-id": SHORT_ID}}
    node.update(changes)
    return ss.safe_configuration(ready, disabled, rules=("MATCH,reality",)) + "proxies: " + json.dumps([node]) + "\n"


def udp_case(port, endpoint, payload):
    before = endpoint.count()
    with udp.Association(port) as association:
        started = time.monotonic()
        association.send(udp.datagram("127.0.0.1", endpoint.port, payload))
        try:
            reply = association.receive()
        except Exception:
            try:
                received = endpoint.count() - before
                emit("DIAGNOSTIC", case="reality-xudp-receive-failure", metadata_only=True,
                     frontend_port=port, target=("127.0.0.1", endpoint.port),
                     origin_received_delta=received,
                     origin_last_peer=endpoint.peer() if received > 0 else None,
                     client_udp=association.socket.getsockname() if association.socket is not None else None,
                     relay_bnd=association.endpoint,
                     control_local=association.control.getsockname() if association.control is not None else None,
                     control_peer=association.control.getpeername() if association.control is not None else None,
                     elapsed_since_send_seconds=round(time.monotonic() - started, 6))
            except Exception:
                pass  # Diagnostic metadata/output cannot replace the receive failure.
            raise
        require(reply == ("127.0.0.1", endpoint.port, payload), "XUDP echo differs")
    require(endpoint.count() == before + 1, "XUDP origin request count differs")
    host, source_port = endpoint.peer()
    require(host == "127.0.0.1" and 1 <= source_port <= 65535, "XUDP origin source differs")


def tcp_option_case(port, origin):
    before = origin.count()
    ss.tcp_exchange(port, origin)
    require(origin.count() == before + 1, "Reality option TCP origin connection count differs")


def negative(port, origin, site):
    before = origin.count()
    with connect(port) as stream:
        marker = b"reality-negative-origin-marker"
        stream.settimeout(0.5)
        try:
            ss.tunnel(stream, "127.0.0.1", origin.port, len(marker).to_bytes(4, "big") + marker)
        except (OSError, AssertionError):
            pass
        else:
            try:
                result = stream.recv(1)
            except (ConnectionResetError, socket.timeout):
                result = b""
            require(result == b"", "bad authentication returned bytes")
    time.sleep(0.05)
    require(origin.count() == before, "bad authentication reached plaintext origin")
    require(marker not in site.plaintext, "bad authentication sent payload to camouflage site")


class InnerTls(TlsSite):
    def serve(self):
        while not self.stop.is_set():
            try:
                raw, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.active = raw
            self.connections += 1
            try:
                raw.settimeout(3)
                with self.context.wrap_socket(raw, server_side=True) as tls:
                    self.active = tls
                    length = int.from_bytes(exact(tls, 4), "big")
                    require(length <= 131072, "inner TLS payload bound")
                    payload = exact(tls, length)
                    tls.sendall(b"echo:" + payload)
            except (OSError, AssertionError, ValueError):
                raw.close()
            finally:
                self.active = None


def inner_tls(port, endpoint, version):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = version
    payload = bytes(i % 251 for i in range(70001))
    with connect(port) as stream:
        ss.tunnel(stream, "127.0.0.1", endpoint.port)
        with context.wrap_socket(stream, server_hostname=SNI) as tls:
            tls.sendall(len(payload).to_bytes(4, "big") + payload)
            require(exact(tls, len(payload) + 5) == b"echo:" + payload, "inner TLS payload changed")



def two_targets(port, first, second):
    with udp.Association(port) as association:
        for turn, endpoint in enumerate((first, second, first, second)):
            payload = (f"xudp-target-{turn}".encode()) * 17
            association.send(udp.datagram("127.0.0.1", endpoint.port, payload))
            require(association.receive() == ("127.0.0.1", endpoint.port, payload), "XUDP targets crossed")


def empty_observation(port, endpoint):
    with udp.Association(port) as association:
        association.send(udp.datagram("127.0.0.1", endpoint.port, b""))
        try:
            response = association.receive()
            return {"empty_delivered": response == ("127.0.0.1", endpoint.port, b"")}
        except socket.timeout:
            return {"empty_delivered": False}



def ordinary_vless(checks, binaries, go, disabled):
    """Exercise the same VLESS/XUDP codec over plain TCP and native Go TLS."""
    with Certificates() as certificates:
        for tls in [False, True]:
            ready, endpoint = free_port(), free_port()
            listener = {"name": "vless-local", "type": "vless", "listen": "127.0.0.1",
                        "port": str(endpoint), "users": [{"uuid": UUID}, {"uuid": MAPPED_UUID_TEXT}],
                        "allow-insecure": not tls}
            if tls:
                # Native Go refuses paths outside its Candidate configuration
                # directory; synthetic PEM strings avoid that path ambiguity.
                listener.update({"certificate": certificates.certificate.read_text(),
                                 "private-key": certificates.key.read_text()})
            config = ss.safe_configuration(ready, disabled) + "listeners: " + json.dumps([listener]) + "\n"
            with Candidate("vless-backend", go, ready, config), GoLoopbackBridge(endpoint) as bridge:
                ss.wait_for_ss_listener(endpoint)
                for name, binary in binaries.items():
                    port = free_port()
                    node = {"name": "vless", "type": "vless", "server": "127.0.0.1", "port": bridge.port,
                            "uuid": UUID, "udp": True, "tls": tls}
                    if tls:
                        node.update({"servername": SERVER_NAME, "skip-cert-verify": True})
                    config = ss.safe_configuration(port, disabled, rules=("MATCH,vless",)) + "proxies: " + json.dumps([node]) + "\n"
                    label = f"vless/{'tls' if tls else 'plain'}/{name}-outbound-to-go"
                    with Candidate(name, binary, port, config):
                        with ss.PayloadOrigin() as origin:
                            checks.case(label + "/tcp", lambda: ss.tcp_exchange(port, origin))
                            checks.case(label + "/tcp-large", lambda: ss.tcp_exchange(port, origin, large=True))
                        with ss.PayloadOrigin(banner=True) as origin:
                            checks.case(label + "/server-first", lambda: ss.tcp_exchange(port, origin))
                        with ss.PayloadOrigin(half_close=True) as origin:
                            checks.case(label + "/half-close", lambda: ss.tcp_exchange(port, origin))
                        with udp.EchoEndpoint() as first, udp.EchoEndpoint() as second:
                            for payload in [b"ordinary-vless-xudp", bytes(i % 251 for i in range(8192))]:
                                checks.case(label + f"/xudp-{len(payload)}", lambda: udp_case(port, first, payload))
                            checks.case(label + "/xudp-two-targets", lambda: two_targets(port, first, second))

                    node["uuid"] = MAPPED_UUID_TEXT
                    config = ss.safe_configuration(port, disabled, rules=("MATCH,vless",)) + "proxies: " + json.dumps([node]) + "\n"
                    with Candidate(name, binary, port, config):
                        with ss.PayloadOrigin() as origin:
                            checks.case(label + "/text-id-mapped-tcp", lambda: ss.tcp_exchange(port, origin))
                        with udp.EchoEndpoint() as endpoint_udp:
                            checks.case(label + "/text-id-mapped-xudp", lambda: udp_case(port, endpoint_udp, b"mapped-xudp"))

def reality_option_matrix(checks, binaries, bridge, public, disabled):
    """Authenticate inert metadata through product configs and fixed classical profiles.

    ML-KEM true preserves the selected profile; these fixed120 profiles remain
    classical. This is no claim of equivalence to Go's Chrome Auto133/PQ wire.
    """
    for fingerprint in ["chrome120", "firefox120"]:
        for allow_mlkem in [False, True]:
            for tag, alpn in [
                ("comma-entry", ["h2,http/1.1"]),
                ("empty-list", []),
                ("empty-entry", [""]),
                ("long-entry", ["x" * 4096]),
            ]:
                changes = {
                    "alpn": alpn,
                    "reality-opts": {
                        "public-key": public, "short-id": SHORT_ID,
                        "support-x25519mlkem768": allow_mlkem,
                    },
                }
                for name, binary in binaries.items():
                    port = free_port()
                    label = f"reality-options/{fingerprint}/mlkem-{str(allow_mlkem).lower()}/{tag}/{name}"
                    config = frontend(port, bridge.port, public, disabled,
                                      flow="xtls-rprx-vision", fingerprint=fingerprint, **changes)
                    with Candidate(name, binary, port, config):
                        with ss.PayloadOrigin() as origin:
                            checks.case(label + "/tcp", lambda: tcp_option_case(port, origin))
                        with udp.EchoEndpoint() as endpoint:
                            payload = bytes(index % 251 for index in range(8192))
                            checks.case(label + "/xudp-8192", lambda: udp_case(port, endpoint, payload))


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
    checks = Checks()
    private, public = keys()
    _, wrong_public = keys()
    emit("SCOPE", backend="Go native VLESS/Reality inbound", loopback_tcp_source_reserved=True, profiles=["chrome120", "firefox120"],
         flows=["", "xtls-rprx-vision"], transports=["tcp", "reality", "vision", "xudp"],
         external_sites=False, go_only=args.go_only)
    try:
        with socket.socket() as disabled_socket, tempfile.TemporaryDirectory(prefix="reality-local-") as temp:
            disabled_socket.bind(("127.0.0.1", 0))
            disabled = disabled_socket.getsockname()[1]
            directory = Path(temp)
            ordinary_vless(checks, binaries, args.go_binary, disabled)
            with TlsSite(directory) as site:
                ready, reality_port = free_port(), free_port()
                config = backend(ready, reality_port, site.port, private, disabled)
                with Candidate("reality-backend", args.go_binary, ready, config), GoLoopbackBridge(reality_port) as bridge:
                    ss.wait_for_ss_listener(reality_port)
                    for flow in ["", "xtls-rprx-vision"]:
                        for fingerprint in ["chrome120", "firefox120"]:
                            observed = {}
                            for name, binary in binaries.items():
                                port = free_port()
                                label = f"reality/{flow or 'no-flow'}/{fingerprint}/{name}-outbound-to-go"
                                with Candidate(name, binary, port, frontend(port, bridge.port, public, disabled, flow=flow, fingerprint=fingerprint)):
                                    with ss.PayloadOrigin() as origin:
                                        checks.case(label + "/tcp", lambda: ss.tcp_exchange(port, origin))
                                        checks.case(label + "/tcp-large-fragmented", lambda: ss.tcp_exchange(port, origin, large=True))
                                    with ss.PayloadOrigin(banner=True) as origin:
                                        checks.case(label + "/server-first", lambda: ss.tcp_exchange(port, origin))
                                    with ss.PayloadOrigin(half_close=True) as origin:
                                        checks.case(label + "/half-close", lambda: ss.tcp_exchange(port, origin))
                                    with udp.EchoEndpoint() as endpoint, udp.EchoEndpoint() as second:
                                        for payload in [b"local-reality-xudp", bytes(i % 251 for i in range(8192))]:
                                            checks.case(label + f"/xudp-{len(payload)}", lambda: udp_case(port, endpoint, payload))
                                        checks.case(label + "/xudp-two-targets", lambda: two_targets(port, endpoint, second))
                                        observed[name] = empty_observation(port, endpoint)
                                    for version in [ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2]:
                                        with InnerTls(directory) as inner:
                                            inner.context.minimum_version = inner.context.maximum_version = version
                                            checks.case(label + "/inner-" + version.name, lambda: inner_tls(port, inner, version))
                            checks.observations += 1
                            emit("OBSERVE", case=f"{flow or 'no-flow'}/{fingerprint}/empty-xudp", candidates=observed,
                                 reason="Go sing-vmess 0.2.5 mux server drops empty frames; codec empty handling tested separately")
                    reality_option_matrix(checks, binaries, bridge, public, disabled)
                    for label, changes in [
                        ("wrong-public", {"reality-opts": {"public-key": wrong_public, "short-id": SHORT_ID}}),
                        ("wrong-short-id", {"reality-opts": {"public-key": public, "short-id": "fedcba9876543210"}}),
                        ("wrong-uuid", {"uuid": WRONG_UUID}),
                        ("wrong-sni", {"servername": "other.reality.test"}),
                    ]:
                        for name, binary in binaries.items():
                            port = free_port()
                            with Candidate(name, binary, port, frontend(port, bridge.port, public, disabled, **changes)):
                                with ss.PayloadOrigin() as origin:
                                    checks.case(f"{name}/{label}/no-plaintext-origin", lambda: negative(port, origin, site))
                config = config.replace('"flow": "xtls-rprx-vision"', '"flow": ""')
                with Candidate("reality-no-flow-backend", args.go_binary, ready, config), GoLoopbackBridge(reality_port) as bridge:
                    for name, binary in binaries.items():
                        port = free_port()
                        with Candidate(name, binary, port, frontend(port, bridge.port, public, disabled, flow="xtls-rprx-vision")):
                            with ss.PayloadOrigin() as origin:
                                checks.case(f"{name}/wrong-flow/no-plaintext-origin", lambda: negative(port, origin, site))
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="reality-fixture-or-candidate-lifecycle", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed,
         observations=checks.observations, go_only=args.go_only)
    return int(bool(checks.failed))


if __name__ == "__main__":
    sys.exit(main())
