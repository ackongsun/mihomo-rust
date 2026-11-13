#!/usr/bin/env python3
"""Synthetic TCP HTTP/1 and TLS-SNI sniffing against prebuilt Go/Rust cores.

Plain SOCKS sinks inspect the actual outbound target and never resolve or dial
it. TLS bytes come from ssl.MemoryBIO; no external TLS handshake is attempted.
Functional actions are never retried. Independent API/health readiness and
read-only connection observations may repeat. Go metadata differences and Rust
unknown-Fake-IP recovery are reported separately, not as Go equivalence.
"""
from __future__ import annotations

import argparse
import base64
import copy
from contextlib import ExitStack, contextmanager
import http.client as clientlib
import ipaddress
import json
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

from controller_interop import TOKEN
from dns_interop import query as dns_query
from geoip_interop import read_address
import reload_http_interop as http
from tcp_interop import (AUTH_PASS, AUTH_USER, SOCKS4_USER, Checks, EchoEndpoint,
                         binary_path, emit, exact, free_port, http_head, remaining,
                         require, socks5_reply, socks_address)

IP = "198.51.100.7"
SNI = "sniff.synthetic.test"
ORIGINAL = "original.synthetic.test"
MAX_PREREAD = 65536
IO_TIMEOUT = 5.0
FRAGMENT_GAP = .02
NEGATIVE_WINDOW = .15
REPLAY = b"synthetic-sniff-replay-ok"
TAIL = b"synthetic-sniff-tail-after-half-close"
COMMON_GROUPS = 6


def sniffer(*, override=True):
    return {"enable": True, "parse-pure-ip": True, "force-dns-mapping": False,
            "override-destination": override,
            "sniff": {"HTTP": {"ports": [80]}, "TLS": {"ports": [443]}}}


def configuration(mixed, api, health, disabled, hit, miss):
    config = http.configuration(mixed, api, health, disabled, "initial")
    config["log-level"] = "silent"
    config["authentication"] = [AUTH_USER + ":" + AUTH_PASS, SOCKS4_USER + ":"]
    config["proxies"] = [{"name": name, "type": "socks5", "server": "127.0.0.1", "port": port}
                         for name, port in [("HIT", hit), ("MISS", miss)]]
    config["proxy-groups"] = [
        {"name": "sniff-initial", "type": "select", "proxies": ["DIRECT"]},
        {"name": "hit-group", "type": "select", "proxies": ["HIT"]},
        {"name": "miss-group", "type": "select", "proxies": ["MISS"]},
    ]
    config["rules"] = [f"DST-PORT,{health},DIRECT", f"DOMAIN,{SNI},hit-group", "MATCH,miss-group"]
    return config


def changed(current, options, stage):
    updated = copy.deepcopy(current)
    if options is None:
        updated.pop("sniffer", None)
    else:
        updated["sniffer"] = copy.deepcopy(options)
    updated["proxy-groups"][0]["name"] = "sniff-" + stage
    return updated


def http_payload(host):
    require(isinstance(host, str) and 0 < len(host.encode("ascii")) <= 253
            and not any(ord(char) < 33 or ord(char) == 127 for char in host),
            "invalid synthetic HTTP Host")
    body = b"synthetic-sniff-body\x00\xff"
    return (f"POST /synthetic HTTP/1.1\r\nHost: {host}:80\r\n"
            f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n").encode() + body


def tls_payload(host):
    outgoing = ssl.MemoryBIO()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_side=False, server_hostname=host)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    wire = outgoing.read()
    require(6 <= len(wire) <= MAX_PREREAD and wire[0] == 22 and wire[5] == 1,
            "MemoryBIO did not produce one bounded ClientHello")
    return wire


def parts(wire, fragmented=False):
    require(isinstance(wire, bytes) and 0 < len(wire) <= MAX_PREREAD, "sniff payload exceeds fixed bound")
    if not fragmented or len(wire) < 18:
        return (wire,)
    return (wire[:1], wire[1:5], wire[5:17], wire[17:])


def send_frontend(stream, protocol, host, port, chunks):
    require(len(chunks) <= 4 and sum(map(len, chunks)) <= MAX_PREREAD,
            "functional write count or byte budget exceeded")
    first = chunks[0] if chunks else b""
    if protocol == "socks5":
        stream.sendall(b"\x05\x01\x02")
        require(exact(stream, 2) == b"\x05\x02", "SOCKS5 did not require configured authentication")
        user, password = AUTH_USER.encode(), AUTH_PASS.encode()
        stream.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
        require(exact(stream, 2) == b"\x01\x00", "SOCKS5 authentication failed")
        request = b"\x05\x01\x00" + socks_address(host, port)
    elif protocol == "socks4":
        address = ipaddress.IPv4Address(host).packed
        request = b"\x04\x01" + struct.pack("!H", port) + address + SOCKS4_USER.encode() + b"\0"
    else:
        require(protocol == "http", "unknown synthetic inbound protocol")
        auth = base64.b64encode((AUTH_USER + ":" + AUTH_PASS).encode()).decode()
        request = (f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                   f"Proxy-Authorization: Basic {auth}\r\n\r\n").encode()
    stream.sendall(request + first)
    for chunk in chunks[1:]:
        # Deliberate bounded input fragmentation, never a functional retry.
        time.sleep(FRAGMENT_GAP)
        stream.sendall(chunk)


def frontend_reply(stream, protocol):
    if protocol == "socks5":
        return bool(socks5_reply(stream)["accepted"])
    if protocol == "socks4":
        reply = exact(stream, 8)
        require(reply[0] == 0, "invalid SOCKS4 reply")
        return reply[1] == 90
    return http_head(stream)[0] == 200


class SocksSink:
    """Caller-driven bounded SOCKS peer; no DNS, target dial, or worker thread."""
    def __enter__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(IO_TIMEOUT)
        self.port = self.listener.getsockname()[1]
        return self

    def __exit__(self, *_):
        self.listener.close()


def selected_sink(hit, miss, expected):
    readable, _, _ = select.select([hit.listener, miss.listener], [], [], IO_TIMEOUT)
    expected_sink = hit if expected == "HIT" else miss
    require(readable == [expected_sink.listener], "sniff DOMAIN rule selected the wrong actual outbound")
    return expected_sink


def accept_target(sink):
    stream, peer = sink.listener.accept()
    try:
        stream.settimeout(IO_TIMEOUT)
        require(peer[0] == "127.0.0.1", "SOCKS sink peer escaped loopback")
        version, count = exact(stream, 2)
        require(version == 5 and 0 < count <= 16 and 0 in exact(stream, count),
                "invalid outbound SOCKS negotiation")
        stream.sendall(b"\x05\x00")
        version, command, reserved, family = exact(stream, 4)
        require((version, command, reserved) == (5, 1, 0), "outbound was not SOCKS CONNECT")
        target = read_address(stream, family)
        stream.sendall(b"\x05\x00\x00" + socks_address("127.0.0.1", sink.port))
        return target, stream
    except BaseException:
        stream.close()
        raise


class Tunnel:
    def __init__(self, client, upstream):
        self.client, self.upstream = client, upstream

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.client.close()
        self.upstream.close()

    def replay(self, payload):
        require(exact(self.upstream, len(payload)) == payload, "sniff pre-read bytes were changed, lost or duplicated")
        self.upstream.sendall(REPLAY)
        require(exact(self.client, len(REPLAY)) == REPLAY, "sniff tunnel reply was lost")

    def transfer(self, payload):
        self.client.sendall(payload)
        require(exact(self.upstream, len(payload)) == payload, "old sniff tunnel changed after reload")
        self.upstream.sendall(payload)
        require(exact(self.client, len(payload)) == payload, "old sniff tunnel reply changed after reload")

    def finish(self):
        self.client.shutdown(socket.SHUT_WR)
        require(self.upstream.recv(1) == b"", "sniff replay duplicated bytes or lost write EOF")
        self.upstream.sendall(TAIL)
        self.upstream.shutdown(socket.SHUT_WR)
        require(remaining(self.client) == TAIL, "sniff half-close tail was lost or changed")


def metadata(candidate, stream):
    source = str(stream.getsockname()[1])
    deadline = time.monotonic() + IO_TIMEOUT
    while time.monotonic() < deadline:
        candidate.assert_alive()
        response = http.request(candidate.api, "GET", "/connections")
        require(response.status == 200, "sniff metadata unavailable")
        entries = response.json().get("connections") or []
        require(isinstance(entries, list) and len(entries) <= 16, "sniff metadata fixture bound exceeded")
        found = [row for row in entries if row.get("metadata", {}).get("sourcePort") == source]
        if found:
            require(len(found) == 1, "ambiguous sniff tracker source")
            return found[0]
        time.sleep(.01)
    raise AssertionError("sniff tracker observation exceeded its bound")


def assert_metadata(entry, protocol, route, sniff_host, host, destination_ip):
    value = entry.get("metadata", {})
    expected = {"sniffHost": sniff_host, "host": host, "destinationIP": destination_ip,
                "inboundUser": SOCKS4_USER if protocol == "socks4" else AUTH_USER}
    require(all(value.get(key) == target for key, target in expected.items()),
            "Rust sniff/dial/auth metadata differs from the exercised policy")
    chains = entry.get("chains", [])
    require(route in chains and route.lower() + "-group" in chains, "Rust sniff route chain lost group/leaf identity")


def observe_metadata(candidate, stream, protocol, route, sniff_host, host, destination_ip):
    entry = metadata(candidate, stream)
    if candidate.name == "rust":
        assert_metadata(entry, protocol, route, sniff_host, host, destination_ip)
    else:
        value = entry.get("metadata", {})
        emit("OBSERVATION", engine="go", case="sniff-metadata-fields", counted_as_strict_pass=False,
             metadata_go_equivalence=False,
             matches={key: value.get(key) == expected for key, expected in {
                 "sniffHost": sniff_host, "host": host, "destinationIP": destination_ip,
                 "inboundUser": SOCKS4_USER if protocol == "socks4" else AUTH_USER}.items()})


def open_case(candidate, current, hit, miss, *, protocol="socks5", host=IP, port=80,
              wire=None, fragmented=False, route="HIT", dial_host=SNI, sniff_host=SNI,
              inspect_metadata=True):
    wire = http_payload(SNI) if wire is None else wire
    stream, upstream = socket.create_connection(("127.0.0.1", candidate.tunnel_port), timeout=IO_TIMEOUT), None
    try:
        stream.settimeout(IO_TIMEOUT)
        stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        send_frontend(stream, protocol, host, port, parts(wire, fragmented))
        target, upstream = accept_target(selected_sink(hit, miss, route))
        require(target == (dial_host, port), "actual outbound SOCKS destination was not the requested domain/IP")
        require(frontend_reply(stream, protocol), "authenticated frontend rejected sniff tunnel")
        tunnel = Tunnel(stream, upstream)
        tunnel.replay(wire)
        if inspect_metadata:
            logical_host = dial_host if not _is_ip(dial_host) else ""
            destination_ip = dial_host if _is_ip(dial_host) else ""
            observe_metadata(candidate, stream, protocol, route, sniff_host, logical_host, destination_ip)
        return tunnel
    except BaseException:
        stream.close()
        if upstream is not None:
            upstream.close()
        raise


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@contextmanager
def fixture(engine, binary, directory, *, options=None, fake=False):
    candidate = None
    try:
        with ExitStack() as stack:
            health = stack.enter_context(EchoEndpoint())
            disabled = stack.enter_context(socket.socket())
            disabled.bind(("127.0.0.1", 0))
            hit, miss = stack.enter_context(SocksSink()), stack.enter_context(SocksSink())
            current = configuration(free_port(), free_port(), health.port, disabled.getsockname()[1], hit.port, miss.port)
            if options is not None:
                current = changed(current, options, "initial-enabled")
            if fake:
                current["dns"] = {"enable": True, "listen": f"127.0.0.1:{free_port()}",
                                  "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
                                  "use-hosts": False, "use-system-hosts": False,
                                  "nameserver": [f"127.0.0.1:{disabled.getsockname()[1]}"]}
            candidate = http.HttpCandidate(engine, binary, current, directory, health.port, disabled.getsockname()[1])
            stack.enter_context(candidate)
            candidate.tunnel_port = current["mixed-port"]
            http.ready(candidate, current)
            yield candidate, current, hit, miss
    except (AssertionError, OSError, ValueError, clientlib.HTTPException, subprocess.SubprocessError, RuntimeError):
        if candidate is not None and getattr(candidate, "output", None) is not None:
            text = candidate.logs()
            for secret in (AUTH_PASS, AUTH_USER, SOCKS4_USER):
                text = text.replace(secret, "[synthetic-credential]")
            emit("DIAGNOSTIC", engine=engine, log_tail=http.redact(text)[-4096:])
        raise


def apply(candidate, current, options, stage, *, signal=False):
    updated = changed(current, options, stage)
    if signal:
        candidate.hup(updated)
    else:
        http.put(candidate, payload=updated)
    http.ready(candidate, updated)
    return updated


def wire_matrix(engine, binary, directory):
    with fixture(engine, binary, directory, options=sniffer()) as (candidate, current, hit, miss):
        for protocol in ("socks4", "socks5", "http"):
            for kind, wire, port, fragmented in [
                ("http", http_payload(SNI), 80, False),
                ("tls", tls_payload(SNI), 443, True),
            ]:
                with open_case(candidate, current, hit, miss, protocol=protocol, port=port,
                               wire=wire, fragmented=fragmented) as tunnel:
                    tunnel.finish()
                emit("WIRE_EVIDENCE", engine=engine, inbound=protocol, sniff=kind,
                     submitted_writes=4 if fragmented else 1, gap_seconds=FRAGMENT_GAP if fragmented else 0,
                     exact_payload_replay=True, half_close_tail=True, authenticated=True)


def overrides(engine, binary, directory):
    with fixture(engine, binary, directory, options=sniffer(override=False)) as (candidate, current, hit, miss):
        for ordinal, (top, per_http, per_tls, kind, expected) in enumerate([
            (False, None, None, "HTTP", IP), (True, False, None, "HTTP", IP),
            (False, True, None, "HTTP", SNI), (True, True, False, "TLS", IP),
        ]):
            options = sniffer(override=top)
            for protocol, value in [("HTTP", per_http), ("TLS", per_tls)]:
                if value is not None:
                    options["sniff"][protocol]["override-destination"] = value
            current = apply(candidate, current, options, "override-" + str(ordinal))
            with open_case(candidate, current, hit, miss, port=80 if kind == "HTTP" else 443,
                           wire=http_payload(SNI) if kind == "HTTP" else tls_payload(SNI),
                           dial_host=expected) as tunnel:
                tunnel.finish()


def filters(engine, binary, directory):
    with fixture(engine, binary, directory) as (candidate, current, hit, miss):
        cases = [("default-disabled", None), ("empty-protocol-map", {"enable": True, "parse-pure-ip": True, "sniff": {}})]
        for key, value in [("parse-pure-ip", False), ("skip-domain", [SNI]),
                           ("skip-src-address", ["127.0.0.1/32"]),
                           ("skip-dst-address", ["198.51.100.0/24"])]:
            options = sniffer()
            options[key] = value
            cases.append((key, options))
        wrong_port = sniffer()
        wrong_port["sniff"]["HTTP"]["ports"] = [81]
        cases.append(("port-mismatch", wrong_port))
        for label, options in cases:
            current = apply(candidate, current, options, label)
            with open_case(candidate, current, hit, miss, route="MISS", dial_host=IP, sniff_host="") as tunnel:
                tunnel.finish()
        legacy = {"enable": True, "parse-pure-ip": True, "override-destination": True,
                  "sniffing": ["HTTP"], "port-whitelist": ["80"]}
        current = apply(candidate, current, legacy, "legacy-global-port")
        with open_case(candidate, current, hit, miss) as tunnel:
            tunnel.finish()


def explicit_domains(engine, binary, directory):
    with fixture(engine, binary, directory, options=sniffer()) as (candidate, current, hit, miss):
        with open_case(candidate, current, hit, miss, host=ORIGINAL, route="MISS", dial_host=ORIGINAL,
                       sniff_host="") as tunnel:
            tunnel.finish()
        options = sniffer()
        options["force-domain"] = [ORIGINAL]
        current = apply(candidate, current, options, "force-explicit-domain")
        with open_case(candidate, current, hit, miss, host=ORIGINAL) as tunnel:
            tunnel.finish()


def deadline_fallback(engine, binary, directory):
    with fixture(engine, binary, directory, options=sniffer()) as (candidate, current, hit, miss):
        for prefix in (b"", b"\x16\x03\x01\x04\x00"):
            stream, upstream = socket.create_connection(("127.0.0.1", candidate.tunnel_port), timeout=IO_TIMEOUT), None
            try:
                stream.settimeout(IO_TIMEOUT)
                start = time.monotonic()
                send_frontend(stream, "socks5", IP, 443, [prefix] if prefix else [])
                target, upstream = accept_target(selected_sink(hit, miss, "MISS"))
                elapsed = time.monotonic() - start
                require(target == (IP, 443), "sniff timeout did not preserve original IP destination")
                require(.8 <= elapsed < IO_TIMEOUT, "one-second sniff fallback timing is outside its finite observation bound")
                require(frontend_reply(stream, "socks5"), "fallback rejected the authenticated frontend")
                with Tunnel(stream, upstream) as tunnel:
                    if prefix:
                        tunnel.replay(prefix)
                    else:
                        banner = b"synthetic-server-first-banner"
                        upstream.sendall(banner)
                        require(exact(stream, len(banner)) == banner, "server-first banner was lost")
                    tunnel.transfer(b"functional:after-one-second-sniff-fallback")
                    tunnel.finish()
                emit("DEADLINE_EVIDENCE", engine=engine, initial_bytes=len(prefix), elapsed_seconds=elapsed,
                     finite_timing_lower_bound=.8, upper_bound=IO_TIMEOUT, functional_request_retries=0)
            finally:
                stream.close()
                if upstream is not None:
                    upstream.close()


def require_marker(candidate, current):
    response = http.request(candidate.api, "GET", "/proxies")
    marker = current["proxy-groups"][0]["name"]
    require(response.status == 200 and marker in response.json().get("proxies", {}),
            "failed sniff reload did not retain the enabled current marker")


def reload_lifecycle(engine, binary, directory):
    with fixture(engine, binary, directory) as (candidate, current, hit, miss), ExitStack() as held:
        old = held.enter_context(open_case(candidate, current, hit, miss, route="MISS", dial_host=IP, sniff_host=""))
        current = apply(candidate, current, sniffer(), "put-enabled")
        new = held.enter_context(open_case(candidate, current, hit, miss))
        old.transfer(b"functional:old-disabled-tunnel-after-put")
        current = apply(candidate, current, None, "hup-disabled", signal=True)
        with open_case(candidate, current, hit, miss, route="MISS", dial_host=IP, sniff_host="") as fresh:
            fresh.finish()
        new.transfer(b"functional:old-enabled-tunnel-after-hup")
        # Fail while enabled, so a fallback to startup's disabled policy cannot
        # pass either the retained marker or actual fresh outbound target oracle.
        current = apply(candidate, current, sniffer(), "enabled-before-rejection")
        http.put(candidate, payload="sniffer: [unterminated", expected=400)
        require_marker(candidate, current)
        with open_case(candidate, current, hit, miss) as fresh:
            fresh.finish()
        old.finish()
        new.finish()


def blocked_fake(candidate, hit, miss, wire):
    with socket.create_connection(("127.0.0.1", candidate.tunnel_port), timeout=IO_TIMEOUT) as stream:
        stream.settimeout(IO_TIMEOUT)
        send_frontend(stream, "socks5", "198.18.255.250", 80, parts(wire))
        require(frontend_reply(stream, "socks5"), "fake policy fixture did not pass frontend authentication/handshake")
        require(remaining(stream, allow_reset=True) == b"", "unrecoverable fake IP returned payload")
        readable, _, _ = select.select([hit.listener, miss.listener], [], [], NEGATIVE_WINDOW)
        require(not readable, "unrecoverable fake IP escaped to an outbound")


def fake_policy(binary, directory):
    with fixture("rust", binary, directory, options=sniffer(), fake=True) as (candidate, current, hit, miss):
        with open_case(candidate, current, hit, miss, host="198.18.255.250") as tunnel:
            tunnel.finish()
        current = apply(candidate, current, sniffer(override=False), "fake-no-dial-override")
        blocked_fake(candidate, hit, miss, http_payload(SNI))
        current = apply(candidate, current, sniffer(), "fake-invalid-host")
        blocked_fake(candidate, hit, miss, b"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n")
        dns_port = int(current["dns"]["listen"].rsplit(":", 1)[1])
        answer = dns_query(dns_port, ORIGINAL, 1)
        require(answer["rcode"] == 0 and len(answer["answers"]) == 1, "synthetic known fake mapping was not created")
        address = answer["answers"][0]["data"]
        require(ipaddress.ip_address(address) in ipaddress.ip_network("198.18.0.0/16"), "known fake address escaped private fixture range")
        with open_case(candidate, current, hit, miss, host=address, route="MISS", dial_host=ORIGINAL,
                       sniff_host="", inspect_metadata=False) as tunnel:
            tunnel.finish()
        emit("POLICY_EVIDENCE", engine="rust", case="unknown-fake-recovery-and-known-mapping",
             go_equivalence=False, negative_origin_observation_seconds=NEGATIVE_WINDOW,
             known_fake_metadata_claim=False)


def summary(strict, policy, engines):
    expected = COMMON_GROUPS * len(engines)
    failed = strict.failed + int(strict.passed + strict.failed != expected)
    return {"common_groups_per_engine": COMMON_GROUPS, "engines": engines,
            "strict_passed": strict.passed, "strict_failed": failed,
            "rust_policy_passed": policy.passed, "rust_policy_failed": policy.failed,
            "functional_request_retries": 0, "metadata_go_equivalence": False,
            "http2_supported": False, "quic_supported": False,
            "tls_scope": "MemoryBIO ClientHello raw replay; no external TLS handshake"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    if args.go_only:
        require(args.go_binary is not None and args.rust_binary is None, "--go-only requires only --go-binary")
    else:
        require(args.rust_binary is not None, "--rust-binary is required outside --go-only")
    binaries = {name: binary for name, binary in [("go", args.go_binary), ("rust", args.rust_binary)] if binary is not None}
    strict, policy = Checks(), Checks()
    emit("SCOPE", engines=list(binaries), common_groups_per_engine=COMMON_GROUPS,
         functional_request_retries=0, metadata_go_equivalence=False,
         http2_supported=False, quic_supported=False, endpoints="loopback fixtures only",
         fragmented_write_gap_seconds=FRAGMENT_GAP, explicit_tls_handshake=False)
    with tempfile.TemporaryDirectory(prefix="mihomo-sniff-interop-") as temporary:
        root = Path(temporary)
        for engine, binary in binaries.items():
            for name, action in [("wire-replay-auth", wire_matrix), ("override-dial-identity", overrides),
                                 ("ports-and-skip-policy", filters), ("explicit-domain-force", explicit_domains),
                                 ("initial-and-partial-deadline-fallback", deadline_fallback),
                                 ("put-hup-and-failed-payload", reload_lifecycle)]:
                try:
                    strict.case(engine + "/" + name,
                                lambda action=action, name=name: action(engine, binary, root / engine / name))
                except (clientlib.HTTPException, RuntimeError) as error:
                    strict.failed += 1
                    emit("FAIL", case=engine + "/" + name, error=type(error).__name__)
        if args.rust_binary is not None:
            policy.case("rust/unknown-and-known-fake-ip-policy", lambda: fake_policy(args.rust_binary, root / "rust-fake"))
    result = summary(strict, policy, list(binaries))
    emit("SUMMARY", **result)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return int(bool(result["strict_failed"] or result["rust_policy_failed"]))


if __name__ == "__main__":
    sys.exit(main())
