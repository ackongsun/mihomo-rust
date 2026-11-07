#!/usr/bin/env python3
"""VMess AEAD outbound acceptance against the fixed Go native inbound.

All users, certificates, endpoints and configs are ephemeral synthetic fixtures.
The backend is always Go: this does not test a Rust VMess inbound. --go-only
validates the fixtures before running the Rust outbound. TLS uses Go's native
TLS listener, so multiple UDP target tunnels can remain open concurrently.
Common interoperability, Rust safety policy and Go observations are separate.
No build, download, production configuration or external connection is used.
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
import time
import uuid

import http_interop as http
import udp_interop as udp
from go_loopback import GoLoopbackBridge
from ss_interop import PayloadOrigin, safe_configuration, tcp_exchange, udp_policy_probe, rust_udp_policy, wait_for_ss_listener
from tcp_interop import Candidate, Checks, binary_path, connect, emit, free_port, request_tunnel, require
from tls_interop import Certificates, SERVER_NAME

CIPHERS = ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero")


def backend_configuration(ready: int, endpoint: int, user: str, mapped: str, geo: int, certificates: Certificates | None) -> str:
    listener: dict[str, object] = {
        "name": "vmess-loopback-fixture", "type": "vmess", "listen": "127.0.0.1",
        "port": str(endpoint), "users": [
            {"username": "fixture-canonical", "uuid": user, "alterId": 0},
            {"username": "fixture-mapped", "uuid": mapped, "alterId": 0},
        ],
    }
    if certificates is not None:
        # Go refuses certificate paths outside its synthetic -d directory.
        # Its loader accepts inline PEM; these are newly generated fixture
        # keys and are never printed or installed into system trust.
        listener.update(certificate=certificates.certificate.read_text(encoding="ascii"),
                        **{"private-key": certificates.key.read_text(encoding="ascii")})
    return safe_configuration(ready, geo) + "listeners: " + json.dumps([listener]) + "\n"


def frontend_configuration(port: int, endpoint: int, user: str, cipher: str, padding: bool, geo: int, *, tls: bool, extra: dict[str, object] | None = None, recovery: bool = False) -> str:
    node: dict[str, object] = {
        "name": "vmess-upstream", "type": "vmess", "server": "127.0.0.1", "port": endpoint,
        "uuid": user, "alterId": 0, "cipher": cipher, "udp": True,
        "network": "tcp", "global-padding": padding,
    }
    if tls:
        node.update(tls=True, servername=SERVER_NAME, **{"skip-cert-verify": True})
    node.update(extra or {})
    rules = ("DOMAIN,localhost,DIRECT", "MATCH,choice") if recovery else ("MATCH,choice",)
    return (safe_configuration(port, geo, rules=rules)
            + "proxies: " + json.dumps([node]) + "\n"
            + "proxy-groups: " + json.dumps([{"name": "choice", "type": "select", "proxies": ["vmess-upstream", "DIRECT"]}]) + "\n")


def wrong_tcp_user(port: int, origin: PayloadOrigin) -> dict[str, object]:
    before = origin.count()
    payload = b"wrong-vmess-user-must-not-reach-origin"
    with connect(port) as stream:
        reply = request_tunnel(stream, "socks5", "127.0.0.1", origin.port,
                               struct.pack("!I", len(payload)) + payload, half_close=False)
        stream.settimeout(0.3)
        closed = not bool(reply["accepted"])
        if not closed:
            try:
                data = stream.recv(1)
                require(data == b"", "failed VMess authentication returned application bytes")
                closed = True
            except ConnectionResetError:
                closed = True
            except socket.timeout:
                pass
    require(origin.count() == before, "failed VMess user authentication fell through to DIRECT")
    return {"closed_within_300ms": closed, "origin_reached": False}


def wrong_udp_user(port: int, echo: udp.EchoEndpoint) -> None:
    with udp.Association(port) as association:
        before = echo.count()
        association.send(udp.datagram("127.0.0.1", echo.port, b"wrong-vmess-udp-user"))
        require(association.receive(silence=True) is None, "wrong VMess user returned UDP data")
        require(echo.count() == before, "wrong VMess user sent a UDP packet through DIRECT")


def empty_none_udp(port: int, echo: udp.EchoEndpoint) -> dict[str, object]:
    with udp.Association(port) as association:
        before = echo.count()
        association.send(udp.datagram("127.0.0.1", echo.port, b""))
        response = association.receive(silence=True)
        require(response is None, "none/zero empty VMess datagram unexpectedly returned payload")
        require(echo.count() == before, "none/zero empty VMess datagram unexpectedly reached the origin")
        return {"empty_datagram_supported": False, "wire_reason": "plain zero-length chunk denotes EOF"}


def empty_aead_probe(port: int, echo: udp.EchoEndpoint, *, wait_for_origin: bool = False) -> dict[str, object]:
    """Strictly verify recovery; measure empty delivery in each direction.

    sing-vmess 0.2.5 accepts Rust's authenticated empty datagram, but Go's
    serverPacketConn.WriteTo uses sing 0.5.7 ChunkWriter.Write, which does not
    write an empty slice. The same writer also drops Go's empty outbound packet.
    Receiving no echo therefore does not mean Rust failed to send the datagram.
    """
    with udp.Association(port) as association:
        before = echo.count()
        association.send(udp.datagram("127.0.0.1", echo.port, b""))
        response = association.receive(silence=True)
        require(response is None or response == ("127.0.0.1", echo.port, b""), "empty AEAD datagram returned incorrect bytes or target")
        if wait_for_origin:
            deadline = time.monotonic() + udp.UDP_TIMEOUT
            while echo.count() == before and time.monotonic() < deadline:
                time.sleep(0.01)
        origin_delta = echo.count() - before
        association.exchange(echo, b"valid-after-empty")
        return {"empty_delivered": response is not None, "empty_reached_origin": origin_delta > 0,
                "empty_origin_datagrams": origin_delta,
                "later_nonempty_packet_delivered": True}


def two_targets(port: int, first: udp.EchoEndpoint, second: udp.EchoEndpoint, *, same_association: bool = False, strict_both: bool = True) -> dict[str, object]:
    """Send both requests before receiving; replies must retain target identity."""
    with contextlib.ExitStack() as fixtures:
        one = fixtures.enter_context(udp.Association(port))
        two = one if same_association else fixtures.enter_context(udp.Association(port))
        messages = [(one, first, b"first-target-one"), (two, second, b"second-target-two")]
        for association, endpoint, payload in messages:
            association.send(udp.datagram("127.0.0.1", endpoint.port, payload))
        received: set[tuple[int, bytes]] = set()
        crossed = 0
        expected = {(first.port, messages[0][2]), (second.port, messages[1][2])}
        for association, _, _ in messages:
            response = association.receive(silence=not strict_both)
            if response is None:
                continue
            host, target, payload = response
            valid = host == "127.0.0.1" and (target, payload) in expected
            if strict_both:
                require(valid, "VMess UDP response crossed a target or changed its bytes")
                require((target, payload) not in received, "VMess UDP returned a duplicate response")
            elif not valid:
                crossed += 1
            received.add((target, payload))
        if strict_both:
            require(received == expected, "VMess omitted one concurrently active UDP target")
        return {"two_targets_delivered": received == expected, "first_delivered": (first.port, messages[0][2]) in received,
                "second_delivered": (second.port, messages[1][2]) in received, "crossed_target_replies": crossed}


def observation(checks: Checks, case: str, values: dict[str, object]) -> None:
    checks.observations += 1
    differs = "rust" in values and "go" in values and values["rust"] != values["go"]
    checks.differences += int(differs)
    emit("OBSERVATION", case=case, values=values, different=differs, counted_as_strict_pass=False)


def common_cases(checks: Checks, policies: Checks, label: str, name: str, port: int, cipher: str,
                 origin: PayloadOrigin, banner: PayloadOrigin, half: PayloadOrigin,
                 web: http.RawOrigin, echo: udp.EchoEndpoint, second: udp.EchoEndpoint) -> None:
    checks.case(f"{label}/tcp-ipv4-early", lambda: tcp_exchange(port, origin))
    checks.case(f"{label}/tcp-localhost", lambda: tcp_exchange(port, origin, host="localhost"))
    checks.case(f"{label}/tcp-fragmented-first-payload-over-64k", lambda: tcp_exchange(port, origin, large=True))
    checks.case(f"{label}/tcp-server-first-banner", lambda: tcp_exchange(port, banner))
    checks.case(f"{label}/tcp-write-half-close", lambda: tcp_exchange(port, half))
    checks.case(f"{label}/http-streaming-content-length", lambda: http.upload(port, web, chunked=False))
    checks.case(f"{label}/http-chunked-upload-trailers", lambda: http.upload(port, web, chunked=True))
    checks.case(f"{label}/http-response-trailers", lambda: http.chunked_response(port, web))
    for suffix, host, payload in [("ipv4", "127.0.0.1", b"vmess-udp\x00\xff"),
                                  ("domain", "localhost", b"vmess-domain"),
                                  ("8192", "127.0.0.1", bytes(index % 251 for index in range(8192)))]:
        checks.case(f"{label}/udp-{suffix}", lambda h=host, p=payload: udp.ordinary_exchange(port, echo, False, h, p))
    checks.case(f"{label}/udp-two-simultaneous-target-tunnels", lambda: two_targets(port, echo, second))
    if cipher in ("none", "zero"):
        if name == "rust":
            policies.case(f"rust-policy/{label}/udp-empty-unsupported-not-success", lambda: empty_none_udp(port, echo))
        else:
            result = empty_none_udp(port, echo)
            observation(checks, f"{label}/udp-empty-unsupported", {name: result})
    else:
        result = checks.case(f"{label}/udp-valid-after-empty", lambda: empty_aead_probe(port, echo, wait_for_origin=name == "rust"))
        if result is not None:
            if name == "rust":
                # Keep the actual Rust send guarantee strict. The Go response
                # limitation is only an observation, not a successful echo.
                policies.case(f"rust-policy/{label}/udp-empty-reaches-go-origin", lambda: require(result["empty_origin_datagrams"] == 1, "Rust authenticated empty VMess datagram did not reach the Go origin exactly once"))
            observation(checks, f"{label}/udp-empty-full-pipeline-behavior", {name: result})


def run_suite(checks: Checks, policies: Checks, binaries: dict[str, Path], go: Path, geo: int) -> None:
    with contextlib.ExitStack() as fixtures:
        certificates = fixtures.enter_context(Certificates())
        origin = fixtures.enter_context(PayloadOrigin())
        banner = fixtures.enter_context(PayloadOrigin(banner=True))
        half = fixtures.enter_context(PayloadOrigin(half_close=True))
        web = fixtures.enter_context(http.RawOrigin("vmess-origin"))
        echo = fixtures.enter_context(udp.EchoEndpoint())
        second = fixtures.enter_context(udp.EchoEndpoint())
        user, mapped = str(uuid.uuid4()), "synthetic-mapped-user-" + secrets.token_hex(12)
        for tls in (False, True):
            ready, endpoint = free_port(), free_port()
            while endpoint == ready:
                endpoint = free_port()
            backend = backend_configuration(ready, endpoint, user, mapped, geo, certificates if tls else None)
            with Candidate("go-vmess-backend", go, ready, backend), GoLoopbackBridge(endpoint) as bridge:
                wait_for_ss_listener(endpoint)
                for cipher in CIPHERS:
                    for padding in (False, True):
                        for name, binary in binaries.items():
                            port = free_port()
                            label = f"vmess/{'tls' if tls else 'plain'}/{cipher}/padding-{str(padding).lower()}/{name}-outbound-to-go-inbound"
                            config = frontend_configuration(port, bridge.port, user, cipher, padding, geo, tls=tls)
                            with Candidate(name, binary, port, config):
                                common_cases(checks, policies, label, name, port, cipher, origin, banner, half, web, echo, second)

                timings: dict[str, object] = {}
                target_policies: dict[str, object] = {}
                recovery: dict[str, object] = {}
                for name, binary in binaries.items():
                    label = f"vmess/{'tls' if tls else 'plain'}/{name}"
                    port = free_port()
                    config = frontend_configuration(port, bridge.port, mapped, "aes-128-gcm", False, geo, tls=tls)
                    with Candidate(name, binary, port, config):
                        checks.case(f"{label}/uuid-v5-mapped-text-tcp", lambda: tcp_exchange(port, origin))
                        checks.case(f"{label}/uuid-v5-mapped-text-udp", lambda: udp.ordinary_exchange(port, echo, False, "127.0.0.1", b"mapped-udp"))
                        if name == "rust":
                            result = policies.case(f"rust-policy/{label}/same-association-two-targets", lambda: two_targets(port, echo, second, same_association=True))
                        else:
                            result = two_targets(port, echo, second, same_association=True, strict_both=False)
                        if result is not None:
                            target_policies[name] = result

                    wrong = frontend_configuration(port, bridge.port, str(uuid.uuid4()), "aes-128-gcm", False, geo, tls=tls, recovery=True)
                    with Candidate(name, binary, port, wrong):
                        result = checks.case(f"{label}/wrong-uuid-tcp-no-direct-fallback", lambda: wrong_tcp_user(port, origin))
                        if result is not None:
                            timings[name] = result
                        checks.case(f"{label}/wrong-uuid-udp-no-direct-fallback", lambda: wrong_udp_user(port, echo))
                        if name == "rust":
                            result = policies.case(f"rust-policy/{label}/per-packet-direct-recovery-after-failed-user", lambda: rust_udp_policy(port, echo))
                        else:
                            result = udp_policy_probe(port, echo)
                        if result is not None:
                            recovery[name] = result

                    if name == "rust":
                        for suffix, extra in [("legacy-alterId", {"alterId": 1}), ("unknown-option", {"fixture-unknown-option": True})]:
                            config = frontend_configuration(port, bridge.port, user, "aes-128-gcm", False, geo, tls=tls, extra=extra, recovery=True)
                            with Candidate(name, binary, port, config):
                                policies.case(f"rust-policy/{label}/{suffix}/tcp-isolation", lambda: wrong_tcp_user(port, origin))
                                policies.case(f"rust-policy/{label}/{suffix}/udp-fail-closed-and-recovery", lambda: rust_udp_policy(port, echo))
                observation(checks, f"vmess/{'tls' if tls else 'plain'}/wrong-user-close-timing", timings)
                observation(checks, f"vmess/{'tls' if tls else 'plain'}/single-target-NAT-policy", target_policies)
                observation(checks, f"vmess/{'tls' if tls else 'plain'}/per-packet-recovery-policy", recovery)


def main() -> int:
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
    emit("SCOPE", backend="fixed Go native VMess inbound", loopback_tcp_source_reserved=True, rust_vmess_inbound_tested=False,
         go_only=args.go_only, ciphers=CIPHERS, transports=["tcp", "tls"], websocket_tested=False,
         authenticated_length_tested=False, common_checks="strict wire behavior", rust_policy_checks="separate fail-closed/target/recovery behavior")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as disabled_geo:
            disabled_geo.bind(("127.0.0.1", 0))
            run_suite(checks, policies, binaries, args.go_binary, disabled_geo.getsockname()[1])
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="vmess-fixture-or-candidate-lifecycle", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed,
         rust_policy_passed=policies.passed, rust_policy_failed=policies.failed,
         observations=checks.observations, observed_differences=checks.differences,
         go_only=args.go_only)
    return int(bool(checks.failed or policies.failed))


if __name__ == "__main__":
    sys.exit(main())
