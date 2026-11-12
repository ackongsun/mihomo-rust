#!/usr/bin/env python3
"""Synthetic loopback RULE-SET UDP acceptance against prebuilt Go and Rust.

Seven static cases cover domain, destination IP and RULE-SET src semantics.
HTTP provider updates exercise one existing SOCKS UDP association plus fresh
associations. Common assertions remain strict; old-flow caching in Go is an
observation, while Rust must apply each published generation to the next packet.
Each functional request is sent once. Rejection means no relay reply and no
origin receipt within a one-second window, with a separate positive echo
control. This is a bounded local UDP acceptance check, not proof about arbitrary
network delays. No build, download, subscription or external endpoint is used.
"""
from __future__ import annotations

import argparse
import http.client
import json
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

from controller_interop import expect_status
from dns_interop import Upstream
from rule_provider_interop import (
    RuleOrigin, Suite, api, read_source, session, view,
)
from tcp_interop import binary_path, emit, require
from udp_interop import Association, EchoEndpoint, datagram

REJECTION_WINDOW = 1.0
PLANNED_COMMON_CASES = 12
CONTROL_DOMAIN = "control.udp.provider.test"
UPDATE_DOMAIN = "updated.udp.provider.test"


def response(association, *, expected):
    if expected is True:
        return association.receive()
    # Association.receive retains its source filter. An unrelated old relay
    # packet must not shorten the rejection window; no data packet is resent.
    deadline = time.monotonic() + REJECTION_WINDOW
    for _ in range(16):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        readable, _, _ = select.select([association.socket], [], [], remaining)
        if not readable:
            return None
        received = association.receive(silence=True)
        if received is not None:
            return received
    raise AssertionError("UDP rejection observation source-filter budget exhausted")


def packet(association, echo, name, *, host="127.0.0.1", expected):
    marker = ("rule-provider-udp/" + name).encode("ascii")
    before = echo.count()
    association.send(datagram(host, echo.port, marker))
    received = response(association, expected=expected)
    delivered = received is not None
    if delivered:
        require(received == ("127.0.0.1", echo.port, marker),
                "UDP reply origin or payload differs")
    delta = echo.count() - before
    require(delta == int(delivered),
            "UDP origin received a rejected, duplicated or unreturned datagram")
    emit("DATAGRAM", case=name, sent=1, delivered=delivered, origin_received=delta)
    if expected is not None:
        require(delivered == expected, "UDP provider route differs")
    return {"delivered": delivered, "origin_received": delta}


def fresh_packet(candidate, echo, name, *, host="127.0.0.1", expected):
    with Association(candidate.tunnel_port) as association:
        return packet(association, echo, name, host=host, expected=expected)


def run_static(suite, engine, binary, root, dns, disabled, echo):
    scenarios = [
        ("domain", "domain", ["blocked.udp.provider.test"], "", [
            ("domain-match-no-dns", "blocked.udp.provider.test", False, False),
            ("domain-miss-direct-local-dns", "allowed.udp.provider.test", True, True),
        ]),
        ("ip-hit", "ipcidr", ["127.0.0.1/32"], "", [
            ("ip-literal-match", "127.0.0.1", False, False),
            ("ip-resolved-domain-match", "resolved.udp.provider.test", False, True),
        ]),
        ("ip-miss", "ipcidr", ["127.0.0.2/32"], "", [
            ("ip-literal-miss-direct", "127.0.0.1", True, False),
        ]),
        ("src-hit", "ipcidr", ["127.0.0.1/32"], ",src", [
            ("src-match-domain-no-dns", "source.udp.provider.test", False, False),
        ]),
        ("src-miss", "ipcidr", ["127.0.0.2/32"], ",src", [
            ("src-miss-literal-direct", "127.0.0.1", True, False),
        ]),
    ]
    for group, behavior, payload, modifier, cases in scenarios:
        providers = {"p": {"type": "inline", "behavior": behavior, "payload": payload}}
        rules = [f"DOMAIN,{CONTROL_DOMAIN},DIRECT", f"RULE-SET,p,REJECT{modifier}", "MATCH,DIRECT"]
        with session(engine, binary, root / group, dns, disabled, providers,
                     rules, {"p": 1}) as candidate:
            for name, host, allowed, resolved in cases:
                def check(name=name, host=host, allowed=allowed, resolved=resolved):
                    baseline = dns.count(host)
                    fresh_packet(candidate, echo, name, host=host, expected=allowed)
                    require(dns.count(host) - baseline == int(resolved),
                            "UDP provider DNS lookup count differs")
                    if not allowed:
                        # Fresh association prevents Go's old UDP-flow route
                        # cache from turning this into a per-packet policy test.
                        fresh_packet(candidate, echo, name + "/positive-control",
                                     host=CONTROL_DOMAIN, expected=True)
                suite.case(engine, name, check)


def publish(candidate, origin, directory, body, expected_requests):
    origin.set(200, body)
    expect_status(api(candidate, "PUT", "/providers/rules/p"), 204)
    require(view(candidate)["ruleCount"] == 1, "published provider count differs")
    require(read_source(directory / "cache.rules") == body,
            "provider update did not commit the supplied generation")
    require(origin.count() == expected_requests,
            "provider update was omitted or retried")


def run_updates(suite, engine, binary, root, dns, disabled, echo):
    initial = b"unmatched.udp.provider.test\n"
    changed = (UPDATE_DOMAIN + "\n").encode("ascii")
    directory = root / "updates"
    with RuleOrigin(initial) as origin:
        providers = {"p": {"type": "http", "behavior": "domain", "format": "text",
                           "path": "cache.rules", "interval": 0,
                           "url": f"http://127.0.0.1:{origin.port}/rules"}}
        with session(engine, binary, directory, dns, disabled, providers,
                     ["RULE-SET,p,REJECT", "MATCH,DIRECT"], {"p": 1}) as candidate:
            with Association(candidate.tunnel_port) as association:
                suite.case(engine, "update-initial-direct", lambda: packet(
                    association, echo, "update-initial-direct",
                    host=UPDATE_DOMAIN, expected=True))
                suite.case(engine, "update-block-published", lambda: publish(
                    candidate, origin, directory, changed, 2))
                blocked = packet(association, echo, "same-association-after-block",
                                 host=UPDATE_DOMAIN, expected=None)
                suite.observe(engine, "udp-same-association-after-block", blocked)
                if engine == "rust":
                    suite.policy.case("rust/udp-next-packet-uses-block-generation", lambda: require(
                        not blocked["delivered"], "old DIRECT flow bypassed the published provider"))
                suite.case(engine, "update-fresh-association-blocked", lambda: fresh_packet(
                    candidate, echo, "update-fresh-association-blocked",
                    host=UPDATE_DOMAIN, expected=False))
                suite.case(engine, "update-restore-published", lambda: publish(
                    candidate, origin, directory, initial, 3))
                restored = packet(association, echo, "same-association-after-restore",
                                  host=UPDATE_DOMAIN, expected=None)
                suite.observe(engine, "udp-same-association-after-restore", restored)
                if engine == "rust":
                    suite.policy.case("rust/udp-next-packet-uses-restored-generation", lambda: require(
                        restored["delivered"], "provider restore did not reopen the existing association"))
                suite.case(engine, "update-fresh-association-restored", lambda: fresh_packet(
                    candidate, echo, "update-fresh-association-restored",
                    host=UPDATE_DOMAIN, expected=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", "--rust-bin", required=True, type=binary_path)
    parser.add_argument("--go-binary", "--go-bin", required=True, type=binary_path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    suite, receipts = Suite(), {}
    emit("SCOPE", endpoints="synthetic loopback UDP/DNS/HTTP", real_nodes=False,
         subscriptions=False, request_retries=0, rejection_window_seconds=REJECTION_WINDOW)
    with tempfile.TemporaryDirectory(prefix="mihomo-rule-provider-udp-") as temporary:
        for engine, binary in [("go", args.go_binary), ("rust", args.rust_binary)]:
            try:
                with EchoEndpoint() as echo, Upstream() as dns, socket.socket() as disabled:
                    disabled.bind(("127.0.0.1", 0))
                    root = Path(temporary) / engine
                    run_static(suite, engine, binary, root, dns, disabled.getsockname()[1], echo)
                    static_receipts = echo.count()
                    run_updates(suite, engine, binary, root, dns, disabled.getsockname()[1], echo)
                    receipts[engine] = {"static": static_receipts,
                                        "updates": echo.count() - static_receipts}
            except (AssertionError, OSError, ValueError, KeyError,
                    http.client.HTTPException, subprocess.SubprocessError) as error:
                suite.strict.failed += 1
                emit("FAIL", case=engine + "/udp-fixture-or-candidate-lifecycle", error=str(error))
    for name, values in suite.observations.items():
        suite.strict.observe(name, values)
    common = set(suite.results.get("go", {})) & set(suite.results.get("rust", {}))
    paired = sum(all(suite.results[engine][name] for engine in ["go", "rust"]) for name in common)
    if paired != PLANNED_COMMON_CASES:
        suite.strict.failed += 1
        emit("FAIL", case="udp-common-case-completeness", expected=PLANNED_COMMON_CASES, passed=paired)
    summary = {"planned_common_cases": PLANNED_COMMON_CASES, "common_strict_cases": paired,
               "strict_passed": suite.strict.passed, "strict_failed": suite.strict.failed,
               "policy_passed": suite.policy.passed, "policy_failed": suite.policy.failed,
               "origin_datagrams": receipts, "observations": suite.observations,
               "results": suite.results, "rejection_window_seconds": REJECTION_WINDOW}
    emit("SUMMARY", **summary)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return int(bool(suite.strict.failed or suite.policy.failed))


if __name__ == "__main__":
    raise SystemExit(main())
