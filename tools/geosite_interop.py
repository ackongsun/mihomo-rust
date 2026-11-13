#!/usr/bin/env python3
"""Native GeoSite acceptance with supplied binaries and synthetic protobuf only.

No build, download, real config, subscription or production database is used.
Both engines receive identical raw GeoSite.dat bytes; standard Go's default
succinct loader is intentionally retained. All socket destinations are owned
loopback fixtures. Functional operations are sent once; only readiness polls.
Classical GeoSite providers, fake-ip-filter and DOMAIN-REGEX are out of scope.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager, suppress
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

import dns_policy_interop as policy
from dns_fallback_interop import OutputOwner, read_bounded_output
import geoip_interop as geoip
import udp_interop as udp
from controller_interop import ConnectProxy, HeadOrigin
from go_loopback import GoLoopbackBridge
from tcp_interop import (
    Candidate, EchoEndpoint, START_TIMEOUT, binary_path, connect, emit, free_port,
    remaining, request_tunnel, require,
)


# V2Ray GeoSite protobuf: list.entry=1; site.country_code=1/domain=2;
# domain.type=1/value=2/attribute=3; attr.key=1/bool=2/int=3.
# This encoder is test-only; it is deliberately independent of production prost.
def varint(value):
    require(0 <= value < 1 << 64, "synthetic protobuf integer out of range")
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def wire(field, value):
    if isinstance(value, int):
        return varint(field << 3) + varint(value)
    if isinstance(value, str):
        value = value.encode("utf-8")
    return varint(field << 3 | 2) + varint(len(value)) + value


def fixture_catalog():
    catalog = {
        "CN": [(3, "cn.synthetic.test", ())],  # Go InitGeoSite verifies CN.
        "FULL": [(3, "full.synthetic.test", ()), (3, "xn--fsqu00a.synthetic.test", ()),
                 (3, "例子.synthetic.test", ())],
        "DOMAIN": [(2, "domain.synthetic.test", ()), (2, "xn--fsqu00a.domain.test", ())],
        "PLAIN": [(0, "needle", ())],
        "REGEX": [(1, r"^re[0-9]+\.synthetic\.test$", ())],
        "DIGIT": [(1, r"^digit\d+\.synthetic\.test$", ())],
        "WORD": [(1, r"^word\w+\.synthetic\.test$", ())],
        "BOUNDARY": [(1, r"\bword\b", ())],
        "CLASS": [(1, r"^class[a-c]+\.synthetic\.test$", ())],
        "INLINE": [(1, r"(?i)^inline[A-Z]+\.synthetic\.test$", ())],
        "SPACE": [(1, r"^space\s+\.synthetic\.test$", ())],
        "ATTR": [(3, "both.attr.synthetic.test", (("flag", 2, 0), ("zero", 3, 0))),
                 (3, "flag.attr.synthetic.test", (("flag", 2, 1),)),
                 (3, "zero.attr.synthetic.test", (("zero", 3, 7),)),
                 (3, "none.attr.synthetic.test", ()),
                 (3, "bang.attr.synthetic.test", (("!flag", 2, 0),))],
        "FIRST": [(2, "precedence.synthetic.test", ())],
        "DNSMAIN": [(3, "main.policy.synthetic.test", ())],
        "DNSPROXY": [(3, "proxy.role.synthetic.test", ())],
        "DNSDIRECT": [(3, "direct.role.synthetic.test", ())],
        "POLICY": [(2, "order.synthetic.test", ())],
        "ORLEFT": [(3, "left.policy.synthetic.test", ())],
        "ORRIGHT": [(3, "right.policy.synthetic.test", ())],
        "EMPTY": [(3, "empty.policy.synthetic.test", ())],
        "FALLBACK": [(3, "fallback.synthetic.test", ())],
    }
    return catalog


def fixture_bytes():
    result = bytearray()
    for tag, entries in fixture_catalog().items():
        site = wire(1, tag)
        for kind, value, attributes in entries:
            domain = wire(1, kind) + wire(2, value)
            for key, field, attribute in attributes:
                domain += wire(3, wire(1, key) + wire(field, attribute))
            site += wire(2, domain)
        result.extend(wire(1, site))
    require(len(result) <= 65536, "synthetic GeoSite fixture exceeded its bound")
    return bytes(result)


def route_groups():
    """Expected semantics are explicit; no production matcher computes them."""
    return [
        ("FULL", "full", [("apex", "full.synthetic.test", True),
                            ("case", "FuLl.SYNTHETIC.test", True),
                            ("subdomain", "child.full.synthetic.test", False),
                            ("trailing-dot", "full.synthetic.test.", True),
                            ("leading-dot", ".full.synthetic.test", False),
                            ("idna", "xn--fsqu00a.synthetic.test", True),
                            ("miss", "absent.synthetic.test", False)]),
        ("DOMAIN", "domain", [("apex", "domain.synthetic.test", True),
                                ("subdomain", "a.b.domain.synthetic.test", True),
                                ("case", "A.DOMAIN.synthetic.test", True),
                                ("trailing-dot", "domain.synthetic.test.", True),
                                ("leading-dot", ".domain.synthetic.test", False),
                                ("label-boundary", "notdomain.synthetic.test", False),
                                ("idna", "a.xn--fsqu00a.domain.test", True)]),
        ("PLAIN", "plain", [("substring", "hasneedleinside.synthetic.test", True),
                              ("case", "NEEDLE.synthetic.test", False),
                              ("miss", "absent.synthetic.test", False)]),
        ("REGEX", "regex", [("class", "re17.synthetic.test", True),
                              ("case", "RE17.SYNTHETIC.TEST", False),
                              ("anchored-miss", "xre17.synthetic.test", False)]),
        ("DIGIT", "digit", [("ascii-digit", "digit7.synthetic.test", True),
                              ("non-digit", "digitx.synthetic.test", False)]),
        ("WORD", "word", [("ascii-word", "worda7.synthetic.test", True),
                            ("non-word", "word-x.synthetic.test", False)]),
        ("BOUNDARY", "boundary", [("word-boundary", "word.synthetic.test", True),
                                    ("inside-word", "sword.synthetic.test", False)]),
        ("CLASS", "class", [("range", "classabc.synthetic.test", True),
                              ("outside-range", "classz.synthetic.test", False)]),
        ("INLINE", "inline", [("inline-case", "inlineABC.synthetic.test", True),
                                ("miss", "inline17.synthetic.test", False)]),
        ("SPACE", "space", [("ascii-no-space", "space7.synthetic.test", False)]),
        ("ATTR@flag@zero", "attribute-and", [("false-bool-zero-int", "both.attr.synthetic.test", True),
                                               ("missing-zero", "flag.attr.synthetic.test", False),
                                               ("missing-flag", "zero.attr.synthetic.test", False)]),
        # Go treats ! in an attribute as part of its literal key. Only the
        # leading selector ! negates the completed filtered domain matcher.
        ("ATTR@!flag", "attribute-literal-bang", [("key-absent", "none.attr.synthetic.test", False),
                                                  ("zero-only", "zero.attr.synthetic.test", False),
                                                  ("false-key-present", "both.attr.synthetic.test", False),
                                                  ("literal-key-present", "bang.attr.synthetic.test", True)]),
        ("!ATTR@flag", "attribute-filter-negation", [("key-absent", "none.attr.synthetic.test", True),
                                                     ("zero-only", "zero.attr.synthetic.test", True),
                                                     ("false-key-present", "both.attr.synthetic.test", False)]),
        ("!FULL", "category-negation", [("listed", "full.synthetic.test", False),
                                          ("unlisted", "negated.synthetic.test", True)]),
        ("FIRST", "first-match", [("earlier-domain", "precedence.synthetic.test", False),
                                    ("later-geosite", "child.precedence.synthetic.test", True)]),
    ]


class SiteCandidate(Candidate):
    """Install the bytes before exec; retain bounded Candidate teardown."""

    def __init__(self, engine, binary, config, payload):
        if engine == "go" and payload != fixture_bytes():
            raise ValueError("Go candidates require the verified synthetic GeoSite fixture")
        super().__init__(engine, binary, config["mixed-port"], json.dumps(config))
        self.settings, self.payload = config, payload
        self.output_owner = None

    def __enter__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="mihomo-geosite-interop-")
        directory = Path(self.directory.name)
        try:
            go_dns = self.name == "go" and self.settings.get("dns", {}).get("enable", False)
            runtime_config = dict(self.settings)
            if go_dns:
                runtime_config["log-level"] = "info"
            (directory / "config.yaml").write_text(json.dumps(runtime_config), encoding="utf-8")
            if self.payload is not None:
                (directory / "GeoSite.dat").write_bytes(self.payload)
            environment = {
                key: value for key, value in os.environ.items()
                if not key.startswith(("CLASH_", "MIHOMO_"))
                and key.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
            }
            environment["NO_PROXY"] = "*"
            command = [str(self.binary), "-d", str(directory)]
            if self.name == "go":
                command += ["-post-up", "printf ready > candidate.ready"]
            self.process = subprocess.Popen(command, cwd=directory, env=environment,
                                            stdin=subprocess.DEVNULL,
                                            stdout=subprocess.PIPE if go_dns else subprocess.DEVNULL,
                                            stderr=subprocess.STDOUT if go_dns else subprocess.DEVNULL,
                                            bufsize=0)
            if go_dns:
                self.output_owner = OutputOwner(self.process.stdout, directory / "startup.log")
            deadline = time.monotonic() + START_TIMEOUT
            while time.monotonic() < deadline:
                require(self.process.poll() is None, "GeoSite candidate exited before readiness")
                marker = directory / "candidate.ready"
                if self.output_owner is not None:
                    self.output_owner.check()
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=.1):
                        hook_ready = self.name != "go" or (marker.is_file() and marker.read_bytes() == b"ready")
                        if hook_ready and (not go_dns or go_udp_ready(directory / "startup.log")):
                            self.dns_port = int(self.settings.get("dns", {}).get("listen", "127.0.0.1:0").rsplit(":", 1)[1])
                            return self
                except OSError:
                    pass
                time.sleep(.02)
            raise AssertionError("GeoSite candidate readiness deadline exceeded")
        except BaseException:
            self.__exit__(None, None, None)
            raise


    def __exit__(self, exception_type, *arguments):
        original_failure = exception_type is not None or sys.exc_info()[0] is not None
        try:
            super().__exit__(exception_type, *arguments)
        finally:
            if self.output_owner is not None:
                if original_failure:
                    with suppress(Exception):
                        self.output_owner.finish()
                else:
                    self.output_owner.finish()


def go_udp_ready(path):
    try:
        with path.open("rb") as stream:
            return b"DNS server(UDP) listening at:" in read_bounded_output(stream)
    except FileNotFoundError:
        return False


def configuration(mixed, disabled, upstream, *, dns_port=0, rules=None, proxies=None, options=None):
    result = {
        "mixed-port": mixed, "allow-lan": False, "bind-address": "127.0.0.1",
        "mode": "rule", "log-level": "silent", "ipv6": False,
        "find-process-mode": "off", "ntp": {"enable": False},
        "geo-auto-update": False, "geodata-mode": False,
        "geox-url": {key: f"http://127.0.0.1:{disabled}/disabled"
                     for key in ("geo-ip", "geo-site", "geoip", "geosite", "mmdb", "asn")},
        "profile": {"store-selected": False, "store-fake-ip": False},
        "dns": {"enable": True, "listen": f"127.0.0.1:{dns_port}",
                "enhanced-mode": "normal", "ipv6": False, "use-hosts": False,
                "use-system-hosts": False, "default-nameserver": [f"127.0.0.1:{upstream}"],
                "nameserver": [f"127.0.0.1:{upstream}"],
                "fallback-filter": {"geoip": False, "ipcidr": [], "domain": []}},
        "rules": rules or ["MATCH,DIRECT"],
    }
    result["dns"].update(options or {})
    if proxies:
        result["proxies"] = proxies
    return result


class CaseFailure(AssertionError):
    """Only fixed codes and explicitly synthetic evidence reach reports."""

    def __init__(self, code, **evidence):
        super().__init__(code)
        self.code, self.evidence = code, evidence


def ensure(condition, code, **evidence):
    if not condition:
        raise CaseFailure(code, **evidence)


def error_evidence(error):
    if isinstance(error, CaseFailure):
        return {"error_code": error.code, "evidence": error.evidence}
    # Never expose exception text, which may contain a path or child output.
    return {"error_code": "operation-failed", "evidence": {}}


class RouteUpstream(policy.PolicyUpstream):
    """TTL zero makes each required SOCKS UDP target lookup observable."""

    def answer(self, request, transport):
        parsed = policy.dns.parse_dns(request)
        require(len(parsed["questions"]) == 1, "route fixture requires one question")
        name, qtype, _ = parsed["questions"][0]
        with self.lock:
            require(len(self.records) < 4096, "route DNS ledger exceeds its bound")
            self.records.append((name, transport, qtype))
        if qtype != 1:
            return policy.dns.reply(request)
        return policy.dns.reply(request, answers=[policy.dns.resource(
            name, 1, 0, ipaddress.IPv4Address(self.address).packed)])


def marker_label(marker):
    return {b"GEOSITE-HIT": "hit", b"GEOSITE-MISS": "miss"}.get(marker, "unknown")


def route_case_transports(host):
    # A leading-dot metadata string is accepted by TCP's remote SOCKS hop,
    # but is not a valid DNS target for Go's obligatory UDP address lookup.
    return ("tcp", "http") if host.startswith(".") else ("tcp", "http", "udp")


class Suite:
    def __init__(self):
        self.results = {}
        self.policies = {}
        self.observations = {}
        self.lifecycle_failures = {}
        self.evidence = {}

    def case(self, engine, label, operation):
        try:
            evidence = operation()
        except (AssertionError, OSError, ValueError, KeyError, http.client.HTTPException,
                subprocess.SubprocessError) as error:
            self.results.setdefault(engine, {})[label] = False
            detail = {"error": type(error).__name__, **error_evidence(error)}
            self.evidence.setdefault(engine, {})[label] = detail
            emit("FAIL", engine=engine, case=label, **detail)
        else:
            self.results.setdefault(engine, {})[label] = True
            evidence = evidence if isinstance(evidence, dict) else {}
            self.evidence.setdefault(engine, {})[label] = evidence
            emit("PASS", engine=engine, case=label, counted_as_strict_common=False, evidence=evidence)

    def policy(self, label, operation):
        try:
            operation()
        except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
            self.policies[label] = False
            emit("RUST_POLICY_FAIL", case=label, error=type(error).__name__)
        else:
            self.policies[label] = True
            emit("RUST_POLICY_PASS", case=label)

    def summary(self, planned, *, go_only):
        paired = sum(all(self.results.get(engine, {}).get(case, False) for engine in ("go", "rust"))
                     for case in planned) if not go_only else 0
        return {"planned_common_cases": len(planned), "strict_common_passed": paired,
                "strict_common_failed": len(planned) - paired if not go_only else 0,
                "go_observed_passed": sum(self.results.get("go", {}).values()),
                "go_observed_failed": sum(not value for value in self.results.get("go", {}).values()),
                "rust_policy_passed": sum(self.policies.values()),
                "rust_policy_failed": sum(not value for value in self.policies.values()),
                "lifecycle_failures": self.lifecycle_failures, "results": self.results,
                "case_evidence": self.evidence,
                "rust_policies": self.policies, "go_observations": self.observations,
                "transport_scope": {"tcp": "SOCKS5 raw domain metadata including leading dot",
                                    "http": "HTTP CONNECT authority including case and trailing/leading dot",
                                    "udp": "DNS-valid targets; required single target A lookup and IP source",
                                    "udp_leading_dot_covered": False, "tcp_zero_dns": True,
                                    "http_zero_dns": True, "udp_reject_zero_dns": True},
                "planned_by_transport": {prefix: sum(case.startswith(prefix + "/") for case in planned)
                                         for prefix in ("tcp", "http", "udp", "dns")},
                "go_only": go_only}


def tcp_case(port, host, expected, *, protocol="socks5"):
    family = "http" if protocol == "http" else "tcp"
    with connect(port) as stream:
        reply = request_tunnel(stream, protocol, host, 443, b"", half_close=False)
        ensure(reply["accepted"], family + "-request-rejected")
        marker = remaining(stream, allow_reset=True)
    evidence = {"expected_marker": marker_label(expected), "actual_marker": marker_label(marker),
                "inbound_protocol": protocol}
    ensure(marker == expected, family + "-route-marker", **evidence)
    return evidence


def http_case(port, host, expected):
    return tcp_case(port, host, expected, protocol="http")


def udp_case(port, host, expected):
    with udp.Association(port) as association:
        association.send(udp.datagram(host, 5353, b"synthetic-geosite-metadata"))
        try:
            returned_host, returned_port, marker = association.receive()
        except OSError as error:
            raise CaseFailure("udp-receive-failed", error_kind=type(error).__name__,
                              expected_marker=marker_label(expected), actual_marker="unobserved",
                              expected_source=["127.0.0.2", 5353], actual_source="unobserved") from None
        evidence = {"expected_marker": marker_label(expected), "actual_marker": marker_label(marker),
                    "expected_source": ["127.0.0.2", 5353],
                    "actual_source": [returned_host if returned_host == "127.0.0.2" else "unexpected", returned_port],
                    "relay_source_verified": True}
        ensure(marker == expected, "udp-route-marker", **evidence)
        ensure((returned_host, returned_port) == ("127.0.0.2", 5353), "udp-source-address", **evidence)
        return evidence


def route_dns(upstream, host, operation, *, expected_queries):
    with upstream.lock:
        before = len(upstream.records)
    failure = None
    evidence = {}
    try:
        evidence = operation() or {}
    except (AssertionError, OSError, ValueError) as error:
        failure = error if isinstance(error, CaseFailure) else CaseFailure(
            "route-operation-failed", error_kind=type(error).__name__)
    with upstream.lock:
        records = upstream.records[before:]
    target = host.lower().rstrip(".")
    target_queries = sum(name.lower().rstrip(".") == target and transport == "udp" and qtype == 1
                         for name, transport, qtype in records)
    counts = {"expected_target_a_queries": expected_queries, "actual_target_a_queries": target_queries,
              "other_queries": len(records) - target_queries}
    if failure is not None:
        failure.evidence.update(counts)
        raise failure
    ensure(target_queries == expected_queries and len(records) == expected_queries,
           "route-dns-query-count", **counts)
    return {**evidence, **counts}


def no_dns(upstream, operation):
    return route_dns(upstream, "", operation, expected_queries=0)


@contextmanager
def session(engine, binary, disabled, upstream, *, rules=None, proxies=None, options=None):
    mixed, dns_port = free_port(), free_port()
    require(mixed != dns_port, "candidate port reservation collided")
    config = configuration(mixed, disabled, upstream.port, dns_port=dns_port,
                           rules=rules, proxies=proxies, options=options)
    with SiteCandidate(engine, binary, config, fixture_bytes()) as candidate:
        # Probe TCP readiness only; never send a functional DNS query to warm up.
        deadline = time.monotonic() + START_TIMEOUT
        while True:
            require(candidate.process.poll() is None, "candidate exited before DNS readiness")
            try:
                with socket.create_connection(("127.0.0.1", dns_port), timeout=.1):
                    break
            except OSError:
                require(time.monotonic() < deadline, "DNS readiness deadline exceeded")
                time.sleep(.02)
        with GoLoopbackBridge(mixed) as bridge:
            candidate.tunnel_port = bridge.port
            yield candidate


def run_routes(suite, engine, binary, disabled, upstream, hit, miss):
    proxies = [{"name": name, "type": "socks5", "server": "127.0.0.1", "port": sink.port, "udp": True}
               for name, sink in (("HIT", hit), ("MISS", miss))]
    for selector, group, cases in route_groups():
        rules = (["DOMAIN,precedence.synthetic.test,MISS"] if selector == "FIRST" else [])
        rules += [f"GEOSITE,{selector},HIT", "MATCH,MISS"]
        with session(engine, binary, disabled, upstream, rules=rules, proxies=proxies) as candidate:
            for suffix, host, matched in cases:
                expected = hit.marker if matched else miss.marker
                for transport in route_case_transports(host):
                    operation = {"tcp": tcp_case, "http": http_case, "udp": udp_case}[transport]
                    suite.case(engine, f"{transport}/{group}/{suffix}",
                               lambda operation=operation, host=host, expected=expected, transport=transport:
                               route_dns(upstream, host, lambda: operation(candidate.tunnel_port, host, expected),
                                         expected_queries=int(transport == "udp")))


def run_udp_no_dns(suite, engine, binary, disabled, upstream, hit, miss):
    proxies = [{"name": name, "type": "socks5", "server": "127.0.0.1", "port": sink.port, "udp": True}
               for name, sink in (("HIT", hit), ("MISS", miss))]
    with session(engine, binary, disabled, upstream,
                 rules=["GEOSITE,FULL,REJECT", "MATCH,MISS"], proxies=proxies) as candidate:
        def rejected():
            with udp.Association(candidate.tunnel_port) as association:
                association.send(udp.datagram("full.synthetic.test", 5353, b"synthetic-geosite-rejection"))
                response = association.receive(silence=True)
                ensure(response is None, "udp-reject-received-packet")
            return {"client_datagrams": 1, "relay_replies": 0, "observation_seconds": udp.SILENCE_TIMEOUT}
        suite.case(engine, "udp/geosite-reject-no-dns", lambda:
                   route_dns(upstream, "full.synthetic.test", rejected, expected_queries=0))
        suite.case(engine, "udp/geosite-reject-positive-control", lambda:
                   route_dns(upstream, "control.synthetic.test",
                             lambda: udp_case(candidate.tunnel_port, "control.synthetic.test", miss.marker),
                             expected_queries=1))


def dns_policy_cases():
    return [("geosite-selector-case", "main.policy.synthetic.test", True),
            ("ordinary-block-before-geosite", "early.order.synthetic.test", True),
            ("geosite-block-before-ordinary", "late.order.synthetic.test", False),
            ("comma-or-left", "left.policy.synthetic.test", True),
            ("comma-or-right", "right.policy.synthetic.test", True),
            ("empty-namespace-continues", "empty.policy.synthetic.test", True),
            ("unmatched-main", "unmatched.policy.synthetic.test", False)]


def run_dns(suite, engine, binary, disabled, main, selected):
    policies = {
        "geosite:dNsMaIn": [selected.endpoint],
        "early.order.synthetic.test": [selected.endpoint],
        "geosite:POLICY": [main.endpoint],
        "late.order.synthetic.test": [selected.endpoint],
        "geosite:ORLEFT,ORRIGHT": [selected.endpoint],
        "geosite:EMPTY": [],
        "empty.policy.synthetic.test": [selected.endpoint],
    }
    with session(engine, binary, disabled, main, options={"nameserver-policy": policies}) as candidate:
        for label, host, hit in dns_policy_cases():
            expected, other = (selected, main) if hit else (main, selected)
            suite.case(engine, "dns/" + label, lambda host=host, expected=expected, other=other:
                       policy.assert_selected(candidate, host, expected, (other,)))
    with session(engine, binary, disabled, main,
                 options={"fallback": [selected.endpoint],
                          "fallback-filter": {"geoip": False, "ipcidr": [], "domain": [], "geosite": ["FALLBACK"]}}) as candidate:
        # Matching geosite forces fallback and must never query the main group.
        suite.case(engine, "dns/active-geosite-fallback", lambda:
                   policy.assert_selected(candidate, "fallback.synthetic.test", selected, (main,)))


def run_roles(suite, engine, binary, disabled, main, selected):
    with HeadOrigin() as origin, ConnectProxy(origin.port) as hop:
        proxies = [{"name": "hop", "type": "http", "server": "proxy.role.synthetic.test", "port": hop.port}]
        options = {"nameserver-policy": {"geosite:DNSPROXY": [main.endpoint]},
                   "proxy-server-nameserver": [main.endpoint],
                   "proxy-server-nameserver-policy": {"geosite:DNSPROXY": [selected.endpoint]}}
        with session(engine, binary, disabled, main, options=options, rules=["MATCH,hop"], proxies=proxies) as candidate:
            def proxy_role():
                host = "proxy.role.synthetic.test"
                policy.assert_selected(candidate, host, main, (selected,))
                before = selected.count(host)
                connection = http.client.HTTPConnection("127.0.0.1", candidate.tunnel_port, timeout=3)
                try:
                    connection.request("GET", f"http://127.0.0.1:{origin.port}/data", headers={"Connection": "close"})
                    with connection.getresponse() as response:
                        require(response.status == 200 and response.read(65537) == b"controller-data-path",
                                "GeoSite proxy-role lost marker")
                finally:
                    connection.close()
                require(selected.count(host) - before == 1 and main.count(host) == 1,
                        "GeoSite proxy role leaked or repeated DNS")
                require(hop.count() == 1 and origin.records() == [("GET", "/data")],
                        "GeoSite proxy-role lost or repeated HTTP")
            suite.case(engine, "dns/proxy-server-policy", proxy_role)
    with EchoEndpoint() as echo:
        options = {"nameserver-policy": {"geosite:DNSDIRECT": [selected.endpoint]},
                   "direct-nameserver": [main.endpoint], "direct-nameserver-follow-policy": True}
        with session(engine, binary, disabled, main, options=options) as candidate:
            suite.case(engine, "dns/direct-follow-geosite-policy", lambda:
                       policy.assert_tunnel(candidate, "direct.role.synthetic.test", echo, selected, (main,)))


def run_prefix_case(suite, engine, binary, disabled, main, selected):
    with session(engine, binary, disabled, main,
                 options={"nameserver-policy": {"GEOSITE:DNSMAIN": [selected.endpoint]}}) as candidate:
        suite.case(engine, "dns/geosite-prefix-case", lambda:
                   policy.assert_selected(candidate, "main.policy.synthetic.test", selected, (main,)))


def reject_resource(binary, disabled, upstream, payload):
    # Never invoke Go for a missing/corrupt resource: InitGeoSite may download.
    with tempfile.TemporaryDirectory(prefix="mihomo-geosite-rust-rejection-") as temporary:
        directory = Path(temporary)
        config = configuration(free_port(), disabled, upstream.port,
                               rules=["GEOSITE,FULL,REJECT", "MATCH,REJECT"])
        (directory / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
        if payload is not None:
            (directory / "GeoSite.dat").write_bytes(payload)
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith(("CLASH_", "MIHOMO_"))
                       and key.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
        environment["NO_PROXY"] = "*"
        result = subprocess.run([str(binary), "-d", str(directory)], cwd=directory, env=environment,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=START_TIMEOUT, check=False)
        require(result.returncode != 0, "Rust accepted missing/corrupt GeoSite resource")


def planned_cases():
    result = {f"{transport}/{group}/{label}" for _, group, cases in route_groups()
              for label, host, _ in cases for transport in route_case_transports(host)}
    result.update("dns/" + label for label, _, _ in dns_policy_cases())
    result.update({"dns/active-geosite-fallback", "dns/proxy-server-policy", "dns/direct-follow-geosite-policy",
                   "dns/geosite-prefix-case", "udp/geosite-reject-no-dns",
                   "udp/geosite-reject-positive-control"})
    return result


def write_artifacts(summary, artifact_dir, json_output):
    text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if artifact_dir is not None:
        artifact_dir.mkdir(parents=True, exist_ok=False)
        (artifact_dir / "summary.json").write_text(text, encoding="utf-8")
    if json_output is not None:
        json_output.parent.mkdir(parents=True, exist_ok=True)
        with json_output.open("x", encoding="utf-8") as stream:
            stream.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--artifact-dir", type=Path)
    args = parser.parse_args(argv)
    if args.go_only == (args.rust_binary is not None):
        parser.error("supply --rust-binary, or --go-only without a Rust binary")
    # Reject occupied artifact destinations before starting any candidate.
    if args.artifact_dir is not None and args.artifact_dir.exists():
        parser.error("--artifact-dir must name a new directory")
    if args.json_output is not None and args.json_output.exists():
        parser.error("--json-output must name a new file")
    suite = Suite()
    emit("SCOPE", synthetic_only=True, real_nodes=False, request_retries=0,
         fixture_sha256=hashlib.sha256(fixture_bytes()).hexdigest(),
         actual_network="owned loopback DNS/HTTP/TCP/UDP marker fixtures", go_loader="default succinct",
         excluded=["classical GEOSITE", "fake-ip-filter", "DOMAIN-REGEX", "raw Unicode native metadata"],
         artifacts="redacted summary only; temporary config and dat deleted",
         udp_dns="one required target A lookup; TTL-zero private fixture",
         leading_dot="SOCKS5 TCP and HTTP CONNECT raw metadata; invalid for UDP destination DNS",
         http_connect="every route case; same SOCKS5 marker sinks; zero DNS")
    binaries = [("go", args.go_binary)] + ([] if args.go_only else [("rust", args.rust_binary)])
    for engine, binary in binaries:
        try:
            with ExitStack() as stack:
                disabled = stack.enter_context(socket.socket())
                disabled.bind(("127.0.0.1", 0))
                main_upstream = stack.enter_context(RouteUpstream("127.0.0.2"))
                selected = stack.enter_context(policy.PolicyUpstream("127.0.0.1"))
                hit = stack.enter_context(geoip.RouteSink(b"GEOSITE-HIT"))
                miss = stack.enter_context(geoip.RouteSink(b"GEOSITE-MISS"))
                port = disabled.getsockname()[1]
                run_routes(suite, engine, binary, port, main_upstream, hit, miss)
                run_udp_no_dns(suite, engine, binary, port, main_upstream, hit, miss)
                run_dns(suite, engine, binary, port, main_upstream, selected)
                run_roles(suite, engine, binary, port, main_upstream, selected)
                run_prefix_case(suite, engine, binary, port, main_upstream, selected)
                if engine == "rust":
                    for label, payload in (("missing-resource", None), ("malformed-resource", b"\x0a\xff")):
                        suite.policy(label, lambda payload=payload: reject_resource(binary, port, main_upstream, payload))
        except (AssertionError, OSError, ValueError, KeyError, http.client.HTTPException,
                subprocess.SubprocessError) as error:
            suite.lifecycle_failures[engine] = type(error).__name__
            emit("FAIL", engine=engine, case="fixture-or-candidate-lifecycle", error=type(error).__name__)
    summary = suite.summary(planned_cases(), go_only=args.go_only)
    emit("SUMMARY", **summary)
    write_artifacts(summary, args.artifact_dir, args.json_output)
    return int(bool(summary["strict_common_failed"] or summary["rust_policy_failed"]
                    or summary["lifecycle_failures"] or summary["go_observed_failed"]))


if __name__ == "__main__":
    sys.exit(main())
