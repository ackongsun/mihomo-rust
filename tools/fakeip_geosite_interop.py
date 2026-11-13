#!/usr/bin/env python3
"""One-attempt native Fake-IP GeoSite filter checks with supplied binaries.

The same synthetic GeoSite.dat bytes are installed before each candidate starts.
No implicit build/download, real profile, node, or subscription is used. Only
owned loopback DNS and SOCKS marker fixtures receive traffic. Readiness alone
is polled; functional DNS requests and TCP connections are never retried.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import ipaddress
from pathlib import Path
import socket
import subprocess
import sys
import time

import dns_interop as dns
import dns_policy_interop as policy
import geosite_interop as geosite
from go_loopback import GoLoopbackBridge
from tcp_interop import START_TIMEOUT, binary_path, emit, free_port, require

FAKE_RANGE = ipaddress.ip_network("198.18.0.0/16")
fixture_bytes = geosite.fixture_bytes


def filter_groups():
    """Explicit Go succinct-loader expectations, independent of Rust matchers.

    Pinned Go ac017cdd: config.parseDomain lowercases only prefix detection;
    geodata loaders normalize category/attribute selectors; succinct plain and
    regex retain original query case. Attributes test key presence, including
    false bool and zero int. A leading selector ! negates the final matcher;
    an attribute ! remains a literal part of its key.
    """
    return [
        ("full", ["geosite:FULL"], [
            ("exact", "full.synthetic.test", True),
            ("query-case-dot", "XN--FSQU00A.SYNTHETIC.test.", True),
            ("subdomain-miss", "child.full.synthetic.test", False)]),
        ("domain", ["geosite:DOMAIN"], [
            ("apex", "domain.synthetic.test", True),
            ("subdomain", "a.b.domain.synthetic.test", True),
            ("label-boundary", "notdomain.synthetic.test", False)]),
        ("plain", ["geosite:PLAIN"], [
            ("substring", "hasneedleinside.synthetic.test", True),
            ("query-case-miss", "NEEDLE.synthetic.test", False),
            ("unlisted", "absent.synthetic.test", False)]),
        ("regex", ["geosite:REGEX"], [
            ("match", "re17.synthetic.test", True),
            ("query-case-miss", "RE17.SYNTHETIC.TEST", False),
            ("anchor-miss", "xre17.synthetic.test", False)]),
        ("ordinary-or", ["*.ordinary.synthetic.test", "geosite:FULL"], [
            ("ordinary", "child.ordinary.synthetic.test", True),
            ("geosite", "full.synthetic.test", True),
            ("neither", "absent.synthetic.test", False)]),
        ("comma-or", ["geosite:ORLEFT,ORRIGHT"], [
            ("left", "left.policy.synthetic.test", True),
            ("right", "right.policy.synthetic.test", True),
            ("neither", "absent.synthetic.test", False)]),
        ("selector-case", ["geosite:fUlL"], [
            ("listed", "full.synthetic.test", True),
            ("unlisted", "absent.synthetic.test", False)]),
        ("prefix-case", ["GEOSITE:FULL"], [
            ("listed", "full.synthetic.test", True),
            ("unlisted", "absent.synthetic.test", False)]),
        ("attribute-presence", ["geosite:ATTR@fLaG"], [
            ("false-present", "both.attr.synthetic.test", True),
            ("true-present", "flag.attr.synthetic.test", True),
            ("absent", "none.attr.synthetic.test", False)]),
        ("attribute-and", ["geosite:ATTR@flag@zero"], [
            ("false-zero-present", "both.attr.synthetic.test", True),
            ("missing-zero", "flag.attr.synthetic.test", False),
            ("missing-flag", "zero.attr.synthetic.test", False)]),
        ("attribute-literal-bang", ["geosite:ATTR@!flag"], [
            ("literal-present", "bang.attr.synthetic.test", True),
            ("ordinary-key-only", "both.attr.synthetic.test", False),
            ("absent", "none.attr.synthetic.test", False)]),
        ("category-negation", ["geosite:!FULL"], [
            ("listed", "full.synthetic.test", False),
            ("unlisted", "absent.synthetic.test", True)]),
        ("empty-match", ["geosite:ATTR@absent"], [
            ("attribute-absent", "both.attr.synthetic.test", False),
            ("unlisted", "absent.synthetic.test", False)]),
    ]


def should_fake(mode, matched):
    if mode not in ("blacklist", "whitelist"):
        raise ValueError("unknown filter mode")
    return matched if mode == "whitelist" else not matched


def type_cases():
    return [(f"{label}/{kind}", host, matched, qtype)
            for label, host, matched in (("listed", "full.synthetic.test", True),
                                         ("unlisted", "absent.synthetic.test", False))
            for kind, qtype in (("AAAA", 28), ("TXT", 16), ("SVCB", 64), ("HTTPS", 65))]


class MarkerUpstream(policy.PolicyUpstream):
    """PolicyUpstream's bounded ledger/A/TXT plus a private IPv6 marker."""

    def __init__(self, address, address6):
        super().__init__(address)
        self.address6 = str(ipaddress.IPv6Address(address6))

    def answer(self, request, transport):
        parsed = dns.parse_dns(request)
        require(len(parsed["questions"]) == 1, "fixture requires one question")
        name, qtype, _ = parsed["questions"][0]
        if qtype != 28:
            return super().answer(request, transport)
        with self.lock:
            require(len(self.records) < 4096, "policy upstream ledger exceeded its bound")
            self.records.append((name, transport, qtype))
        return dns.reply(request, answers=[dns.resource(
            name, qtype, 60, ipaddress.IPv6Address(self.address6).packed)])


def configuration(mixed, dns_port, disabled, main, other, mode, filters, *, rules=None, proxies=None):
    result = geosite.configuration(
        mixed, disabled, main.port,
        dns_port=dns_port, rules=rules, proxies=proxies,
        options={"enhanced-mode": "fake-ip", "ipv6": True,
                 "fake-ip-range": "198.18.0.1/16", "fake-ip-ttl": 1,
                 "fake-ip-filter-mode": mode, "fake-ip-filter": filters,
                 # Unmatched test queries must never leak to this control group.
                 "nameserver-policy": {"never-control.synthetic.test": [other.endpoint]}})
    result["ipv6"] = True
    return result


@contextmanager
def session(engine, binary, disabled, main, other, mode, filters, *, rules=None, proxies=None):
    mixed, dns_port = free_port(), free_port()
    require(mixed != dns_port, "candidate port reservation collided")
    config = configuration(mixed, dns_port, disabled, main, other, mode, filters,
                           rules=rules, proxies=proxies)
    # SiteCandidate observes Go's bounded UDP startup log before returning.
    with geosite.SiteCandidate(engine, binary, config, fixture_bytes()) as candidate:
        deadline = time.monotonic() + START_TIMEOUT
        while True:
            require(candidate.process.poll() is None, "candidate exited before DNS readiness")
            try:
                with socket.create_connection(("127.0.0.1", dns_port), timeout=.1):
                    break
            except OSError:
                require(time.monotonic() < deadline, "DNS readiness deadline exceeded")
                time.sleep(.02)
        candidate.dns_port = dns_port
        with GoLoopbackBridge(mixed) as bridge:
            candidate.tunnel_port = bridge.port
            yield candidate


def snapshot(upstreams):
    result = []
    for upstream in upstreams:
        with upstream.lock:
            result.append(len(upstream.records))
    return result


def query_counts(upstreams, before, host, qtype):
    records = []
    for upstream, offset in zip(upstreams, before):
        with upstream.lock:
            records.append(upstream.records[offset:])
    target = host.lower().rstrip(".")
    return {"main_queries": len(records[0]), "other_queries": len(records[1]),
            "unexpected_queries": sum(name.lower().rstrip(".") != target or kind != qtype or transport != "udp"
                                      for group in records for name, transport, kind in group)}


def assert_dns(candidate, host, main, other, expected, *, qtype=1):
    require(expected in ("fake", "real", "empty", "real-empty"), "invalid DNS fixture expectation")
    upstreams = main, other
    before = snapshot(upstreams)
    response = dns.query(candidate.dns_port, host, qtype)
    counts = query_counts(upstreams, before, host, qtype)
    evidence = {"query_type": qtype, "expected": expected, "client_queries": 1, **counts}
    geosite.ensure(response["rcode"] == 0, "fakeip-dns-rcode", **evidence)
    answers = response["answers"]
    if expected in ("empty", "real-empty"):
        geosite.ensure(not answers, "fakeip-dns-empty-answer", **evidence)
    else:
        geosite.ensure(len(answers) == 1 and answers[0]["type"] == qtype,
                       "fakeip-dns-answer-type-count", **evidence)
        data = answers[0]["data"]
        if expected == "fake":
            try:
                fake_address = ipaddress.ip_address(data)
            except ValueError:
                fake_address = None
            geosite.ensure(qtype == 1 and fake_address is not None and fake_address in FAKE_RANGE,
                           "fakeip-dns-address-range", **evidence)
            evidence["fake_address"] = str(fake_address)
        else:
            wanted = {1: main.address, 28: getattr(main, "address6", None),
                      16: [main.address.encode("ascii")]}.get(qtype)
            geosite.ensure(wanted is not None and data == wanted, "fakeip-dns-real-marker", **evidence)
    geosite.ensure(counts == {"main_queries": int(expected in ("real", "real-empty")),
                             "other_queries": 0, "unexpected_queries": 0},
                   "fakeip-dns-query-count", **evidence)
    return evidence


def assert_fake_tunnel(candidate, address, marker, main, other):
    upstreams = main, other
    before = snapshot(upstreams)
    evidence = geosite.tcp_case(candidate.tunnel_port, address, marker)
    counts = query_counts(upstreams, before, "", 1)
    geosite.ensure(counts == {"main_queries": 0, "other_queries": 0, "unexpected_queries": 0},
                   "fakeip-tunnel-dns-query-count", **counts)
    return {**evidence, **counts, "client_tunnels": 1, "destination_kind": "allocated-fake-ipv4"}


class Suite(geosite.Suite):
    def summary(self, planned, *, go_only):
        result = super().summary(planned, go_only=go_only)
        # The reused suite's GeoSite route transport scope does not describe
        # this tool. Keep only the actual Fake-IP scope in its summary.
        result.pop("transport_scope")
        result["scope"] = {
            "dns": "UDP wire; A fake/real and AAAA/TXT/SVCB/HTTPS exact behavior",
            "tcp": "SOCKS5 connect to allocated fake IPv4, restore host and GEOSITE route marker",
            "fixture_sha256": hashlib.sha256(fixture_bytes()).hexdigest(),
            "functional_retries": 0, "synthetic_only": True,
            "excluded": ["rule filter mode", "rule-set filters", "fallback server hostname injection",
                         "runtime reload", "same-name resource replacement", "existing pool mapping migration",
                         "missing/corrupt GeoSite Go startup", "OpenWrt device acceptance"],
        }
        return result


def run_filters(suite, engine, binary, disabled, main, other):
    for group, filters, cases in filter_groups():
        for mode in ("blacklist", "whitelist"):
            with session(engine, binary, disabled, main, other, mode, filters) as candidate:
                for label, host, matched in cases:
                    expected = "fake" if should_fake(mode, matched) else "real"
                    suite.case(engine, f"dns/{mode}/{group}/{label}",
                               lambda host=host, expected=expected:
                               assert_dns(candidate, host, main, other, expected))


def run_types(suite, engine, binary, disabled, main, other):
    for mode in ("blacklist", "whitelist"):
        with session(engine, binary, disabled, main, other, mode, ["geosite:FULL"]) as candidate:
            for label, host, matched, qtype in type_cases():
                fake = should_fake(mode, matched)
                expected = ("real" if qtype == 16 else "empty" if fake
                            else "real" if qtype == 28 else "real-empty")
                suite.case(engine, f"dns/{mode}/types/{label}",
                           lambda host=host, qtype=qtype, expected=expected:
                           assert_dns(candidate, host, main, other, expected, qtype=qtype))


def run_tunnels(suite, engine, binary, disabled, main, other, hit, miss):
    proxies = [{"name": name, "type": "socks5", "server": "127.0.0.1", "port": sink.port}
               for name, sink in (("HIT", hit), ("MISS", miss))]
    with session(engine, binary, disabled, main, other, "blacklist", ["geosite:ATTR@absent"],
                 rules=["GEOSITE,FULL,HIT", "MATCH,MISS"], proxies=proxies) as candidate:
        for label, host, sink in (("hit", "full.synthetic.test", hit),
                                  ("miss", "absent.synthetic.test", miss)):
            def operation(host=host, sink=sink):
                allocation = assert_dns(candidate, host, main, other, "fake")
                tunnel = assert_fake_tunnel(candidate, allocation["fake_address"], sink.marker, main, other)
                return {"allocation": allocation, "tunnel": tunnel}
            suite.case(engine, "tcp/fake-restores-geosite-" + label, operation)


def planned_cases():
    result = {f"dns/{mode}/{group}/{label}"
              for group, _, cases in filter_groups() for label, _, _ in cases
              for mode in ("blacklist", "whitelist")}
    result.update(f"dns/{mode}/types/{label}" for label, _, _, _ in type_cases()
                  for mode in ("blacklist", "whitelist"))
    result.update({"tcp/fake-restores-geosite-hit", "tcp/fake-restores-geosite-miss"})
    return result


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
    if args.artifact_dir is not None and args.artifact_dir.exists():
        parser.error("--artifact-dir must name a new directory")
    if args.json_output is not None and args.json_output.exists():
        parser.error("--json-output must name a new file")
    suite = Suite()
    emit("SCOPE", synthetic_only=True, request_retries=0, implicit_build=False,
         implicit_download=False, planned_common_cases=len(planned_cases()),
         fixture_sha256=hashlib.sha256(fixture_bytes()).hexdigest(),
         artifacts="redacted summary only; temporary config and dat deleted",
         go_loader="default succinct", actual_network="owned loopback DNS/SOCKS marker fixtures")
    binaries = [("go", args.go_binary)] + ([] if args.go_only else [("rust", args.rust_binary)])
    for engine, binary in binaries:
        try:
            with ExitStack() as stack:
                disabled = stack.enter_context(socket.socket())
                disabled.bind(("127.0.0.1", 0))
                main_upstream = stack.enter_context(MarkerUpstream("192.0.2.41", "2001:db8::41"))
                other = stack.enter_context(MarkerUpstream("192.0.2.42", "2001:db8::42"))
                hit = stack.enter_context(geosite.geoip.RouteSink(b"GEOSITE-HIT"))
                miss = stack.enter_context(geosite.geoip.RouteSink(b"GEOSITE-MISS"))
                port = disabled.getsockname()[1]
                run_filters(suite, engine, binary, port, main_upstream, other)
                run_types(suite, engine, binary, port, main_upstream, other)
                run_tunnels(suite, engine, binary, port, main_upstream, other, hit, miss)
        except (AssertionError, OSError, ValueError, KeyError, http.client.HTTPException,
                subprocess.SubprocessError) as error:
            suite.lifecycle_failures[engine] = type(error).__name__
            emit("FAIL", engine=engine, case="fixture-or-candidate-lifecycle", error=type(error).__name__)
    summary = suite.summary(planned_cases(), go_only=args.go_only)
    emit("SUMMARY", **summary)
    geosite.write_artifacts(summary, args.artifact_dir, args.json_output)
    return int(bool(summary["strict_common_failed"] or summary["rust_policy_failed"]
                    or summary["lifecycle_failures"] or summary["go_observed_failed"]))


if __name__ == "__main__":
    sys.exit(main())
