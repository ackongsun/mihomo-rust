#!/usr/bin/env python3
"""One-attempt ordinary DNS cache acceptance with synthetic loopback fixtures.

Uses prebuilt cores and a prebuilt standard-library DoH fixture.
Functional queries and tunnels are never retried. Only readiness and bounded
upstream ledgers may poll. Go background SERVFAIL attempts and cache-key /
provider-generation differences have separate, engine-specific assertions.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import http.client
import ipaddress
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time

import dns_interop as dns
import dns_policy_interop as policy
import doh_interop as doh
import rule_provider_interop as providers
from controller_interop import ConnectProxy, HeadOrigin, expect_status
from tcp_interop import EchoEndpoint, binary_path, emit, exchange, free_port, require

PLANNED_COMMON_CASES = 16
OBSERVATION_TIMEOUT = 2.0
SETTLE = .05


class CacheUpstream(dns.Upstream):
    """Bounded inherited wire server with controlled responses and refresh gates."""

    def __init__(self):
        self.settings = {}
        self.gates = {}
        self.finished = {}
        self.control = threading.Lock()

    @property
    def endpoint(self):
        return f"127.0.0.1:{self.port}"

    def set(self, name, *, ttl=60, minimum=30, address="127.0.0.1", negative=False, empty=False, failure=False):
        value = {"ttl": ttl, "minimum": minimum, "address": str(ipaddress.IPv4Address(address)),
                 "negative": negative, "empty": empty, "failure": failure}
        require(type(ttl) is int and 0 <= ttl <= 3600 and type(minimum) is int and 0 <= minimum <= 3600,
                "fixture TTL exceeds its bound")
        with self.control:
            require(name in self.settings or len(self.settings) < 128, "fixture response budget exceeded")
            self.settings[name] = value

    def block_after(self, name, count):
        require(type(count) is int and 0 <= count <= 4096, "fixture gate count exceeds its bound")
        with self.control:
            require(name not in self.gates, "fixture gate already owned")
            self.gates[name] = (count, threading.Event())

    def release(self, name):
        with self.control:
            gate = self.gates.get(name)
        if gate is not None:
            gate[1].set()

    def completed(self, name):
        with self.control:
            return self.finished.get(name, 0)

    def snapshot(self):
        with self.lock:
            return list(self.records)

    def answer(self, request, transport):
        parsed = dns.parse_dns(request)
        require(len(parsed["questions"]) == 1, "fixture requires one DNS question")
        name, qtype, _ = parsed["questions"][0]
        opt = next((record for record in parsed["additional"] if record["type"] == 41), None)
        with self.lock:
            require(len(self.records) < 4096, "cache upstream ledger exceeded its bound")
            self.records.append((name, transport, qtype, bool(parsed["flags"] & 0x10),
                                 None if opt is None else opt["class"], bool(opt and opt["ttl"] & 0x8000)))
            attempt = sum(record[0] == name for record in self.records)
        with self.control:
            gate = self.gates.get(name)
            value = self.settings.get(name, {"ttl": 60, "minimum": 30, "address": "127.0.0.1",
                                              "negative": False, "empty": False, "failure": False}).copy()
        if gate is not None and attempt > gate[0]:
            require(gate[1].wait(5), "cache fixture refresh gate deadline")
        if value["failure"]:
            result = dns.reply(request, rcode=2)
        elif value["negative"]:
            soa = dns.encode_name("ns.cache.test") + dns.encode_name("hostmaster.cache.test")
            soa += struct.pack("!5I", 1, 60, 60, 3600, value["minimum"])
            result = dns.reply(request, rcode=3, authority=[dns.resource("cache.test", 6, value["ttl"], soa)])
        elif value["empty"]:
            result = dns.reply(request)
        else:
            if qtype == 1:
                data = ipaddress.IPv4Address(value["address"]).packed
            elif qtype == 16:
                text = value["address"].encode("ascii")
                data = bytes([len(text)]) + text
            else:
                raise AssertionError("cache fixture received an unexpected query type")
            result = dns.reply(request, answers=[dns.resource(name, qtype, value["ttl"], data)])
        with self.control:
            self.finished[name] = self.finished.get(name, 0) + 1
        return result

    def __exit__(self, *arguments):
        # A failed client assertion must never strand the inherited owned server.
        with self.control:
            for _, gate in self.gates.values():
                gate.set()
        return super().__exit__(*arguments)


def wait_count(upstream, name, expected, *, settle=SETTLE, completed=False):
    deadline = time.monotonic() + OBSERVATION_TIMEOUT
    settled = None
    while True:
        require(upstream.error is None, "cache upstream fixture failed")
        count = upstream.completed(name) if completed else upstream.count(name)
        require(count <= expected, "cache upstream exceeded its exact attempt count")
        now = time.monotonic()
        if count == expected:
            settled = now + settle if settled is None else settled
            if now >= settled:
                return count
        require(now < deadline, "cache upstream ledger observation deadline")
        time.sleep(min(.005, deadline - now))


def ask(candidate, name, *, identifier=101, qtype=1, **options):
    response = dns.query(candidate.dns_port, name, qtype, identifier=identifier, **options)
    require(response["id"] == identifier, "cache did not restore the client DNS identifier")
    return response


def semantic(response):
    return response["rcode"], [[(record["type"], record["data"]) for record in response[section]]
                               for section in ["answers", "authority", "additional"]]


def pair(candidate, upstream, name, *, attempts=1, qtype=1, rcode=0, answer=True):
    first = ask(candidate, name, qtype=qtype)
    second = ask(candidate, name, identifier=202, qtype=qtype)
    require(first["rcode"] == second["rcode"] == rcode, "cache pair response code differs")
    require(bool(first["answers"]) == answer and bool(second["answers"]) == answer,
            "cache pair answer presence differs")
    require(semantic(first) == semantic(second), "fresh cache changed the answer")
    require(upstream.count(name) == attempts, "fresh cache missed, bypassed or repeated the upstream")
    return first, second


def assert_stale(response, previous):
    require(semantic(response) == semantic(previous), "stale cache lost its previous answer")
    records = [record for section in ["answers", "authority", "additional"] for record in response[section]
               if record["type"] != 41]
    require(bool(records) and all(record["ttl"] == 1 for record in records), "stale cache TTL is not one")


def stale_refresh(candidate, upstream, name, *, engine, negative=False, failure=False):
    upstream.set(name, ttl=1, minimum=60, negative=negative)
    previous = ask(candidate, name)
    require(previous["rcode"] == (3 if negative else 0), "initial cache fill failed")
    upstream.block_after(name, 1)
    upstream.set(name, ttl=60, minimum=60, address="127.0.0.2", negative=negative, failure=failure)
    try:
        time.sleep(1.3)  # Real protocol TTL, never a shortened query deadline.
        stale = ask(candidate, name, identifier=202)
        assert_stale(stale, previous)
        wait_count(upstream, name, 2, settle=0)
        require(upstream.completed(name) == 1, "refresh gate failed to hold the upstream response")
    finally:
        upstream.release(name)
    expected = 3 if failure and engine == "go" else 2
    wait_count(upstream, name, expected)
    wait_count(upstream, name, expected, completed=True)
    if failure:
        response = ask(candidate, name, identifier=303)
        assert_stale(response, previous)
        total = expected + (2 if engine == "go" else 1)
        wait_count(upstream, name, total)
        return {"client_queries": 3, "refresh_attempts": total - 1,
                "background_failure_attempts_per_refresh": 2 if engine == "go" else 1}
    refreshed = ask(candidate, name, identifier=303)
    require(refreshed["rcode"] == (3 if negative else 0), "refresh response code differs")
    if negative:
        require(refreshed["authority"][0]["ttl"] > 1, "negative cache used SOA MINIMUM instead of header TTL")
    else:
        require(refreshed["answers"][0]["data"] == "127.0.0.2", "background refresh did not replace the cached answer")
    require(upstream.count(name) == 2, "refreshed cache repeated the functional upstream request")


def run_basic(suite, engine, binary, root, upstream, disabled):
    with policy.session(engine, binary, root / "basic", upstream, disabled, {}, {}, {}) as candidate:
        cases = [
            ("fresh-positive-id", "positive.cache.test", {}, 1, 0, True, 1),
            ("fresh-negative-soa", "negative.cache.test", {"negative": True}, 1, 3, False, 1),
            ("soa-header-ttl-not-minimum", "minimum.cache.test", {"negative": True, "minimum": 0}, 1, 3, False, 1),
            ("zero-ttl-bypass", "zero.cache.test", {"ttl": 0}, 16, 0, True, 2),
            ("empty-answer-bypass", "empty.cache.test", {"empty": True}, 16, 0, False, 2),
            ("acme-txt-bypass", "_acme-challenge.cache.test", {}, 16, 0, True, 2),
        ]
        for label, name, options, qtype, rcode, answer, attempts in cases:
            upstream.set(name, **options)
            suite.case(engine, label, lambda name=name, qtype=qtype, rcode=rcode, answer=answer, attempts=attempts:
                       pair(candidate, upstream, name, qtype=qtype, rcode=rcode, answer=answer, attempts=attempts))
        for label, name, options in [
            ("stale-background-refresh", "stale.cache.test", {}),
            ("soa-header-expiry", "soa-expiry.cache.test", {"negative": True}),
            ("stale-refresh-failure", "failed-refresh.cache.test", {"failure": True}),
        ]:
            observation = suite.case(engine, label, lambda name=name, options=options:
                                     stale_refresh(candidate, upstream, name, engine=engine, **options))
            if observation is not None:
                suite.observe(engine, label + "-attempts", observation)


def run_capacity(suite, engine, binary, root, upstream, disabled):
    with policy.session(engine, binary, root / "lru", upstream, disabled, {}, {}, {},
                        dns_options={"cache-algorithm": "lru", "cache-max-size": 2}) as candidate:
        def lru():
            names = [f"lru-{index}.cache.test" for index in range(3)]
            for step, index in enumerate([0, 1, 0, 2, 0, 1]):
                result = ask(candidate, names[index], identifier=400 + step)
                require(result["rcode"] == 0 and len(result["answers"]) == 1, "LRU query failed")
            require([upstream.count(name) for name in names] == [1, 2, 1], "size-two LRU eviction differs")
        suite.case(engine, "size-two-lru", lru)
    with policy.session(engine, binary, root / "size-zero", upstream, disabled, {}, {}, {},
                        dns_options={"cache-max-size": 0}) as candidate:
        suite.case(engine, "size-zero-uses-default", lambda: pair(candidate, upstream, "size-zero.cache.test"))
    # ARC is accepted on both cores; Rust intentionally uses its bounded LRU.
    with policy.session(engine, binary, root / "arc", upstream, disabled, {}, {}, {},
                        dns_options={"cache-algorithm": "arc", "cache-max-size": 2}) as candidate:
        suite.policy.case(engine + "/arc-safe-cache", lambda: pair(candidate, upstream, "arc.cache.test"))
        suite.observe(engine, "arc-implementation", "arc" if engine == "go" else "lru-fallback")


def direct_role(candidate, upstream, echo, *, explicit):
    name = "direct-explicit.cache.test" if explicit else "direct-inherited.cache.test"
    before = ask(candidate, name)
    exchange(candidate.tunnel_port, "http", echo.port, host=name, expected=True)
    after = ask(candidate, name, identifier=202)
    require(semantic(before) == semantic(after), "direct role changed the service cache")
    require(upstream.count(name) == (2 if explicit else 1), "direct role cache inheritance/isolation differs")


def proxy_role(candidate, upstream, origin, hop, *, explicit):
    name = "proxy-explicit.cache.test" if explicit else "proxy-inherited.cache.test"
    before = ask(candidate, name)
    connection = http.client.HTTPConnection("127.0.0.1", candidate.tunnel_port, timeout=2)
    try:
        connection.request("GET", f"http://127.0.0.1:{origin.port}/data", headers={"Connection": "close"})
        with connection.getresponse() as response:
            require(response.status == 200 and response.read(65537) == b"controller-data-path",
                    "proxy cache role did not forward the controlled request")
    finally:
        connection.close()
    after = ask(candidate, name, identifier=202)
    require(semantic(before) == semantic(after), "proxy role changed the service cache")
    require(upstream.count(name) == (2 if explicit else 1), "proxy role cache inheritance/isolation differs")
    require(hop.count() == 1 and origin.records() == [("GET", "/data")], "proxy role repeated or lost the functional request")


def run_roles(suite, engine, binary, root, upstream, disabled, echo):
    for explicit in [True, False]:
        suffix = "explicit" if explicit else "inherited"
        options = {"direct-nameserver": [upstream.endpoint]} if explicit else {}
        with policy.session(engine, binary, root / ("direct-" + suffix), upstream, disabled, {}, {}, {},
                            dns_options=options) as candidate:
            suite.case(engine, "direct-" + suffix + "-cache", lambda:
                       direct_role(candidate, upstream, echo, explicit=explicit))
        with HeadOrigin() as origin, ConnectProxy(origin.port) as hop:
            options = {"proxy-server-nameserver": [upstream.endpoint]} if explicit else {}
            node = {"name": "hop", "type": "http", "server": "proxy-" + suffix + ".cache.test", "port": hop.port}
            with policy.session(engine, binary, root / ("proxy-" + suffix), upstream, disabled, {}, {}, {},
                                dns_options=options, rules=["MATCH,hop"], proxies=[node]) as candidate:
                suite.case(engine, "proxy-" + suffix + "-cache", lambda:
                           proxy_role(candidate, upstream, origin, hop, explicit=explicit))


def run_key_observations(suite, engine, binary, root, upstream, disabled):
    with policy.session(engine, binary, root / "key", upstream, disabled, {}, {}, {}) as candidate:
        for label, dimensions in [
            ("cd", [{}, {"cd": True}]),
            ("do", [{"udp_size": 1232}, {"udp_size": 1232, "do": True}]),
            ("edns-size", [{"udp_size": 1232}, {"udp_size": 1400}]),
        ]:
            name = label + ".key.cache.test"
            def check(name=name, dimensions=dimensions):
                for index, options in enumerate(dimensions):
                    result = ask(candidate, name, identifier=500 + index, **options)
                    require(result["rcode"] == 0 and len(result["answers"]) == 1, "cache-key query failed")
                expected = 1 if engine == "go" else 2
                require(upstream.count(name) == expected, "engine cache-key isolation policy differs")
                return {"client_queries": 2, "upstream_queries": expected}
            result = suite.policy.case(engine + "/cache-key-" + label, check)
            if result is not None:
                suite.observe(engine, "cache-key-" + label, result)


def run_generation(suite, engine, binary, root, upstream, alternate, disabled):
    directory = root / "generation"
    name = "generation.cache.test"
    source = providers.write_source(directory, "generation.txt", (name + "\n").encode("ascii"))
    catalog = {"p": {"type": "file", "behavior": "domain", "format": "text", "path": source.name}}
    alternate.set(name, address="127.0.0.2")
    with policy.session(engine, binary, directory, upstream, disabled, catalog,
                        {"rule-set:p": [alternate.endpoint]}, {"p": 1}) as candidate:
        def check():
            first = ask(candidate, name)
            require(first["answers"][0]["data"] == "127.0.0.2", "initial generation did not select provider policy")
            providers.write_source(directory, source.name, b"unused.cache.test\n")
            expect_status(providers.api(candidate, "PUT", "/providers/rules/p"), 204)
            second = ask(candidate, name, identifier=202)
            address = "127.0.0.2" if engine == "go" else "127.0.0.1"
            require(second["answers"][0]["data"] == address, "provider publication cache-generation policy differs")
            require(alternate.count(name) == 1 and upstream.count(name) == int(engine == "rust"),
                    "provider generation query count differs")
            return {"first": first["answers"][0]["data"], "after_publication": address}
        observation = suite.policy.case(engine + "/provider-generation-cache", check)
        if observation is not None:
            suite.observe(engine, "provider-generation-cache", observation)


def run_doh(suite, engine, binary, fixture_binary, bootstrap):
    with doh.DohFixture(fixture_binary, "h2") as fixture:
        mixed, port = free_port(), free_port()
        config = doh.configuration(mixed, port, fixture, bootstrap, bootstrap, host=doh.IP_HOST)
        with doh.DohCandidate(engine, binary, mixed, json.dumps(config), environment=fixture.environment()) as candidate:
            candidate.dns_port = port
            def check():
                name = "doh.cache.test"
                first, second = ask(candidate, name), ask(candidate, name, identifier=202)
                require(semantic(first) == semantic(second) and first["rcode"] == 0 and len(first["answers"]) == 1,
                        "DoH cache changed the response")
                fixture.wait_for(lambda values: any(item["kind"] == "request" for item in values))
                # Inspect ledger settling only, never resend a functional query.
                time.sleep(SETTLE)
                records = fixture.events()
                doh.assert_identity(records, name, 1, fixture.port, "h2", host=doh.IP_HOST)
                require(sum(item["kind"] == "request" for item in records) == 1, "DoH fresh cache repeated the GET")
                require(bootstrap.snapshot() == [], "literal DoH cache used an unexpected bootstrap query")
            suite.case(engine, "doh-fresh-cache", check)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", "--rust-bin", required=True, type=binary_path)
    parser.add_argument("--go-binary", "--go-bin", required=True, type=binary_path)
    parser.add_argument("--doh-fixture", "--fixture-binary", required=True, type=binary_path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    suite = providers.Suite()
    emit("SCOPE", real_nodes=False, subscriptions=False, request_retries=0,
         endpoints="synthetic loopback DNS/DoH/controller/proxy/echo", readiness_polling=True)
    with tempfile.TemporaryDirectory(prefix="mihomo-dns-cache-interop-") as temporary:
        for engine, binary in [("go", args.go_binary), ("rust", args.rust_binary)]:
            try:
                with ExitStack() as stack:
                    upstream = stack.enter_context(CacheUpstream())
                    alternate = stack.enter_context(CacheUpstream())
                    bootstrap = stack.enter_context(CacheUpstream())
                    echo = stack.enter_context(EchoEndpoint())
                    disabled = stack.enter_context(socket.socket())
                    disabled.bind(("127.0.0.1", 0))
                    port, root = disabled.getsockname()[1], Path(temporary) / engine
                    run_basic(suite, engine, binary, root, upstream, port)
                    run_capacity(suite, engine, binary, root, upstream, port)
                    run_roles(suite, engine, binary, root, upstream, port, echo)
                    run_key_observations(suite, engine, binary, root, upstream, port)
                    run_generation(suite, engine, binary, root, upstream, alternate, port)
                    run_doh(suite, engine, binary, args.doh_fixture, bootstrap)
            except (AssertionError, OSError, ValueError, KeyError, http.client.HTTPException, subprocess.SubprocessError) as error:
                suite.strict.failed += 1
                emit("FAIL", case=engine + "/fixture-or-candidate-lifecycle", error=type(error).__name__)
    for name, values in suite.observations.items():
        suite.strict.observe(name, values)
    common = set(suite.results.get("go", {})) & set(suite.results.get("rust", {}))
    paired = sum(all(suite.results[engine][case] for engine in ["go", "rust"]) for case in common)
    if paired != PLANNED_COMMON_CASES:
        suite.strict.failed += 1
        emit("FAIL", case="common-case-completeness", expected=PLANNED_COMMON_CASES, passed=paired)
    summary = {"planned_common_cases": PLANNED_COMMON_CASES, "common_strict_cases": paired,
               "strict_passed": suite.strict.passed, "strict_failed": suite.strict.failed,
               "policy_passed": suite.policy.passed, "policy_failed": suite.policy.failed,
               "observations": suite.observations, "results": suite.results}
    emit("SUMMARY", **summary)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return int(bool(suite.strict.failed or suite.policy.failed))


if __name__ == "__main__":
    raise SystemExit(main())
