#!/usr/bin/env python3
"""One-attempt DNS policy acceptance using private loopback-only fixtures.

Uses prebuilt Go/Rust binaries, synthetic DNS answers and temporary providers.
Readiness alone is polled. Every functional query, tunnel and refresh is sent
once. Go's background SERVFAIL retry and second-colon parsing differences are
separate observations with independent engine policy assertions.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import http.client
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

import dns_interop as dns
import rule_provider_interop as providers
from controller_interop import ConnectProxy, HeadOrigin, expect_status
from go_loopback import GoLoopbackBridge
from tcp_interop import EchoEndpoint, binary_path, emit, exchange, require

PLANNED_COMMON_CASES = 16
FAILURE_OBSERVATION_TIMEOUT = 2.0
FAILURE_SETTLE_WINDOW = .05


class PolicyUpstream(dns.Upstream):
    """Reuse the bounded DNS server, with identifiable group answers/ledger."""

    def __init__(self, address, *, failure=False):
        self.address = str(ipaddress.IPv4Address(address))
        self.failure = failure

    @property
    def endpoint(self):
        return f"127.0.0.1:{self.port}"

    def answer(self, request, transport):
        parsed = dns.parse_dns(request)
        require(len(parsed["questions"]) == 1, "fixture requires one question")
        name, qtype, _ = parsed["questions"][0]
        with self.lock:
            require(len(self.records) < 4096, "policy upstream ledger exceeded its bound")
            self.records.append((name, transport, qtype))
        if self.failure:
            return dns.reply(request, rcode=2)
        if qtype == 1:
            data = ipaddress.IPv4Address(self.address).packed
        elif qtype == 16:
            marker = self.address.encode("ascii")
            data = bytes([len(marker)]) + marker
        else:
            return dns.reply(request)
        return dns.reply(request, answers=[dns.resource(name, qtype, 60, data)])


def configuration(main, disabled, catalog, policy, *, dns_options=None, rules=None, proxies=None):
    config = providers.configuration(main, disabled, catalog, rules or ["MATCH,DIRECT"])
    config["dns"].update({
        "nameserver-policy": policy,
        "fallback-filter": {"geoip": False, "ipcidr": [], "domain": []},
    })
    config["dns"].update(dns_options or {})
    if proxies:
        config["proxies"] = proxies
    return config


def wait_dns(candidate, engine):
    deadline = time.monotonic() + 15
    port = int(candidate.config["dns"]["listen"].rsplit(":", 1)[1])
    while time.monotonic() < deadline:
        require(candidate.process.poll() is None, "candidate exited before DNS readiness")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.1):
                if engine != "go":
                    return port
                # Go binds UDP asynchronously after TCP. Observe readiness;
                # never send a functional DNS request as a startup probe.
                with Path(candidate.output.name).open("rb") as capture:
                    log = capture.read(1024 * 1024 + 1)
                require(len(log) <= 1024 * 1024, "startup capture exceeds its bound")
                if b"DNS server(UDP) listening at:" in log:
                    return port
        except OSError:
            pass
        time.sleep(.02)
    raise AssertionError("candidate DNS listener did not become ready")


@contextmanager
def session(engine, binary, directory, main, disabled, catalog, policy, expected, **options):
    config = configuration(main, disabled, catalog, policy, **options)
    if engine == "go":
        config["log-level"] = "info"
    with providers.ProviderCandidate(engine, binary, config, directory) as candidate:
        providers.ready(candidate, expected)
        candidate.dns_port = wait_dns(candidate, engine)
        with GoLoopbackBridge(config["mixed-port"]) as bridge:
            candidate.tunnel_port = bridge.port
            yield candidate


def assert_selected(candidate, name, expected, others=(), *, qtype=1):
    before = {upstream: upstream.count(name) for upstream in (expected, *others)}
    response = dns.query(candidate.dns_port, name, qtype)
    require(response["rcode"] == 0, "policy DNS query failed")
    answers = response["answers"]
    require(len(answers) == 1 and answers[0]["type"] == qtype, "policy answer type/count differs")
    wanted = expected.address if qtype == 1 else [expected.address.encode("ascii")]
    require(answers[0]["data"] == wanted, "policy selected the wrong endpoint group")
    require(expected.count(name) - before[expected] == 1, "selected DNS query was missing or repeated")
    for upstream in others:
        require(upstream.count(name) == before[upstream], "policy leaked into another upstream group")
    return response


def observe_failed_queries(engine, name, upstreams, before):
    require(engine in {"rust", "go"}, "unknown policy failure engine")
    # Go Resolver.exchangeWithoutCache schedules one background DoChan after
    # an unshared SERVFAIL error. Rust retains its no-retry contract.
    expected = 1 if engine == "rust" else 2
    def snapshot():
        return [upstream.count(name) - baseline for upstream, baseline in zip(upstreams, before)]
    immediate = snapshot()
    counts = immediate
    deadline = time.monotonic() + FAILURE_OBSERVATION_TIMEOUT
    settled_at = None
    error = None
    while True:
        now = time.monotonic()
        if counts[1:] != [0, 0]:
            break
        if counts[0] > expected:
            error = "policy upstream exceeded its exact attempt count"
            break
        if counts[0] == expected:
            if settled_at is None:
                settled_at = now + FAILURE_SETTLE_WINDOW
            if now >= settled_at:
                break
        if now >= deadline:
            error = "policy upstream did not reach and settle its exact attempt count before the observation deadline"
            break
        # Only inspect fixture state: never resend the functional DNS request.
        remaining = min(deadline, settled_at if settled_at is not None else deadline) - now
        time.sleep(min(.01, remaining))
        counts = snapshot()
    return {"expected_attempts": expected, "immediate": immediate,
            "settled": counts, "observation_error": error}


def assert_failed(candidate, name, failed, main, fallback, qtype, *, engine):
    require(engine in {"rust", "go"}, "unknown policy failure engine")
    upstreams = failed, main, fallback
    before = [upstream.count(name) for upstream in upstreams]
    response = dns.query(candidate.dns_port, name, qtype)
    require(response["rcode"] == 2 and not response["answers"], "policy failure did not remain SERVFAIL")
    observation = observe_failed_queries(engine, name, upstreams, before)
    require(observation["settled"][1:] == [0, 0],
            "policy failure fell through to main/fallback")
    return {"client_queries": 1, **observation}


def assert_failure_attempts(observation):
    require(observation["client_queries"] == 1, "functional policy query was repeated")
    require(observation["observation_error"] is None,
            observation["observation_error"] or "invalid policy count observation")
    require(observation["settled"][0] == observation["expected_attempts"],
            "policy upstream did not use its exact engine-specific attempt count")


def assert_tunnel(candidate, host, echo, selected, others=()):
    before = {upstream: upstream.count(host) for upstream in (selected, *others)}
    exchange(candidate.tunnel_port, "http", echo.port, host=host, expected=True)
    require(selected.count(host) - before[selected] == 1, "address resolver missed or repeated the policy query")
    for upstream in others:
        require(upstream.count(host) == before[upstream], "address resolver used the wrong role/group")


def run_static(suite, engine, binary, root, main, disabled, groups):
    exact, wildcard, recursive, plus = groups
    catalog = {
        "divider": {"type": "inline", "behavior": "domain", "payload": ["never.synthetic.test"]},
        "domain": {"type": "inline", "behavior": "domain", "payload": ["domain.policy.test"]},
        "classical": {"type": "inline", "behavior": "classical", "payload": ["DOMAIN,classical.policy.test"]},
        "tcp": {"type": "inline", "behavior": "classical", "payload": ["NETWORK,TCP"]},
    }
    policy = {
        ".precedence.test": [recursive.endpoint],
        "*.precedence.test": [wildcard.endpoint],
        "literal.precedence.test": [exact.endpoint],
        "+.apex.test": [plus.endpoint],
        "*.backtrack.test": [wildcard.endpoint],
        "a.foo.backtrack.test": [exact.endpoint],
        "+.order.test": [recursive.endpoint],
        "+.empty.test": [recursive.endpoint],
        "next.empty.test": [],
        "main.empty.test": [],
        "rule-set:divider": [exact.endpoint],
        "early.order.test": [exact.endpoint],
        "next.empty.test,next-alias.test": [plus.endpoint],
        "rule-set:domain": [exact.endpoint],
        "rule-set:classical": [wildcard.endpoint],
    }
    with session(engine, binary, root / "static", main, disabled, catalog, policy,
                 {name: 1 for name in catalog}) as candidate:
        cases = [
            ("literal-priority", "literal.precedence.test", exact),
            ("single-wildcard-priority", "other.precedence.test", wildcard),
            ("recursive-dot-depth", "a.b.precedence.test", recursive),
            ("plus-includes-apex", "apex.test", plus),
            ("incomplete-literal-backtracks", "foo.backtrack.test", wildcard),
            ("earlier-domain-block-wins", "early.order.test", recursive),
            ("empty-exact-continues-next-block", "next.empty.test", plus),
            ("empty-exact-continues-main", "main.empty.test", main),
            ("domain-rule-set", "domain.policy.test", exact),
            ("classical-host-domain", "classical.policy.test", wildcard),
        ]
        for label, name, selected in cases:
            others = tuple(upstream for upstream in (main, *groups) if upstream is not selected)
            suite.case(engine, label, lambda name=name, selected=selected, others=others:
                       assert_selected(candidate, name, selected, others))
    # A metadata-only classical rule matches the zero-value TCP DNS context.
    with session(engine, binary, root / "host-only", main, disabled, {"tcp": catalog["tcp"]},
                 {"rule-set:tcp": [exact.endpoint]}, {"tcp": 1}) as candidate:
        suite.case(engine, "classical-host-only-default-tcp", lambda:
                   assert_selected(candidate, "context.policy.test", exact, (main,)))


def run_failure(suite, engine, binary, root, main, disabled, failed, fallback):
    with session(engine, binary, root / "failure", main, disabled, {},
                 {"+.failure.policy.test": [failed.endpoint]}, {},
                 dns_options={"fallback": [fallback.endpoint]}) as candidate:
        for qtype, label in [(1, "a"), (16, "txt")]:
            observation = suite.case(engine, "policy-failure-" + label, lambda qtype=qtype, label=label:
                       assert_failed(candidate, label + ".failure.policy.test", failed, main, fallback, qtype, engine=engine))
            if observation is not None:
                name = "policy-failure-" + label + "-upstream-attempts"
                suite.observe(engine, name, observation)
                suite.policy.case(engine + "/" + name, lambda observation=observation:
                                  assert_failure_attempts(observation))


def run_roles(suite, engine, binary, root, main, disabled, policy_group, loopback, echo):
    with HeadOrigin() as origin, ConnectProxy(origin.port) as hop:
        catalog = [{"name": "hop", "type": "http", "server": "proxy.role.test", "port": hop.port}]
        with session(engine, binary, root / "roles", main, disabled, {},
                     {"proxy.role.test": [policy_group.endpoint]}, {},
                     dns_options={"proxy-server-nameserver": [main.endpoint],
                                  "proxy-server-nameserver-policy": {"proxy.role.test": [loopback.endpoint]}},
                     rules=["MATCH,hop"], proxies=catalog) as candidate:
            def isolated_roles():
                assert_selected(candidate, "proxy.role.test", policy_group, (main, loopback))
                before = loopback.count("proxy.role.test")
                connection = http.client.HTTPConnection("127.0.0.1", candidate.tunnel_port, timeout=2)
                try:
                    connection.request("GET", f"http://127.0.0.1:{origin.port}/data",
                                       headers={"Connection": "close"})
                    with connection.getresponse() as response:
                        require(response.status == 200 and response.read(65537) == b"controller-data-path",
                                "proxy role did not forward the controlled HTTP response")
                finally:
                    connection.close()
                require(loopback.count("proxy.role.test") - before == 1, "proxy role reused the main role policy/cache")
                require(main.count("proxy.role.test") == 0, "proxy role bypassed its policy")
                require(hop.count() == 1, "proxy role did not reach the controlled proxy")
                require(origin.records() == [("GET", "/data")], "proxy role lost or repeated the origin request")
            suite.case(engine, "same-endpoint-role-policy-isolation", isolated_roles)
    with session(engine, binary, root / "direct", main, disabled, {},
                 {"direct.role.test": [loopback.endpoint]}, {},
                 dns_options={"direct-nameserver": [main.endpoint],
                              "direct-nameserver-follow-policy": True}) as candidate:
        suite.case(engine, "direct-follow-policy", lambda:
                   assert_tunnel(candidate, "direct.role.test", echo, loopback, (main,)))


def run_dynamic(suite, engine, binary, root, main, disabled, loopback, echo):
    directory = root / "dynamic"
    source = providers.write_source(directory, "dynamic.txt", b"old.dynamic.policy.test\n")
    catalog = {"p": {"type": "file", "behavior": "domain", "format": "text", "path": source.name}}
    with session(engine, binary, directory, main, disabled, catalog,
                 {"rule-set:p": [loopback.endpoint]}, {"p": 1},
                 dns_options={"direct-nameserver": [main.endpoint],
                              "direct-nameserver-follow-policy": True}) as candidate:
        def update():
            assert_selected(candidate, "old.dynamic.policy.test", loopback, (main,))
            providers.write_source(directory, source.name,
                                   b"dns-new.dynamic.policy.test\nflow-new.dynamic.policy.test\n")
            # PUT forces a read; acceptance never waits for or assumes a watcher.
            expect_status(providers.api(candidate, "PUT", "/providers/rules/p"), 204)
            assert_selected(candidate, "dns-new.dynamic.policy.test", loopback, (main,))
            assert_tunnel(candidate, "flow-new.dynamic.policy.test", echo, loopback, (main,))
        suite.case(engine, "provider-update-service-and-address-resolver", update)


def run_colon_observation(suite, engine, binary, root, main, disabled, selected):
    catalog = {name: {"type": "inline", "behavior": "domain", "payload": [domain]}
               for name, domain in [("left", "unused.test"), ("right", "colon.policy.test"),
                                    ("right:suffix", "other.test")]}
    with session(engine, binary, root / "colon-observation", main, disabled, catalog,
                 {"rule-set:left,right:suffix": [selected.endpoint]}, {name: 1 for name in catalog}) as candidate:
        # Go truncates the second colon in its legacy comma parser; Rust keeps
        # the complete configured provider name. This is not a common pass.
        expected = selected if engine == "go" else main
        result = assert_selected(candidate, "colon.policy.test", expected,
                                 (main if expected is selected else selected,))
        suite.observe(engine, "comma-second-colon-provider-name", result["answers"][0]["data"])
        suite.policy.case(engine + "/second-colon-name-policy", lambda:
                          require(result["answers"][0]["data"] == expected.address,
                                  "known second-colon policy changed"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", "--rust-bin", required=True, type=binary_path)
    parser.add_argument("--go-binary", "--go-bin", required=True, type=binary_path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    suite = providers.Suite()
    emit("SCOPE", real_nodes=False, subscriptions=False, request_retries=0,
         endpoints="synthetic loopback DNS/controller/proxy/echo", readiness_polling=True)
    with tempfile.TemporaryDirectory(prefix="mihomo-dns-policy-interop-") as temporary:
        for engine, binary in [("go", args.go_binary), ("rust", args.rust_binary)]:
            try:
                with ExitStack() as stack:
                    main_upstream = stack.enter_context(PolicyUpstream("127.0.0.2"))
                    groups = [stack.enter_context(PolicyUpstream(f"192.0.2.{i}")) for i in range(31, 35)]
                    # Even a buggy role-cache leak must stay on loopback when
                    # this answer is subsequently used for a real connection.
                    role_policy = stack.enter_context(PolicyUpstream("127.0.0.3"))
                    loopback = stack.enter_context(PolicyUpstream("127.0.0.1"))
                    failed = stack.enter_context(PolicyUpstream("192.0.2.40", failure=True))
                    fallback = stack.enter_context(PolicyUpstream("192.0.2.41"))
                    echo = stack.enter_context(EchoEndpoint())
                    disabled = stack.enter_context(socket.socket())
                    disabled.bind(("127.0.0.1", 0))
                    port, root = disabled.getsockname()[1], Path(temporary) / engine
                    run_static(suite, engine, binary, root, main_upstream, port, groups)
                    run_failure(suite, engine, binary, root, main_upstream, port, failed, fallback)
                    run_roles(suite, engine, binary, root, main_upstream, port, role_policy, loopback, echo)
                    run_dynamic(suite, engine, binary, root, main_upstream, port, loopback, echo)
                    run_colon_observation(suite, engine, binary, root, main_upstream, port, groups[0])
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
