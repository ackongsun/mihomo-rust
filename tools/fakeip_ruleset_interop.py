#!/usr/bin/env python3
"""One-attempt Fake-IP rule-set checks against supplied Go/Rust binaries.

Providers are referenced only by DNS filters. Owned file/HTTP/DNS fixtures and
SOCKS route markers never contact real nodes. Go-only preflight is separate
from paired acceptance, which consumes its --go-baseline JSON. Same-name
answer-cache observations are never counted as common passes. Readiness polls,
functional requests do not retry.

The memory-only reload pool comparison is engine-specific: pinned Go reuses an
address and its old reverse marker changes to MISS; Rust must keep allocations
distinct and both reverse routes intact. This does not cover persistent pools.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import copy
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

import dns_policy_interop as policy
import fakeip_geosite_interop as fake
import rule_provider_interop as providers
from controller_interop import expect_status, fixture_environment, request
from go_loopback import GoLoopbackBridge
from tcp_interop import START_TIMEOUT, binary_path, emit, require

MODES = ("blacklist", "whitelist")
CONTRACT_VERSION = "fakeip-ruleset-v2-memory-pool-policy"
RELOAD_COMMON = "reload/filter-preallocation-reverse"
CACHE_OBSERVATIONS = ("same-name/initial-real", "same-name/initial-fake")
RELOAD_OBSERVATION = "reload/memory-pool-reuse"
BASELINE_OBSERVATIONS = (*CACHE_OBSERVATIONS, RELOAD_OBSERVATION)
MAX_DIAGNOSTIC_TAIL = 64 * 1024
ERRORS = (AssertionError, OSError, ValueError, KeyError, http.client.HTTPException,
          subprocess.SubprocessError)


def inline(behavior, payload):
    return {"type": "inline", "behavior": behavior, "payload": payload}


def static_groups():
    def group(name, catalog, probes, *, filters=None, files=None, counts=None):
        return {"name": name, "providers": catalog, "probes": probes,
                "filters": filters or ["rule-set:p"], "files": files or {},
                "counts": counts or {key: len(value["payload"]) for key, value in catalog.items()}}
    groups = [
        group("domain-text", {"p": {"type": "file", "behavior": "domain", "format": "text", "path": "domain.rules"}},
              [("hit.domain.ruleset.test", True), ("miss.domain.ruleset.test", False)],
              files={"domain.rules": b"hit.domain.ruleset.test\n"}, counts={"p": 1}),
        group("domain-mrs", {"p": {"type": "file", "behavior": "domain", "format": "mrs", "path": "domain.mrs"}},
              [("www.only.test", True), ("include.test", True), ("miss.ruleset.test", False)],
              files={"domain.mrs": providers.load_fixture("domain")}, counts={"p": 8}),
        group("classical-domain-ip", {"p": {"type": "file", "behavior": "classical", "format": "text", "path": "classical.rules"}},
              [("hit.classical.ruleset.test", True), ("ip-only.classical.ruleset.test", False)],
              files={"classical.rules": b"DOMAIN,hit.classical.ruleset.test\nIP-CIDR,192.0.2.0/24\n"}, counts={"p": 2}),
        group("empty-domain", {"p": inline("domain", [])}, [("empty.ruleset.test", False)]),
        group("raw-case-or", {"Case": inline("domain", ["upper.ruleset.test"]),
                              "case": inline("domain", ["lower.ruleset.test"])},
              [("upper.ruleset.test", True), ("lower.ruleset.test", True), ("neither.ruleset.test", False)],
              filters=["RuLe-SeT:Case,case"]),
        group("literal-bang-at-colon-cutoff", {
            "!literal@tag": inline("domain", ["literal.ruleset.test"]),
            "分类": inline("domain", ["unicode.ruleset.test"])},
              [("literal.ruleset.test", True), ("unicode.ruleset.test", True), ("miss.literal.ruleset.test", False)],
              filters=["rule-set:!literal@tag,分类:ignored,not-ref"]),
    ]
    for name, rule, matched in [
        ("tcp", "NETWORK,TCP", True), ("udp", "NETWORK,UDP", False),
        ("dst-zero", "DST-PORT,0", True), ("src-zero", "SRC-PORT,0", True),
        ("in-zero", "IN-PORT,0", True),
    ]:
        groups.append(group("classical-" + name, {"p": inline("classical", [rule])},
                            [(name + ".metadata.ruleset.test", matched)]))
    return groups


def negative_groups():
    return [
        {"name": "missing-provider", "providers": {}, "filters": ["rule-set:missing"]},
        {"name": "ipcidr-provider", "providers": {"p": inline("ipcidr", ["0.0.0.0/0"])}, "filters": ["rule-set:p"]},
        {"name": "raw-case-missing", "providers": {"Case": inline("domain", [])}, "filters": ["rule-set:case"]},
        {"name": "literal-at-missing", "providers": {"literal": inline("domain", [])}, "filters": ["rule-set:literal@tag"]},
        {"name": "literal-bang-missing", "providers": {"literal": inline("domain", [])}, "filters": ["rule-set:!literal"]},
    ]


def planned_groups():
    result = {f"static/{mode}/{group['name']}" for group in static_groups() for mode in MODES}
    result.update({f"http/{mode}/add-remove" for mode in MODES})
    result.update({"http/warm-cache-no-fetch", "http/failure-preserves-filter", RELOAD_COMMON})
    return result


def oracle_digest():
    groups = []
    for group in static_groups():
        groups.append({**{key: value for key, value in group.items() if key != "files"},
                       "files_sha256": {name: hashlib.sha256(body).hexdigest()
                                        for name, body in group["files"].items()}})
    descriptor = {"contract_version": CONTRACT_VERSION, "common_labels": sorted(planned_groups()),
                  "static": groups, "negative_configurations": negative_groups(),
                  # Also pin dynamic/reload/cache oracles without duplicating their code in a descriptor.
                  "tool_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    return hashlib.sha256(json.dumps(descriptor, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def configuration(main, disabled, catalog, mode, filters, *, rules=None, proxies=None):
    require(mode in MODES, "unsupported fixture mode")
    config = providers.configuration(main, disabled, catalog, rules or ["MATCH,DIRECT"])
    config["dns"].update({"enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
                          "fake-ip-ttl": 1, "fake-ip-filter-mode": mode, "fake-ip-filter": filters,
                          "fallback-filter": {"geoip": False, "ipcidr": [], "domain": []}})
    config.update({"find-process-mode": "off", "ntp": {"enable": False}})
    if proxies:
        config["proxies"] = proxies
    require(not any(rule.startswith("RULE-SET,") for rule in config["rules"]),
            "provider routing would hide filter-only initialization")
    return config


@contextmanager
def session(engine, binary, directory, config, counts):
    config = copy.deepcopy(config)
    if engine == "go":
        config["log-level"] = "info"
    with providers.ProviderCandidate(engine, binary, config, directory) as candidate:
        providers.ready(candidate, counts)
        candidate.dns_port = policy.wait_dns(candidate, engine)
        with GoLoopbackBridge(config["mixed-port"]) as bridge:
            candidate.tunnel_port = bridge.port
            yield candidate


def reject_configuration(binary, directory, config):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
    result = subprocess.run([str(binary), "-d", str(directory)], cwd=directory,
                            env=fixture_environment(), stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=START_TIMEOUT, check=False)
    require(result.returncode == 1, "configuration rejection must exit normally with status one")
    return {"category": "negative-configuration", "exit_code": result.returncode,
            "functional_queries": 0}


class Suite:
    def __init__(self):
        self.results = {}
        self.evidence = {}
        self.observations = {}
        self.lifecycle_failures = {}
        self.observation_failures = {}

    def case(self, engine, label, operation, *, category="common"):
        key = category + "/" + label
        try:
            value = operation()
        except ERRORS as error:
            passed = False
            value = fake.geosite.error_evidence(error)
        else:
            passed = True
        self.results.setdefault(engine, {})[key] = passed
        self.evidence.setdefault(engine, {})[key] = value
        emit("PASS" if passed else "FAIL", engine=engine, case=label, category=category,
             counted_as_common=category == "common", evidence=value)
        return value if passed else None

    def observe(self, engine, label, value):
        self.observations.setdefault(label, {})[engine] = value
        emit("OBSERVATION", engine=engine, case=label, counted_as_strict_pass=False, evidence=value)

    def summary(self, planned, negatives, *, go_only):
        def passed(engine, category, names):
            return sum(self.results.get(engine, {}).get(category + "/" + name, False) for name in names)
        def paired(category, names):
            return 0 if go_only else sum(all(self.results.get(engine, {}).get(category + "/" + name, False)
                                            for engine in ("go", "rust")) for name in names)
        common, rejected = paired("common", planned), paired("negative-configuration", negatives)
        reload = {"reload/noncollision-stable-reverse"} if RELOAD_COMMON in planned and not go_only else set()
        go_reload = {RELOAD_OBSERVATION} if RELOAD_COMMON in planned else set()
        return {"contract_version": CONTRACT_VERSION,
                "oracle_sha256": oracle_digest(), "planned_common_labels": sorted(planned),
                "planned_common_groups": len(planned), "strict_common_passed": common,
                "strict_common_failed": 0 if go_only else len(planned) - common,
                "per_engine_strict_passed": sum(passed(engine, "common", planned) for engine in self.results),
                "go_observed_passed": passed("go", "common", planned),
                "go_observed_failed": len(planned) - passed("go", "common", planned),
                "planned_negative_configurations": len(negatives),
                "negative_configuration_common_passed": rejected,
                "negative_configuration_common_failed": 0 if go_only else len(negatives) - rejected,
                "negative_configuration_engine_passed": sum(passed(engine, "negative-configuration", negatives)
                                                            for engine in self.results),
                "go_negative_configuration_failed": len(negatives) - passed("go", "negative-configuration", negatives),
                "planned_rust_policy_cases": len(reload),
                "rust_policy_passed": passed("rust", "rust-policy", reload),
                "rust_policy_failed": len(reload) - passed("rust", "rust-policy", reload),
                "go_reload_observation_passed": passed("go", "go-observation", go_reload),
                "go_reload_observation_failed": len(go_reload) - passed("go", "go-observation", go_reload),
                "lifecycle_failures": self.lifecycle_failures, "observation_failures": self.observation_failures,
                "results": self.results, "case_evidence": self.evidence, "observations": self.observations,
                "go_only": go_only, "cache_publication_compared_as_common": False,
                "scope": {"functional_retries": 0, "synthetic_only": True,
                          "provider_references": "DNS fake-ip-filter only; no RULE-SET routing",
                          "negative_configuration_unit": "startup rejection, separate from DNS cases",
                          "common_unit": "paired scenario groups; each group may contain multiple wire assertions",
                          "reload_common": "new filter, old reverse before a fresh allocation, fresh legal Fake-IP",
                          "reload_rust_policy": "no collision; old reverse HIT and fresh reverse MISS after allocation",
                          "reload_go_observation": "store-fake-ip:false only; address reused, old reverse MISS; original noncollision invariant false",
                          "excluded": ["rule filter mode", "OpenWrt device acceptance", "real subscriptions/nodes",
                                       "same-name cache publication equivalence", "incompatible pool migration"]}}


def check_probes(candidate, probes, mode, main, other):
    return [{"host": host, "matched": matched,
             **fake.assert_dns(candidate, host, main, other,
                               "fake" if fake.should_fake(mode, matched) else "real")}
            for host, matched in probes]


def run_static(suite, engine, binary, root, main, other, disabled):
    for group in static_groups():
        for mode in MODES:
            directory = root / (mode + "-" + group["name"])
            paths = [providers.write_source(directory, name, body) for name, body in group["files"].items()]
            before = {path.name: providers.fingerprint(path) for path in paths}
            config = configuration(main, disabled, group["providers"], mode, group["filters"])
            with session(engine, binary, directory, config, group["counts"]) as candidate:
                def check():
                    evidence = check_probes(candidate, group["probes"], mode, main, other)
                    require(before == {path.name: providers.fingerprint(path) for path in paths},
                            "candidate rewrote an owned file-provider source")
                    return {"queries": evidence, "source_unchanged": True}
                suite.case(engine, f"static/{mode}/{group['name']}", check)


def http_catalog(origin):
    return {"p": {"type": "http", "behavior": "domain", "format": "text", "path": "cache.rules",
                  "interval": 0, "url": f"http://127.0.0.1:{origin.port}/rules"}}


def publish(candidate, origin, directory, body, *, requests, count):
    origin.set(200, body)
    expect_status(providers.api(candidate, "PUT", "/providers/rules/p"), 204)
    require(providers.view(candidate)["ruleCount"] == count, "published provider rule count differs")
    require(providers.read_source(directory / "cache.rules") == body, "published cache bytes differ")
    require(origin.count() == requests, "provider refresh was omitted or retried")


def run_dynamic(suite, engine, binary, root, main, other, disabled):
    initial = b"initial.dynamic.ruleset.test\nremoved.dynamic.ruleset.test\nrestored.dynamic.ruleset.test\n"
    changed = b"added.dynamic.ruleset.test\n"
    for mode in MODES:
        directory = root / ("dynamic-" + mode)
        with providers.RuleOrigin(initial) as origin:
            config = configuration(main, disabled, http_catalog(origin), mode, ["rule-set:p"])
            with session(engine, binary, directory, config, {"p": 3}) as candidate:
                def check():
                    require(origin.count() == 1, "cold HTTP provider was not fetched exactly once")
                    evidence = check_probes(candidate, [("initial.dynamic.ruleset.test", True)], mode, main, other)
                    publish(candidate, origin, directory, changed, requests=2, count=1)
                    evidence += check_probes(candidate, [("added.dynamic.ruleset.test", True),
                                                         ("removed.dynamic.ruleset.test", False)], mode, main, other)
                    publish(candidate, origin, directory, initial, requests=3, count=3)
                    evidence += check_probes(candidate, [("restored.dynamic.ruleset.test", True),
                                                         ("new-miss.dynamic.ruleset.test", False)], mode, main, other)
                    return {"queries": evidence, "provider_requests": origin.count(), "fresh_names_each_phase": True}
                suite.case(engine, f"http/{mode}/add-remove", check)


def run_cache_and_failure(suite, engine, binary, root, main, other, disabled):
    warm = b"warm.cache.ruleset.test\n"
    directory = root / "warm-cache"
    path = providers.write_source(directory, "cache.rules", warm)
    path.chmod(0o644)
    with providers.RuleOrigin(b"unselected.ruleset.test\n") as origin:
        origin.set(500, b"unavailable")
        config = configuration(main, disabled, http_catalog(origin), "blacklist", ["rule-set:p"])
        with session(engine, binary, directory, config, {"p": 1}) as candidate:
            def check_warm():
                queries = check_probes(candidate, [("warm.cache.ruleset.test", True),
                                                   ("miss.warm.ruleset.test", False)], "blacklist", main, other)
                require(origin.count() == 0 and providers.read_source(path) == warm,
                        "warm interval-zero provider unexpectedly fetched or replaced cache")
                return {"queries": queries, "provider_requests": 0}
            suite.case(engine, "http/warm-cache-no-fetch", check_warm)
    body = b"before.failure.ruleset.test\nafter.failure.ruleset.test\n"
    directory = root / "failed-refresh"
    with providers.RuleOrigin(body) as origin:
        config = configuration(main, disabled, http_catalog(origin), "blacklist", ["rule-set:p"])
        with session(engine, binary, directory, config, {"p": 2}) as candidate:
            def check_failure():
                queries = check_probes(candidate, [("before.failure.ruleset.test", True)], "blacklist", main, other)
                before = providers.view(candidate)
                origin.set(500, b"unavailable")
                expect_status(providers.api(candidate, "PUT", "/providers/rules/p"), 503)
                after = providers.view(candidate)
                require(before == after and providers.read_source(directory / "cache.rules") == body,
                        "failed refresh changed provider metadata or cache")
                require(origin.count() == 2, "failed provider refresh was omitted or retried")
                queries += check_probes(candidate, [("after.failure.ruleset.test", True)], "blacklist", main, other)
                return {"queries": queries, "provider_requests": 2, "metadata_cache_preserved": True}
            suite.case(engine, "http/failure-preserves-filter", check_failure)


def reload_step(stage, operation, trace):
    entry = {"stage": stage, "state": "entered"}
    trace.append(entry)
    emit("DIAGNOSTIC", case=RELOAD_COMMON, **entry)
    try:
        result = operation()
    except ERRORS as error:
        raise fake.geosite.CaseFailure("reload-stage-failed", stage=stage,
                                      exception_type=type(error).__name__,
                                      cause=fake.geosite.error_evidence(error),
                                      trace=copy.deepcopy(trace)) from None
    entry["state"] = "completed"
    emit("DIAGNOSTIC", case=RELOAD_COMMON, **entry)
    return result


def capture_reload_log(candidate, diagnostics, engine):
    candidate.output.flush()
    with Path(candidate.output.name).open("rb") as source:
        source.seek(0, 2)
        size = source.tell()
        source.seek(max(0, size - MAX_DIAGNOSTIC_TAIL))
        raw = source.read(MAX_DIAGNOSTIC_TAIL)
    text = raw.decode("utf-8", errors="replace")
    text = text.replace(providers.TOKEN, "[synthetic-credential]")
    text = text.replace(str(candidate.directory), "[owned-directory]")
    retained = text.encode("utf-8")[-MAX_DIAGNOSTIC_TAIL:].decode("utf-8", errors="ignore").encode("utf-8")
    evidence = {"bytes": len(retained), "sha256": hashlib.sha256(retained).hexdigest(),
                "truncated": size > MAX_DIAGNOSTIC_TAIL,
                "capture_budget_exceeded": size > 1024 * 1024}
    if diagnostics is None:
        evidence["tail"] = retained.decode("utf-8")
    else:
        name = engine + "-reload-failure.log"
        with (diagnostics / name).open("xb") as target:
            target.write(retained)
        evidence["file"] = name
    return evidence


def observe_reverse_marker(candidate, address, main, other):
    before = fake.snapshot((main, other))
    with fake.geosite.connect(candidate.tunnel_port) as stream:
        response = fake.geosite.request_tunnel(stream, "socks5", address, 443, b"", half_close=False)
        fake.geosite.ensure(response["accepted"], "reload-reverse-observation-rejected")
        marker = fake.geosite.remaining(stream, allow_reset=True)
    labels = {b"RULESET-HIT": "HIT", b"RULESET-MISS": "MISS"}
    fake.geosite.ensure(marker in labels, "reload-reverse-observation-unknown-marker")
    counts = fake.query_counts((main, other), before, "", 1)
    fake.geosite.ensure(counts == {"main_queries": 0, "other_queries": 0, "unexpected_queries": 0},
                        "reload-reverse-observation-dns-leak", **counts)
    return {"marker": labels[marker], "client_tunnels": 1, **counts,
            "sink_domain_ledger_available": False}


def run_reload(suite, engine, binary, root, main, other, disabled, *, diagnostics=None):
    directory = root / "reload"
    providers.write_source(directory, "initial.rules", b"blocked.reload.ruleset.test\n")
    providers.write_source(directory, "replacement.rules", b"retained.reload.ruleset.test\n")
    with fake.geosite.geoip.RouteSink(b"RULESET-HIT") as hit, fake.geosite.geoip.RouteSink(b"RULESET-MISS") as miss:
        proxies = [{"name": name, "type": "socks5", "server": "127.0.0.1", "port": sink.port}
                   for name, sink in [("HIT", hit), ("MISS", miss)]]
        catalog = {"p": {"type": "file", "behavior": "domain", "format": "text", "path": "initial.rules"}}
        config = configuration(main, disabled, catalog, "blacklist", ["rule-set:p"],
                               rules=["DOMAIN,retained.reload.ruleset.test,HIT", "MATCH,MISS"], proxies=proxies)
        with session(engine, binary, directory, config, {"p": 1}) as candidate:
            trace = []
            def step(stage, operation):
                return reload_step(stage, operation, trace)
            def guarded(operation):
                try:
                    return operation()
                except ERRORS as error:
                    evidence = fake.geosite.error_evidence(error)
                    try:
                        capture = capture_reload_log(candidate, diagnostics, engine)
                    except ERRORS as capture_error:
                        capture = {"capture_error": type(capture_error).__name__}
                    raise fake.geosite.CaseFailure("reload-diagnostic-failure", failure=evidence,
                                                  owned_log=capture, trace=trace) from None
            def common():
                old = step("allocate-before", lambda:
                           fake.assert_dns(candidate, "retained.reload.ruleset.test", main, other, "fake"))
                step("reverse-before", lambda:
                     fake.assert_fake_tunnel(candidate, old["fake_address"], hit.marker, main, other))
                replacement = copy.deepcopy(config)
                replacement["rule-providers"]["p"]["path"] = "replacement.rules"
                def put():
                    response = request(candidate.api, "PUT", "/configs?force=false",
                                       body={"payload": json.dumps(replacement)})
                    fake.geosite.ensure(response.status == 204 and response.body == b"",
                                        "reload-config-receipt", http_status=response.status,
                                        body_bytes=len(response.body))
                step("put-config", put)
                step("provider-ready-after", lambda: providers.ready(candidate, {"p": 1}))
                step("dns-ready-after", lambda: policy.wait_dns(candidate, engine))
                changed = step("filter-after", lambda:
                               fake.assert_dns(candidate, "retained.reload.ruleset.test", main, other, "real"))
                retained = step("reverse-after", lambda:
                                fake.assert_fake_tunnel(candidate, old["fake_address"], hit.marker, main, other))
                fresh = step("allocate-after", lambda:
                             fake.assert_dns(candidate, "fresh.reload.ruleset.test", main, other, "fake"))
                return {"before": old, "after": changed, "old_reverse_before_fresh_allocation": retained,
                        "fresh": fresh, "trace": copy.deepcopy(trace), "same_listeners_range_and_filter_mode": True,
                        "postallocation_noncollision_compared_as_common": False}
            result = suite.case(engine, RELOAD_COMMON, lambda: guarded(common))
            if result is None:
                return
            old, fresh = result["before"], result["fresh"]
            addresses = {"old_address": old["fake_address"], "fresh_address": fresh["fake_address"],
                         "same_address": fresh["fake_address"] == old["fake_address"]}
            if engine == "rust":
                def stronger_policy():
                    # The original invariant remains mandatory for Rust.
                    step("allocation-distinct", lambda: fake.geosite.ensure(
                        fresh["fake_address"] != old["fake_address"], "reload-allocation-collision"))
                    old_reverse = step("reverse-after-allocation", lambda:
                                       observe_reverse_marker(candidate, old["fake_address"], main, other))
                    fake.geosite.ensure(old_reverse["marker"] == "HIT", "reload-rust-old-reverse-lost")
                    fresh_reverse = step("fresh-reverse-after-allocation", lambda:
                                         observe_reverse_marker(candidate, fresh["fake_address"], main, other))
                    fake.geosite.ensure(fresh_reverse["marker"] == "MISS", "reload-rust-fresh-reverse-wrong")
                    return {**addresses, "old_reverse": old_reverse, "fresh_reverse": fresh_reverse,
                            "profile_store_fake_ip": False}
                suite.case(engine, "reload/noncollision-stable-reverse", lambda: guarded(stronger_policy),
                           category="rust-policy")
            else:
                def fixed_go_observation():
                    old_reverse = step("reverse-after-allocation", lambda:
                                       observe_reverse_marker(candidate, old["fake_address"], main, other))
                    value = {**addresses, "old_reverse": old_reverse, "profile_store_fake_ip": False,
                             "original_noncollision_invariant": False, "compared_as_common": False}
                    step("go-memory-profile", lambda: validate_go_memory_pool(value))
                    return value
                observed = suite.case(engine, RELOAD_OBSERVATION, lambda: guarded(fixed_go_observation),
                                      category="go-observation")
                if observed is not None:
                    suite.observe(engine, RELOAD_OBSERVATION, observed)


def classify_answer(response, real_marker):
    require(response["rcode"] == 0 and len(response["answers"]) == 1 and
            response["answers"][0]["type"] == 1, "cache observation DNS response invalid")
    address = ipaddress.ip_address(response["answers"][0]["data"])
    if address in fake.FAKE_RANGE:
        return "fake"
    require(str(address) == real_marker, "cache observation reached an unexpected real destination")
    return "real"


def run_same_name_observations(suite, engine, binary, root, main, other, disabled):
    for initially_matched in [True, False]:
        label = "same-name/" + ("initial-real" if initially_matched else "initial-fake")
        host = ("real" if initially_matched else "fake") + ".publication.cache.ruleset.test"
        included, excluded = (host + "\n").encode("ascii"), b"unused.publication.ruleset.test\n"
        initial, changed = (included, excluded) if initially_matched else (excluded, included)
        directory = root / ("cache-real" if initially_matched else "cache-fake")
        with providers.RuleOrigin(initial) as origin:
            config = configuration(main, disabled, http_catalog(origin), "blacklist", ["rule-set:p"])
            with session(engine, binary, directory, config, {"p": 1}) as candidate:
                evidence = []
                for phase, body in [("initial", None), ("changed", changed), ("restored", initial)]:
                    if body is not None:
                        publish(candidate, origin, directory, body, requests=len(evidence) + 1, count=1)
                    before = fake.snapshot((main, other))
                    response = fake.dns.query(candidate.dns_port, host, 1)
                    counts = fake.query_counts((main, other), before, host, 1)
                    require(counts["other_queries"] == counts["unexpected_queries"] == 0 and
                            counts["main_queries"] <= 1, "cache observation leaked or repeated a DNS query")
                    evidence.append({"phase": phase, "answer": classify_answer(response, main.address),
                                     "client_queries": 1, **counts})
                suite.observe(engine, label, {"phases": evidence, "functional_retries": 0,
                                              "cache_cleared": False, "ttl_waited": False,
                                              "compared_as_common": False})


def validate_go_baseline(baseline, go_identity, planned_count, observations):
    require(baseline.get("contract_version") == CONTRACT_VERSION and
            baseline.get("go_only") is True and baseline.get("full_matrix_executed") is True and
            baseline.get("go_observed_failed") == 0 and
            baseline.get("go_negative_configuration_failed") == 0 and
            baseline.get("go_reload_observation_failed") == 0 and
            baseline.get("lifecycle_failures") == {} and baseline.get("observation_failures") == {},
            "Go baseline must be a successful independent preflight")
    require(baseline.get("binary_sha256", {}).get("go") == go_identity and
            baseline.get("planned_common_groups") == planned_count and
            baseline.get("planned_common_labels") == sorted(planned_groups()) and
            baseline.get("oracle_sha256") == oracle_digest(), "Go baseline binary, labels, or oracle differs")
    for label in BASELINE_OBSERVATIONS:
        before = baseline.get("observations", {}).get(label, {}).get("go")
        after = observations.get(label, {}).get("go")
        require(before is not None and before == after, "Go fixed observation differs from independent preflight")
        if label == RELOAD_OBSERVATION:
            validate_go_memory_pool(before)


def validate_go_memory_pool(value):
    require(isinstance(value, dict) and value.get("profile_store_fake_ip") is False and
            value.get("original_noncollision_invariant") is False and value.get("same_address") is True and
            value.get("compared_as_common") is False, "Go memory-pool observation scope changed")
    old, fresh = value.get("old_address"), value.get("fresh_address")
    require(isinstance(old, str) and old == fresh and ipaddress.ip_address(old) in fake.FAKE_RANGE,
            "Go memory-pool address-reuse observation changed")
    reverse = value.get("old_reverse", {})
    require(reverse.get("marker") == "MISS" and reverse.get("client_tunnels") == 1 and
            all(reverse.get(key) == 0 for key in ("main_queries", "other_queries", "unexpected_queries")) and
            reverse.get("sink_domain_ledger_available") is False,
            "Go memory-pool reverse observation changed")


def exit_status(summary):
    fields = ("strict_common_failed", "go_observed_failed", "negative_configuration_common_failed",
              "go_negative_configuration_failed", "rust_policy_failed", "go_reload_observation_failed",
              "lifecycle_failures", "observation_failures")
    return int(any(summary.get(field, 0) for field in fields))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--go-baseline", type=Path,
                        help="independent --go-only JSON summary; required for paired cache observations")
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--artifact-dir", type=Path)
    parser.add_argument("--diagnostics-dir", type=Path,
                        help="new owned directory retaining bounded redacted reload failure logs")
    parser.add_argument("--only-reload", action="store_true",
                        help="Go-only single-case diagnostic; never a full-matrix baseline")
    args = parser.parse_args(argv)
    if args.go_only == (args.rust_binary is not None):
        parser.error("supply --rust-binary, or --go-only without a Rust binary")
    if not args.go_only and args.go_baseline is None:
        parser.error("paired acceptance requires --go-baseline from independent Go-only preflight")
    if args.go_only and args.go_baseline is not None:
        parser.error("--go-only creates the baseline and does not consume --go-baseline")
    if args.only_reload and not args.go_only:
        parser.error("--only-reload is a Go-only diagnostic run")
    if args.json_output is not None and args.json_output.exists():
        parser.error("--json-output must name a new file")
    if args.artifact_dir is not None and args.artifact_dir.exists():
        parser.error("--artifact-dir must name a new directory")
    if args.diagnostics_dir is not None:
        if args.diagnostics_dir.exists():
            parser.error("--diagnostics-dir must name a new directory")
        args.diagnostics_dir.mkdir(parents=True)
    binaries = [("go", args.go_binary)] + ([] if args.go_only else [("rust", args.rust_binary)])
    identities = {engine: hashlib.sha256(binary.read_bytes()).hexdigest() for engine, binary in binaries}
    suite = Suite()
    planned = {RELOAD_COMMON} if args.only_reload else planned_groups()
    negatives = set() if args.only_reload else {group["name"] for group in negative_groups()}
    emit("SCOPE", contract_version=CONTRACT_VERSION, synthetic_only=True, functional_retries=0,
         implicit_build=False, implicit_download=False,
         planned_common_groups=len(planned), negative_configurations=len(negatives),
         provider_references="DNS filter only", cache_publication="independent observations")
    with tempfile.TemporaryDirectory(prefix="mihomo-fakeip-ruleset-") as temporary:
        for engine, binary in binaries:
            try:
                with fake.MarkerUpstream("192.0.2.41", "2001:db8::41") as main_upstream, \
                     fake.MarkerUpstream("192.0.2.42", "2001:db8::42") as other, socket.socket() as disabled:
                    disabled.bind(("127.0.0.1", 0))
                    port = disabled.getsockname()[1]
                    root = Path(temporary) / engine
                    for group in ([] if args.only_reload else negative_groups()):
                        config = configuration(main_upstream, port, group["providers"], "blacklist", group["filters"])
                        suite.case(engine, group["name"], lambda group=group, config=config:
                                   reject_configuration(binary, root / ("reject-" + group["name"]), config),
                                   category="negative-configuration")
                    if not args.only_reload:
                        run_static(suite, engine, binary, root, main_upstream, other, port)
                        run_dynamic(suite, engine, binary, root, main_upstream, other, port)
                        run_cache_and_failure(suite, engine, binary, root, main_upstream, other, port)
                    run_reload(suite, engine, binary, root, main_upstream, other, port,
                               diagnostics=args.diagnostics_dir)
                    if not args.only_reload:
                        try:
                            run_same_name_observations(suite, engine, binary, root, main_upstream, other, port)
                        except ERRORS as error:
                            suite.observation_failures[engine] = type(error).__name__
                            emit("FAIL", engine=engine, case="cache-observation-lifecycle", error_code=type(error).__name__)
            except ERRORS as error:
                suite.lifecycle_failures[engine] = type(error).__name__
                emit("FAIL", engine=engine, case="fixture-or-candidate-lifecycle", error_code=type(error).__name__)
    summary = suite.summary(planned, negatives, go_only=args.go_only)
    summary["binary_sha256"] = identities
    summary["full_matrix_executed"] = not args.only_reload
    summary["selection"] = "reload-only-diagnostic" if args.only_reload else "full"
    summary["go_observation_baseline_verified"] = None
    if args.go_baseline is not None:
        try:
            with args.go_baseline.open("rb") as source:
                raw = source.read(4 * 1024 * 1024 + 1)
            require(len(raw) <= 4 * 1024 * 1024, "Go baseline exceeds its fixture bound")
            baseline = json.loads(raw)
            validate_go_baseline(baseline, identities["go"], len(planned), suite.observations)
        except ERRORS as error:
            suite.observation_failures["go-baseline"] = type(error).__name__
            summary["go_observation_baseline_verified"] = False
            emit("FAIL", engine="go", case="observation-baseline-comparison", error_code=type(error).__name__)
        else:
            summary["go_observation_baseline_verified"] = True
    for engine, binary in binaries:
        require(hashlib.sha256(binary.read_bytes()).hexdigest() == identities[engine], "supplied binary changed during checks")
    emit("SUMMARY", **summary)
    fake.geosite.write_artifacts(summary, args.artifact_dir, args.json_output)
    return exit_status(summary)


if __name__ == "__main__":
    sys.exit(main())
