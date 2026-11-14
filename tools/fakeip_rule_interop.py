#!/usr/bin/env python3
"""Owned loopback Fake-IP rule-mode acceptance; independent Go baseline first.

Common groups, normal startup rejections, Rust profile/bounds/retention policies,
fixed Go observations and regex-profile discoveries have separate units.
No implicit build/download, real profile, functional retry or TTL/cache reset.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

import dns_interop as dns
import fakeip_geosite_interop as fake
import fakeip_ruleset_interop as shared
import geosite_interop as geosite
import rule_provider_interop as providers
from controller_interop import expect_status, request
from tcp_interop import binary_path, emit, require

CONTRACT_VERSION = "fakeip-rule-v2-ascii-regexp-profile"
GO_REVISION = "ac017cdd246ce8bd547653d927e7bf77d7ee73d5"
GO_SHA256 = "a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e"
RULE_TYPES = ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX",
              "DOMAIN-WILDCARD", "GEOSITE", "RULE-SET", "MATCH")
RELOAD_COMMON = "reload/filter-preallocation-reverse"
RELOAD_OBSERVATION = "reload/memory-pool-reuse"
BASELINE_OBSERVATIONS = ("cache/initial-real", "cache/initial-fake", RELOAD_OBSERVATION)
REGEX_BOUNDARY_CASES = (
    ("unicode-literal", r"^ſ\.discovery\.test$", "s.discovery.test"),
    ("unicode-final-sigma", r"^ς\.discovery\.test$", "s.discovery.test"),
    ("unicode-escape", r"^\u017F\.discovery\.test$", "s.discovery.test"),
    ("unicode-property", r"^\p{L}+\.discovery\.test$", "ascii.discovery.test"),
    ("conditional", r"^(a)?(?(1)a|b)\.discovery\.test$", "aa.discovery.test"),
    ("balancing", r"^(?<x>a)(?<-x>b)\.discovery\.test$", "ab.discovery.test"),
    ("forward-reference", r"^\1(a)\.discovery\.test$", "a.discovery.test"),
)
RUST_POLICIES = {"reload/noncollision-stable-reverse", "bounds/regex-source", "bounds/regex-count"} | {
    "regex-profile/" + name for name, _, _ in REGEX_BOUNDARY_CASES}
ERRORS = (AssertionError, OSError, ValueError, KeyError, http.client.HTTPException, subprocess.SubprocessError)


def group(name, filters, probes=(), *, catalog=None, files=None, counts=None, options=None):
    catalog = catalog or {}
    return {"name": name, "filters": filters,
            "probes": [{"host": host, "real": real, "qtype": 1} for host, real in probes],
            "providers": catalog, "files": files or {},
            "counts": counts if counts is not None else {name: len(item["payload"]) for name, item in catalog.items()},
            "options": options or {}}


def static_groups():
    domain = {"p": {"type": "file", "behavior": "domain", "format": "text", "path": "domain.rules"}}
    result = []
    types = [
        ("DOMAIN", "exact.rule.test", [("exact.rule.test", True), ("child.exact.rule.test", False)], {}, {}, {}),
        ("DOMAIN-SUFFIX", "suffix.rule.test", [("suffix.rule.test", True), ("a.b.suffix.rule.test", True), ("notsuffix.rule.test", False)], {}, {}, {}),
        ("DOMAIN-KEYWORD", "needle", [("hasneedle.rule.test", True), ("absent.rule.test", False)], {}, {}, {}),
        ("DOMAIN-REGEX", r"^re[0-9]+\.rule\.test$", [("re17.rule.test", True), ("xre17.rule.test", False)], {}, {}, {}),
        ("DOMAIN-WILDCARD", "*.wild.rule.test", [("a.wild.rule.test", True), ("miss.rule.test", False)], {}, {}, {}),
        ("GEOSITE", "FULL", [("full.synthetic.test", True), ("absent.synthetic.test", False)], {}, {}, {}),
        ("RULE-SET", "p", [("provider.rule.test", True), ("absent.rule.test", False)], domain, {"domain.rules": b"provider.rule.test\n"}, {"p": 1}),
        ("MATCH", "", [("unconditional.rule.test", True)], {}, {}, {}),
    ]
    for kind, payload, probes, catalog, files, counts in types:
        for action in ("real-ip", "fake-ip"):
            opposite = "fake-ip" if action == "real-ip" else "real-ip"
            first = kind + "," + (payload + "," if kind != "MATCH" else "") + action
            result.append(group("type/" + kind + "/" + action, [first, "MATCH," + opposite],
                                [(host, matched if action == "real-ip" else not matched) for host, matched in probes],
                                catalog=catalog, files=files, counts=counts))
    for first, second, real in [("real-ip", "fake-ip", True), ("fake-ip", "real-ip", False)]:
        result.append(group("order/" + first, ["DOMAIN-SUFFIX,overlap.rule.test," + first,
            "DOMAIN,hit.overlap.rule.test," + second, "MATCH," + second], [("hit.overlap.rule.test", real)]))
    result += [
        group("default/empty", [], [("empty.rule.test", False)]),
        group("default/miss", ["DOMAIN,unused.rule.test,real-ip"], [("miss.rule.test", False)]),
        group("params/domain", ["DOMAIN,params.rule.test,real-ip,no-resolve,src", "MATCH,fake-ip"], [("params.rule.test", True)]),
        group("params/match-extras", ["MATCH,real-ip,ignored"], [("extras.rule.test", True)]),
        group("params/trim-case", [" dOmAiN , trim.rule.test , REAL-IP , ignored ", "MATCH,fake-ip"], [("trim.rule.test", True)]),
    ]
    for kind, payload, lower, upper in [
        ("DOMAIN", "MiXeD.case.test", "mixed.case.test", "MIXED.case.test"),
        ("DOMAIN-SUFFIX", "SuFfIx.case.test", "child.suffix.case.test", "child.SUFFIX.case.test"),
        ("DOMAIN-KEYWORD", "NeEdLe", "hasneedle.case.test", "hasNEEDLE.case.test"),
        ("DOMAIN-WILDCARD", "*.WiLd.case.test", "child.wild.case.test", "child.WILD.case.test"),
        ("DOMAIN-REGEX", r"^(?:lower|upper)\.regex\.test$", "lower.regex.test", "UPPER.regex.test"),
    ]:
        # Separate names have distinct cache keys even when a real answer is cached.
        result.append(group("wire-case/" + kind, [f"{kind},{payload},real-ip", "MATCH,fake-ip"],
                            [(lower, True), (upper, kind == "DOMAIN-REGEX")]))
    for name, pattern, probes in [
        ("backref", r"^[xy]\.(a)\1\.backref\.test$", [("x.aa.backref.test", True), ("x.ab.backref.test", False), ("y.aA.backref.test", True)]),
        ("lookahead", r"^(?=ok\.)ok\.look\.test$", [("ok.look.test", True), ("no.look.test", False)]),
        ("negative-lookahead", r"^(?!bad\.)[a-z]+\.look\.test$", [("good.look.test", True), ("bad.look.test", False)]),
        ("lookbehind", r"(?<=^ok\.)look\.test$", [("ok.look.test", True), ("bad.look.test", False)]),
        ("negative-lookbehind", r"(?<!bad\.)look\.test$", [("good.look.test", True), ("bad.look.test", False)]),
        ("comma", r"^a{1, 2}\.comma\.test$", [("a.comma.test", True), ("aa.comma.test", True), ("aaa.comma.test", False)]),
        ("disable-i", r"(?-i)^word\.sensitive\.test$", [("word.sensitive.test", True), ("WORD.sensitive.test", False)]),
        ("local-i", r"(?-i)^(?i:word)\.inline\.test$", [("WORD.inline.test", True), ("word.INLINE.test", False)]),
        ("word-class", r"^\w+\.word\.test$", [("a_7.word.test", True), ("a-7.word.test", False)]),
        ("word-boundary", r"\bword\b", [("word.boundary.test", True), ("word-boundary.test", True), ("word_boundary.test", False), ("sword.boundary.test", False)]),
        ("named-capture", r"^(?<unit>[a-z]+)\.\k<unit>\.named\.test$",
         [("Ab.aB.named.test", True), ("ab.ac.named.test", False)]),
        ("atomic-capture", r"^(?>(a|ab))c\1\.atomic\.test$",
         [("aca.atomic.test", True), ("abcab.atomic.test", False)]),
        ("quantified-capture", r"^(?:(a)|b)+\1\.quantified\.test$",
         [("aba.quantified.test", True), ("abb.quantified.test", False)]),
        ("assertion-capture", r"^(?=(a+)\.)(?:a)+\.\1\.assertion\.test$",
         [("aaa.aaa.assertion.test", True), ("aaa.aa.assertion.test", False)]),
    ]:
        result.append(group("regex/" + name, ["DOMAIN-REGEX," + pattern + ",real-ip", "MATCH,fake-ip"], probes))
    result += [
        group("wildcard/bytes", ["DOMAIN-WILDCARD,x*.wild.rule.test,real-ip", "MATCH,fake-ip"],
              [("x.wild.rule.test", True), ("xa.b.wild.rule.test", True), ("no.wild.rule.test", False)]),
        group("wildcard/question", ["DOMAIN-WILDCARD,x?.wild.rule.test,real-ip", "MATCH,fake-ip"],
              [("xa.wild.rule.test", True), ("xab.wild.rule.test", False)]),
        group("geosite/attributes", ["GEOSITE,ATTR@flag@zero,real-ip", "MATCH,fake-ip"],
              [("both.attr.synthetic.test", True), ("flag.attr.synthetic.test", False)]),
        group("geosite/negation", ["GEOSITE,!FULL,real-ip", "MATCH,fake-ip"],
              [("absent.synthetic.test", True), ("full.synthetic.test", False)]),
        group("provider/raw-colon-name", ["RULE-SET,raw:Case,real-ip", "MATCH,fake-ip"],
              [("raw.provider.test", True), ("miss.provider.test", False)],
              catalog={"raw:Case": shared.inline("domain", ["raw.provider.test"])}),
        group("provider/classical-domain-ip", ["RULE-SET,p,real-ip", "MATCH,fake-ip"],
              [("classical.rule.test", True), ("ip-only.rule.test", False)],
              catalog={"p": shared.inline("classical", ["DOMAIN,classical.rule.test", "IP-CIDR,192.0.2.0/24"])}),
    ]
    for action in ("real-ip", "fake-ip"):
        result.append(group("provider/mrs/" + action, ["RULE-SET,p," + action,
            "MATCH," + ("fake-ip" if action == "real-ip" else "real-ip")],
            [(host, matched if action == "real-ip" else not matched) for host, matched in
             [("www.only.test", True), ("include.test", True), ("absent.mrs.test", False)]],
            catalog={"p": {"type": "file", "behavior": "domain", "format": "mrs", "path": "domain.mrs"}},
            files={"domain.mrs": providers.load_fixture("domain")}, counts={"p": 8}))
    for name, rule, matched in [("tcp", "NETWORK,TCP", True), ("udp", "NETWORK,UDP", False),
                                ("dst-zero", "DST-PORT,0", True), ("src-zero", "SRC-PORT,0", True),
                                ("in-zero", "IN-PORT,0", True)]:
        result.append(group("provider/classical-" + name, ["RULE-SET,p,real-ip", "MATCH,fake-ip"],
                            [(name + ".metadata.rule.test", matched)],
                            catalog={"p": shared.inline("classical", [rule])}))
    for name, pattern, matched in [("decimal", r"^\\255\.raw\.test$", True),
                                   ("octal-is-not-decimal", r"^\\377\.raw\.test$", False)]:
        action, fallback = ("real-ip", "fake-ip") if matched else ("fake-ip", "real-ip")
        entry = group("raw/" + name, ["DOMAIN-REGEX," + pattern + "," + action, "MATCH," + fallback])
        entry["probes"] = [{"raw_labels_hex": ["ff", "726177", "74657374"], "host": r"\255.raw.test",
                            "real": True, "expected_type_match": matched, "qtype": 1}]
        result.append(entry)
    for name, pattern, matched in [("wildcard-four-presentation-bytes", r"\???.raw.test", True),
                                   ("wildcard-not-one-unicode-char", r"\?.raw.test", False)]:
        action, fallback = ("real-ip", "fake-ip") if matched else ("fake-ip", "real-ip")
        entry = group("raw/" + name, ["DOMAIN-WILDCARD," + pattern + "," + action, "MATCH," + fallback])
        entry["probes"] = [{"raw_labels_hex": ["ff", "726177", "74657374"], "host": r"\255.raw.test",
                            "real": True, "expected_type_match": matched, "qtype": 1}]
        result.append(entry)
    for name, behavior, payload, probes in [
        ("classical-domain", "classical", ["DOMAIN,mixed.domain.provider.test"],
         [("mixed.domain.provider.test", True), ("MIXED.domain.provider.test", False), ("MiXeD.domain.provider.test", False)]),
        ("classical-suffix", "classical", ["DOMAIN-SUFFIX,suffix.provider.test"],
         [("child.suffix.provider.test", True), ("child.SUFFIX.provider.test", False), ("child.SuFfIx.provider.test", False), ("CHILD.suffix.provider.test", True)]),
        ("classical-keyword", "classical", ["DOMAIN-KEYWORD,needle"],
         [("hasneedle.provider.test", True), ("hasNEEDLE.provider.test", False), ("hasNeEdLe.provider.test", False)]),
        ("domain-exact", "domain", ["mixed.domain.provider.test"],
         [("mixed.domain.provider.test", True), ("MIXED.domain.provider.test", True), ("MiXeD.domain.provider.test", True)]),
        ("domain-suffix", "domain", ["+.suffix.provider.test"],
         [("child.suffix.provider.test", True), ("child.SUFFIX.provider.test", True), ("child.SuFfIx.provider.test", True), ("CHILD.suffix.provider.test", True)]),
        ("domain-mrs", "mrs", [], [("www.only.test", True), ("WWW.ONLY.test", True), ("WwW.only.test", True)]),
    ]:
        if behavior == "mrs":
            entry = group("provider-case/" + name, ["RULE-SET,p,real-ip", "MATCH,fake-ip"], probes,
                catalog={"p": {"type": "file", "behavior": "domain", "format": "mrs", "path": "domain.mrs"}},
                files={"domain.mrs": providers.load_fixture("domain")}, counts={"p": 8})
        else:
            entry = group("provider-case/" + name, ["RULE-SET,p,real-ip", "MATCH,fake-ip"], probes,
                          catalog={"p": shared.inline(behavior, payload)})
        entry["fresh_candidate_per_probe"] = True
        result.append(entry)
    return result


def negative_groups():
    return [
        group("invalid-action", ["DOMAIN,a.rule.test,DIRECT"]),
        group("missing-action", ["DOMAIN,a.rule.test"]),
        group("invalid-regex", ["DOMAIN-REGEX,(broken,real-ip"]),
        group("regex-extra-last-action", [r"DOMAIN-REGEX,^ok\.test$,real-ip,ignored"]),
        group("late-regex", ["MATCH,fake-ip", "DOMAIN-REGEX,(broken,real-ip"]),
        group("late-missing-provider", ["MATCH,fake-ip", "RULE-SET,missing,real-ip"]),
        group("late-missing-geosite", ["MATCH,fake-ip", "GEOSITE,ABSENT,real-ip"]),
        group("missing-provider", ["RULE-SET,missing,real-ip"]),
        group("ipcidr-provider", ["RULE-SET,p,real-ip"], catalog={"p": shared.inline("ipcidr", ["0.0.0.0/0"])}),
        group("missing-geosite-category", ["GEOSITE,ABSENT,real-ip"]),
        group("unsupported-direct-network", ["NETWORK,TCP,real-ip"]),
        group("raw-provider-case", ["RULE-SET,raw:case,real-ip"], catalog={"raw:Case": shared.inline("domain", [])}),
    ]


def discovery_groups():
    return [{"name": name, "pattern": pattern, "host": host}
            for name, pattern, host in REGEX_BOUNDARY_CASES]


def profile_rejection_groups():
    return [group("regex-profile/" + item["name"],
                  ["DOMAIN-REGEX," + item["pattern"] + ",real-ip", "MATCH,fake-ip"])
            for item in discovery_groups()]


def planned_groups():
    return {item["name"] for item in static_groups()} | {
        "http/publish", "http/warm-cache-failure", RELOAD_COMMON, "types/real-ip", "types/fake-ip",
        "hosts/before-fake", "inactive/disabled", "inactive/normal", "inactive/redir-host"}


def oracle_digest():
    static = [{**{k: v for k, v in item.items() if k != "files"},
               "files_sha256": {n: hashlib.sha256(b).hexdigest() for n, b in item["files"].items()}}
              for item in static_groups()]
    helper_names = ["fakeip_ruleset_interop.py", "fakeip_geosite_interop.py", "geosite_interop.py",
                    "rule_provider_interop.py", "dns_interop.py", "dns_policy_interop.py"]
    descriptor = {"contract": CONTRACT_VERSION, "labels": sorted(planned_groups()), "static": static,
                  "negative": negative_groups(), "discovery": discovery_groups(), "rust_policies": sorted(RUST_POLICIES),
                  "fixture_sha256": hashlib.sha256(geosite.fixture_bytes()).hexdigest(),
                  "sources": {str(p.name): hashlib.sha256(p.read_bytes()).hexdigest()
                              for p in [Path(__file__), *(Path(__file__).with_name(n) for n in helper_names)]}}
    return hashlib.sha256(json.dumps(descriptor, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode()).hexdigest()


def configuration(main, disabled, catalog, filters, **overrides):
    config = providers.configuration(main, disabled, catalog, ["MATCH,DIRECT"])
    config["dns"].update({"enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
                          "fake-ip-filter-mode": "rule", "fake-ip-filter": filters, "fake-ip-ttl": 1,
                          "fallback-filter": {"geoip": False, "ipcidr": [], "domain": []}})
    config.update({"find-process-mode": "off", "ntp": {"enable": False}})
    config["dns"].update(overrides)
    return config


@contextmanager
def session(engine, binary, directory, config, counts):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "GeoSite.dat").write_bytes(geosite.fixture_bytes())
    try:
        with shared.session(engine, binary, directory, config, counts) as candidate:
            yield candidate
    except ERRORS as error:
        logs = sorted(directory.glob("fixture-startup-*.log"))
        tail = ""
        if logs:
            with logs[-1].open("rb") as stream:
                stream.seek(0, 2)
                stream.seek(max(0, stream.tell() - 65536))
                tail = stream.read(65536).decode(errors="replace")
            tail = tail.replace(providers.TOKEN, "[synthetic-credential]").replace(str(directory), "[owned-directory]")
        raise geosite.CaseFailure("rule-candidate-failed", cause=geosite.error_evidence(error),
                                  exception_type=type(error).__name__, owned_startup_tail=tail) from None


def presentation(labels):
    return ".".join("".join(chr(b) if 33 <= b <= 126 and b not in (46, 92)
                           else "\\" + str(b).zfill(3) for b in label) for label in labels)


def read_labels(packet, offset):
    labels, end, seen = [], None, set()
    for _ in range(128):
        require(offset < len(packet) and offset not in seen, "invalid raw DNS name")
        seen.add(offset)
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            require(offset + 1 < len(packet), "truncated raw DNS pointer")
            if end is None:
                end = offset + 2
            offset = ((length & 63) << 8) | packet[offset + 1]
            continue
        require(length <= 63, "invalid raw DNS label length")
        offset += 1
        if length == 0:
            require(sum(len(label) + 1 for label in labels) <= 254, "expanded raw DNS name too long")
            return labels, offset if end is None else end
        require(offset + length <= len(packet), "truncated raw DNS label")
        labels.append(packet[offset:offset + length])
        offset += length
    raise AssertionError("raw DNS name work budget exhausted")


def make_raw_query(labels, identifier):
    require(labels and all(0 < len(label) <= 63 for label in labels), "invalid raw DNS labels")
    wire = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    require(len(wire) <= 255, "raw DNS name too long")
    return struct.pack("!6H", identifier, 0x100, 1, 0, 0, 0) + wire + struct.pack("!HH", 1, 1)


def raw_a_response(query, marker):
    require(len(query) >= 12, "raw DNS header truncated")
    identifier, flags, questions, _, _, _ = struct.unpack_from("!6H", query)
    require(questions == 1, "raw fixture question count differs")
    _, end = read_labels(query, 12)
    require(query[end:end + 4] == struct.pack("!HH", 1, 1), "raw fixture needs one IN A question")
    return (struct.pack("!6H", identifier, 0x8080 | (flags & 0x110), 1, 1, 0, 0) + query[12:end + 4] +
            b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + marker.packed)


def parse_raw_a(packet, labels, identifier):
    require(len(packet) >= 12, "raw response header truncated")
    actual, flags, qd, an, ns, ar = struct.unpack_from("!6H", packet)
    require(actual == identifier and flags & 0x8000 and flags & 15 == 0 and (qd, an, ns, ar) == (1, 1, 0, 0),
            "raw response identity/count/rcode differs")
    question, end = read_labels(packet, 12)
    require(question == labels and packet[end:end + 4] == struct.pack("!HH", 1, 1), "raw response question differs")
    _, end = read_labels(packet, end + 4)
    require(end + 10 <= len(packet), "raw response RR header truncated")
    kind, klass, _, size = struct.unpack_from("!HHIH", packet, end)
    require((kind, klass, size) == (1, 1, 4) and end + 14 == len(packet), "raw response A record differs")
    return str(ipaddress.IPv4Address(packet[end + 10:end + 14]))


def raw_query(port, labels, identifier):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        stream.settimeout(dns.DNS_TIMEOUT)
        stream.sendto(make_raw_query(labels, identifier), ("127.0.0.1", port))
        packet, peer = stream.recvfrom(4096)
    require(peer == ("127.0.0.1", port), "raw DNS response peer differs")
    return parse_raw_a(packet, labels, identifier)


class MarkerUpstream(fake.MarkerUpstream):
    def answer(self, packet, transport):
        labels, _ = read_labels(packet, 12)
        if all(33 <= b <= 126 and b not in (46, 92) for label in labels for b in label):
            return super().answer(packet, transport)
        with self.lock:
            require(len(self.records) < 4096, "raw DNS ledger exceeds bound")
            self.records.append((presentation(labels), transport, 1))
        return raw_a_response(packet, ipaddress.IPv4Address(self.address))


def assert_probe(candidate, probe, main, other):
    if "raw_labels_hex" not in probe:
        expected = "real" if probe["real"] else "fake"
        return fake.assert_dns(candidate, probe["host"], main, other, expected)
    labels = [bytes.fromhex(value) for value in probe["raw_labels_hex"]]
    before = fake.snapshot((main, other))
    value = raw_query(candidate.dns_port, labels, 0x5511)
    real = value == main.address
    require(real or ipaddress.ip_address(value) in fake.FAKE_RANGE, "raw DNS answer reached unexpected address")
    require(real == probe["real"], "raw rule decimal presentation decision differs")
    counts = fake.query_counts((main, other), before, presentation(labels), 1)
    require(counts == {"main_queries": int(real), "other_queries": 0, "unexpected_queries": 0}, "raw DNS query counts differ")
    return {"raw_labels_hex": probe["raw_labels_hex"], "presentation": presentation(labels),
            "answer": value, "client_queries": 1, **counts}


class Suite(shared.Suite):
    def __init__(self):
        super().__init__()
        self.go_discoveries = {}
        self.discovery_failures = {}

    def summary(self, planned, negatives, *, go_only):
        def count(engine, category, names):
            return sum(self.results.get(engine, {}).get(category + "/" + name, False) for name in names)
        def paired(category, names):
            return 0 if go_only else sum(all(self.results.get(e, {}).get(category + "/" + n, False)
                                            for e in ("go", "rust")) for n in names)
        common, negative = paired("common", planned), paired("negative-configuration", negatives)
        policies = RUST_POLICIES if not go_only else set()
        observations = {RELOAD_OBSERVATION} if RELOAD_COMMON in planned else set()
        return {"contract_version": CONTRACT_VERSION, "oracle_sha256": oracle_digest(),
                "planned_common_labels": sorted(planned), "planned_common_groups": len(planned),
                "strict_common_passed": common, "strict_common_failed": 0 if go_only else len(planned) - common,
                "per_engine_strict_passed": sum(count(e, "common", planned) for e in self.results),
                "go_observed_passed": count("go", "common", planned),
                "go_observed_failed": len(planned) - count("go", "common", planned),
                "planned_negative_configurations": len(negatives), "negative_configuration_common_passed": negative,
                "negative_configuration_common_failed": 0 if go_only else len(negatives) - negative,
                "negative_configuration_engine_passed": sum(count(e, "negative-configuration", negatives) for e in self.results),
                "go_negative_configuration_failed": len(negatives) - count("go", "negative-configuration", negatives),
                "rust_policy_labels": sorted(RUST_POLICIES), "planned_rust_policy_cases": len(policies),
                "rust_policy_passed": count("rust", "rust-policy", policies),
                "rust_policy_failed": len(policies) - count("rust", "rust-policy", policies),
                "go_observation_passed": count("go", "go-observation", observations),
                "go_observation_failed": len(observations) - count("go", "go-observation", observations),
                "lifecycle_failures": self.lifecycle_failures, "discovery_failures": self.discovery_failures,
                "results": self.results, "case_evidence": self.evidence, "observations": self.observations,
                "go_discoveries": self.go_discoveries, "go_only": go_only,
                "full_matrix_executed": True, "fixed_go_revision": GO_REVISION,
                "scope": {"functional_retries": 0, "synthetic_only": True, "common_unit": "paired scenario groups",
                          "negative_unit": "normal exit1 startup rejections, not DNS cases",
                          "provider_references": "DNS filter only, no RULE-SET route",
                          "regex_boundary_discovery_is_rust_acceptance": False,
                          "regex_profile": "bounded ASCII DNS .NET profile: common backrefs/fixed-width lookaround/named/atomic/quantified captures and i/m/s flags",
                          "regex_boundary_status": "raw Unicode/non-ASCII escapes/properties/balancing/conditionals/forward references reject Rust activation in mandatory policies; Go discoveries remain separate",
                          "regex_profile_is_full_go_regexp2": False,
                          "regex_profile_future_extensions": "require explicit bounded implementation and independent acceptance",
                          "raw_binary": "decimal presentation only; successful branches use real-ip; arbitrary binary Fake-IP pool names are not a common guarantee",
                          "go_memory_noncollision_invariant": False, "go_memory_profile_store_fake_ip": False,
                          "excluded": ["persistent-pool equivalence", "OpenWrt acceptance", "performance/RSS claims"]}}


def run_static(suite, engine, binary, root, main, other, disabled):
    for index, item in enumerate(static_groups()):
        def check():
            batches = [[probe] for probe in item["probes"]] if item.get("fresh_candidate_per_probe") else [item["probes"]]
            values = []
            for batch_index, probes in enumerate(batches):
                directory = root / ("static-" + str(index) + "-" + str(batch_index))
                paths = [providers.write_source(directory, name, body) for name, body in item["files"].items()]
                before = {p.name: providers.fingerprint(p) for p in paths}
                config = configuration(main, disabled, item["providers"], item["filters"], **item["options"])
                with session(engine, binary, directory, config, item["counts"]) as candidate:
                    values += [assert_probe(candidate, probe, main, other) for probe in probes]
                require(before == {p.name: providers.fingerprint(p) for p in paths}, "file-provider source changed")
            return {"queries": values, "file_sources_unchanged": True, "candidate_starts": len(batches)}
        suite.case(engine, item["name"], check)


def run_negative(suite, engine, binary, root, main, disabled):
    for item in negative_groups():
        directory = root / ("reject-" + item["name"])
        directory.mkdir()
        (directory / "GeoSite.dat").write_bytes(geosite.fixture_bytes())
        config = configuration(main, disabled, item["providers"], item["filters"])
        suite.case(engine, item["name"], lambda directory=directory, config=config:
                   shared.reject_configuration(binary, directory, config), category="negative-configuration")
    if engine == "rust":
        policies = [
            group("bounds/regex-source", ["DOMAIN-REGEX," + "a" * 4097 + ",real-ip"]),
            group("bounds/regex-count", [f"DOMAIN-REGEX,^never{i}\\.test$,real-ip" for i in range(65)]),
            *profile_rejection_groups(),
        ]
        for item in policies:
            directory = root / item["name"].replace("/", "-")
            directory.mkdir()
            (directory / "GeoSite.dat").write_bytes(geosite.fixture_bytes())
            config = configuration(main, disabled, item["providers"], item["filters"])
            suite.case(engine, item["name"], lambda directory=directory, config=config:
                       shared.reject_configuration(binary, directory, config), category="rust-policy")


def http_catalog(origin):
    return {"p": {"type": "http", "behavior": "domain", "format": "text", "interval": 0,
                  "path": "cache.rules", "url": f"http://127.0.0.1:{origin.port}/rules"}}


def run_http(suite, engine, binary, root, main, other, disabled):
    initial = b"initial.http.rule.test\nremoved.http.rule.test\nrestored.http.rule.test\n"
    changed = b"added.http.rule.test\n"
    directory = root / "http-publish"
    with providers.RuleOrigin(initial) as origin:
        config = configuration(main, disabled, http_catalog(origin), ["RULE-SET,p,real-ip", "MATCH,fake-ip"])
        with session(engine, binary, directory, config, {"p": 3}) as candidate:
            def check():
                values = [assert_probe(candidate, {"host": "initial.http.rule.test", "real": True}, main, other)]
                before = providers.view(candidate)
                shared.publish(candidate, origin, directory, changed, requests=2, count=1)
                require(providers.view(candidate)["updatedAt"] != before["updatedAt"], "refresh did not update timestamp")
                values += [assert_probe(candidate, {"host": h, "real": r}, main, other) for h, r in
                           [("added.http.rule.test", True), ("removed.http.rule.test", False)]]
                shared.publish(candidate, origin, directory, initial, requests=3, count=3)
                values += [assert_probe(candidate, {"host": h, "real": r}, main, other) for h, r in
                           [("restored.http.rule.test", True), ("fresh-miss.http.rule.test", False)]]
                return {"queries": values, "http_requests": origin.count(), "fresh_names": True}
            suite.case(engine, "http/publish", check)
    directory = root / "http-warm"
    body = b"before.failure.rule.test\nafter.failure.rule.test\n"
    cache = providers.write_source(directory, "cache.rules", body)
    cache.chmod(0o644)
    with providers.RuleOrigin(b"unused.rule.test\n") as origin:
        origin.set(500, b"unavailable")
        config = configuration(main, disabled, http_catalog(origin), ["RULE-SET,p,real-ip", "MATCH,fake-ip"])
        with session(engine, binary, directory, config, {"p": 2}) as candidate:
            def check_failure():
                require(origin.count() == 0, "warm interval-zero provider fetched")
                before = providers.view(candidate)
                first = assert_probe(candidate, {"host": "before.failure.rule.test", "real": True}, main, other)
                expect_status(providers.api(candidate, "PUT", "/providers/rules/p"), 503)
                require(providers.view(candidate) == before and providers.read_source(cache) == body and origin.count() == 1,
                        "failed refresh changed metadata/cache or retried")
                second = assert_probe(candidate, {"host": "after.failure.rule.test", "real": True}, main, other)
                return {"queries": [first, second], "http_requests": 1, "warm_fetches": 0}
            suite.case(engine, "http/warm-cache-failure", check_failure)


def run_types_and_hosts(suite, engine, binary, root, main, other, disabled):
    for action in ("real-ip", "fake-ip"):
        config = configuration(main, disabled, {}, ["MATCH," + action], ipv6=True)
        config["ipv6"] = True
        with session(engine, binary, root / action, config, {}) as candidate:
            def check():
                values = []
                for label, qtype in [("A", 1), ("AAAA", 28), ("TXT", 16), ("SVCB", 64), ("HTTPS", 65)]:
                    real = action == "real-ip" or qtype == 16
                    expected = ("real-empty" if qtype in (64, 65) else "real") if real else ("fake" if qtype == 1 else "empty")
                    values.append(fake.assert_dns(candidate, label.lower() + ".types.rule.test", main, other, expected, qtype=qtype))
                return {"queries": values}
            suite.case(engine, "types/" + action, check)
    config = configuration(main, disabled, {}, ["MATCH,fake-ip"], **{"use-hosts": True})
    with session(engine, binary, root / "hosts", config, {}) as candidate:
        def check_hosts():
            before = fake.snapshot((main, other))
            response = dns.query(candidate.dns_port, "localhost", 1)
            require(response["rcode"] == 0 and len(response["answers"]) == 1 and response["answers"][0]["data"] == "127.0.0.1",
                    "hosts did not precede fake allocation")
            counts = fake.query_counts((main, other), before, "localhost", 1)
            require(counts == {"main_queries": 0, "other_queries": 0, "unexpected_queries": 0}, "hosts leaked upstream")
            return {"client_queries": 1, **counts}
        suite.case(engine, "hosts/before-fake", check_hosts)
    for mode in ("disabled", "normal", "redir-host"):
        config = configuration(main, disabled, {}, ["RULE-SET,missing,real-ip", "GEOSITE,ABSENT,real-ip", "MATCH,fake-ip"])
        config["dns"]["enhanced-mode"] = "normal" if mode == "disabled" else mode
        config["dns"]["enable"] = mode != "disabled"
        directory = root / ("inactive-" + mode)
        directory.mkdir()
        (directory / "GeoSite.dat").write_bytes(geosite.fixture_bytes())
        if mode == "disabled":
            with providers.ProviderCandidate(engine, binary, config, directory) as candidate:
                providers.ready(candidate, {})
                suite.case(engine, "inactive/" + mode, lambda: {"client_queries": 0, "startup": True})
        else:
            with session(engine, binary, directory, config, {}) as candidate:
                suite.case(engine, "inactive/" + mode, lambda:
                           fake.assert_dns(candidate, mode + ".inactive.rule.test", main, other, "real"))


def run_reload(suite, engine, binary, root, main, other, disabled, diagnostics):
    directory = root / "reload"
    providers.write_source(directory, "initial.rules", b"unused.reload.rule.test\n")
    providers.write_source(directory, "next.rules", b"retained.reload.rule.test\n")
    with geosite.geoip.RouteSink(b"RULESET-HIT") as hit, geosite.geoip.RouteSink(b"RULESET-MISS") as miss:
        config = configuration(main, disabled,
            {"p": {"type": "file", "behavior": "domain", "format": "text", "path": "initial.rules"}},
            ["RULE-SET,p,real-ip", "MATCH,fake-ip"])
        config["rules"] = ["DOMAIN,retained.reload.rule.test,HIT", "MATCH,MISS"]
        config["proxies"] = [{"name": n, "type": "socks5", "server": "127.0.0.1", "port": s.port} for n, s in [("HIT", hit), ("MISS", miss)]]
        with session(engine, binary, directory, config, {"p": 1}) as candidate:
            def guarded(operation):
                try:
                    return operation()
                except ERRORS as error:
                    saved = shared.capture_reload_log(candidate, diagnostics, engine)
                    raise geosite.CaseFailure("rule-reload-failed", cause=geosite.error_evidence(error), owned_log=saved) from None
            def common():
                old = fake.assert_dns(candidate, "retained.reload.rule.test", main, other, "fake")
                fake.assert_fake_tunnel(candidate, old["fake_address"], hit.marker, main, other)
                replacement = json.loads(json.dumps(config))
                replacement["rule-providers"]["p"]["path"] = "next.rules"
                expect_status(request(candidate.api, "PUT", "/configs?force=false", body={"payload": json.dumps(replacement)}), 204)
                providers.ready(candidate, {"p": 1})
                shared.policy.wait_dns(candidate, engine)
                changed = fake.assert_dns(candidate, "retained.reload.rule.test", main, other, "real")
                reverse = fake.assert_fake_tunnel(candidate, old["fake_address"], hit.marker, main, other)
                fresh = fake.assert_dns(candidate, "fresh.reload.rule.test", main, other, "fake")
                return {"old": old, "fresh": fresh, "changed": changed, "preallocation_reverse": reverse}
            result = suite.case(engine, RELOAD_COMMON, lambda: guarded(common))
            if result is None:
                return
            old, fresh = result["old"]["fake_address"], result["fresh"]["fake_address"]
            if engine == "rust":
                def policy():
                    geosite.ensure(fresh != old, "rule-reload-allocation-collision")
                    previous = shared.observe_reverse_marker(candidate, old, main, other)
                    geosite.ensure(previous["marker"] == "HIT", "rule-reload-old-reverse-lost")
                    current = shared.observe_reverse_marker(candidate, fresh, main, other)
                    geosite.ensure(current["marker"] == "MISS", "rule-reload-new-reverse-wrong")
                    return {"same_address": False, "old_reverse": previous, "fresh_reverse": current}
                suite.case(engine, "reload/noncollision-stable-reverse", lambda: guarded(policy), category="rust-policy")
            else:
                def observation():
                    value = {"old_address": old, "fresh_address": fresh, "same_address": old == fresh,
                             "old_reverse": shared.observe_reverse_marker(candidate, old, main, other),
                             "profile_store_fake_ip": False, "original_noncollision_invariant": False,
                             "compared_as_common": False}
                    shared.validate_go_memory_pool(value)
                    return value
                value = suite.case(engine, RELOAD_OBSERVATION, lambda: guarded(observation), category="go-observation")
                if value is not None:
                    suite.observe(engine, RELOAD_OBSERVATION, value)


def run_cache_observations(suite, engine, binary, root, main, other, disabled):
    for initially_real in (True, False):
        host = ("real" if initially_real else "fake") + ".cache.rule.test"
        included, excluded = (host + "\n").encode(), b"unused.cache.rule.test\n"
        initial, changed = (included, excluded) if initially_real else (excluded, included)
        directory = root / ("cache-real" if initially_real else "cache-fake")
        with providers.RuleOrigin(initial) as origin:
            config = configuration(main, disabled, http_catalog(origin), ["RULE-SET,p,real-ip", "MATCH,fake-ip"])
            with session(engine, binary, directory, config, {"p": 1}) as candidate:
                values = []
                for phase, body in [("initial", None), ("changed", changed), ("restored", initial)]:
                    if body is not None:
                        shared.publish(candidate, origin, directory, body, requests=len(values) + 1, count=1)
                    before = fake.snapshot((main, other))
                    response = dns.query(candidate.dns_port, host, 1)
                    counts = fake.query_counts((main, other), before, host, 1)
                    require(counts["other_queries"] == counts["unexpected_queries"] == 0 and counts["main_queries"] <= 1,
                            "same-name observation leaked or repeated")
                    values.append({"phase": phase, "answer": shared.classify_answer(response, main.address),
                                   "client_queries": 1, **counts})
                suite.observe(engine, "cache/initial-" + ("real" if initially_real else "fake"),
                              {"phases": values, "cache_cleared": False, "ttl_waited": False})


def run_discoveries(suite, binary, root, main, other, disabled):
    for item in discovery_groups():
        directory = root / ("discovery-" + item["name"])
        directory.mkdir()
        (directory / "GeoSite.dat").write_bytes(geosite.fixture_bytes())
        config = configuration(main, disabled, {}, ["DOMAIN-REGEX," + item["pattern"] + ",real-ip", "MATCH,fake-ip"])
        config["log-level"] = "info"
        candidate = providers.ProviderCandidate("go", binary, config, directory)
        sent = False
        try:
            with candidate:
                providers.ready(candidate, {})
                candidate.dns_port = shared.policy.wait_dns(candidate, "go")
                before = fake.snapshot((main, other))
                sent = True
                response = dns.query(candidate.dns_port, item["host"], 1)
                kind = shared.classify_answer(response, main.address)
                counts = fake.query_counts((main, other), before, item["host"], 1)
                require(counts == {"main_queries": int(kind == "real"), "other_queries": 0, "unexpected_queries": 0},
                        "discovery query counts differ")
                suite.go_discoveries[item["name"]] = {"accepted": True, "answer": kind, "client_queries": 1, **counts}
        except ERRORS as error:
            process = getattr(candidate, "process", None)
            if not sent and process is not None and process.returncode == 1:
                suite.go_discoveries[item["name"]] = {"accepted": False, "normal_exit_code": 1, "client_queries": 0}
            else:
                suite.discovery_failures[item["name"]] = type(error).__name__
        emit("GO_DISCOVERY", case=item["name"], counted_as_common=False,
             result=suite.go_discoveries.get(item["name"]), failure=suite.discovery_failures.get(item["name"]))


def validate_baseline(baseline, go_sha, observations, discoveries):
    require(baseline.get("contract_version") == CONTRACT_VERSION and baseline.get("go_only") is True and
            baseline.get("full_matrix_executed") is True and baseline.get("fixed_go_revision") == GO_REVISION,
            "independent Go baseline version/revision/full-matrix differs")
    require(baseline.get("binary_sha256", {}).get("go") == go_sha and
            baseline.get("planned_common_labels") == sorted(planned_groups()) and
            baseline.get("rust_policy_labels") == sorted(RUST_POLICIES) and
            baseline.get("oracle_sha256") == oracle_digest(), "Go baseline binary/labels/oracle differs")
    for key in ["go_observed_failed", "go_negative_configuration_failed", "go_observation_failed"]:
        require(baseline.get(key) == 0, "Go baseline has failed cases")
    require(baseline.get("discovery_failures") == {} and baseline.get("lifecycle_failures") == {},
            "Go baseline has lifecycle/discovery failures")
    for name in BASELINE_OBSERVATIONS:
        before = baseline.get("observations", {}).get(name, {}).get("go")
        require(before is not None and before == observations.get(name, {}).get("go"), "Go fixed observation changed")
    require(baseline.get("go_discoveries") == discoveries, "Go discovery behavior changed")
    require(set(discoveries) == {item["name"] for item in discovery_groups()}, "Go discovery matrix incomplete")


def exit_status(summary):
    return int(any(summary.get(key) for key in ["strict_common_failed", "go_observed_failed",
        "negative_configuration_common_failed", "go_negative_configuration_failed", "rust_policy_failed",
        "go_observation_failed", "lifecycle_failures", "discovery_failures"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--go-baseline", type=Path)
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--diagnostics-dir", type=Path)
    args = parser.parse_args(argv)
    if args.go_only == (args.rust_binary is not None):
        parser.error("supply --go-only, or --rust-binary")
    if (args.go_baseline is None) != args.go_only:
        parser.error("--go-baseline is required only for paired acceptance")
    if args.json_output is not None and args.json_output.exists():
        parser.error("--json-output must be new")
    if args.diagnostics_dir is not None:
        args.diagnostics_dir.mkdir(parents=True, exist_ok=False)
    binaries = [("go", args.go_binary)] + ([] if args.go_only else [("rust", args.rust_binary)])
    identities = {engine: hashlib.sha256(binary.read_bytes()).hexdigest() for engine, binary in binaries}
    require(identities["go"] == GO_SHA256, "supplied Go binary is not the fixed reference")
    original_oracle = oracle_digest()
    baseline = None
    if args.go_baseline is not None:
        with args.go_baseline.open("rb") as stream:
            data = stream.read(8 * 1024 * 1024 + 1)
        require(len(data) <= 8 * 1024 * 1024, "Go baseline exceeds bound")
        baseline = json.loads(data)
        validate_baseline(baseline, identities["go"], baseline.get("observations", {}), baseline.get("go_discoveries", {}))
    suite = Suite()
    planned, negatives = planned_groups(), {g["name"] for g in negative_groups()}
    emit("SCOPE", contract_version=CONTRACT_VERSION, common_groups=len(planned),
         negative_configurations=len(negatives), functional_retries=0, synthetic_only=True,
         go_discoveries=len(discovery_groups()), rust_profile_boundary_policies=len(profile_rejection_groups()),
         rust_profile_boundary_policies_required=not args.go_only)
    with tempfile.TemporaryDirectory(prefix="mihomo-fakeip-rule-") as temporary:
        for engine, binary in binaries:
            try:
                with MarkerUpstream("192.0.2.41", "2001:db8::41") as main_upstream, \
                     MarkerUpstream("192.0.2.42", "2001:db8::42") as other, socket.socket() as disabled:
                    disabled.bind(("127.0.0.1", 0))
                    root, port = Path(temporary) / engine, disabled.getsockname()[1]
                    root.mkdir()
                    run_negative(suite, engine, binary, root, main_upstream, port)
                    run_static(suite, engine, binary, root, main_upstream, other, port)
                    run_http(suite, engine, binary, root, main_upstream, other, port)
                    run_types_and_hosts(suite, engine, binary, root, main_upstream, other, port)
                    run_reload(suite, engine, binary, root, main_upstream, other, port, args.diagnostics_dir)
                    run_cache_observations(suite, engine, binary, root, main_upstream, other, port)
                    if engine == "go":
                        run_discoveries(suite, binary, root, main_upstream, other, port)
            except ERRORS as error:
                suite.lifecycle_failures[engine] = type(error).__name__
                emit("FAIL", engine=engine, case="fixture-or-candidate-lifecycle", error_type=type(error).__name__)
    summary = suite.summary(planned, negatives, go_only=args.go_only)
    summary["binary_sha256"] = identities
    summary["go_baseline_verified"] = None
    if baseline is not None:
        try:
            validate_baseline(baseline, identities["go"], suite.observations, suite.go_discoveries)
        except ERRORS as error:
            suite.lifecycle_failures["go-baseline"] = type(error).__name__
            summary["go_baseline_verified"] = False
        else:
            summary["go_baseline_verified"] = True
    require(oracle_digest() == original_oracle, "tool inputs/oracle changed during acceptance")
    for engine, binary in binaries:
        require(hashlib.sha256(binary.read_bytes()).hexdigest() == identities[engine], "binary changed during acceptance")
    emit("SUMMARY", **summary)
    if args.json_output is not None:
        with args.json_output.open("x") as stream:
            json.dump(summary, stream, indent=2, ensure_ascii=False, sort_keys=True)
            stream.write("\n")
    return exit_status(summary)


if __name__ == "__main__":
    sys.exit(main())
