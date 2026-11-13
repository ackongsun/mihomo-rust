#!/usr/bin/env python3
"""Nine one-request synthetic DoT groups using prebuilt Go/Rust/fixture binaries.

Only loopback endpoints, temporary child-process CA trust and synthetic configs
are used. No builds, downloads, subscriptions or functional retries occur.
Go may internally repeat failed resolver work; all observed hellos are retained.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from dns_interop import Upstream, query
from doh_interop import (DohCandidate, DohFixture, HOST, WRONG_HOST, IP_HOST,
                         MAX_EVENT_BYTES, MAX_EVENTS, assert_bootstrap)
from doh_interop import checked_event as checked_doh_event
from doh_interop import configuration as doh_configuration
from go_loopback import GoLoopbackBridge
from tcp_interop import Checks, EchoEndpoint, binary_path, emit, exchange, free_port, require

CASES = ("udp-service-a", "tcp-service-a", "literal-ip-service-a", "tcp-service-txt",
         "http-address-resolver", "socks-address-resolver", "policy-replaces-main",
         "wrong-ca-servfail", "wrong-hostname-servfail")


def checked_event(line):
    require(isinstance(line, bytes) and len(line) <= MAX_EVENT_BYTES, "fixture event exceeds its bound")
    try:
        value = json.loads(line)
    except (ValueError, UnicodeError) as error:
        raise AssertionError("fixture emitted invalid JSON") from error
    require(isinstance(value, dict), "fixture event is not an object")
    if value.get("kind") in {"ready", "hello", "error"}:
        return checked_doh_event(line)
    require(value.get("kind") in {"tls", "request"}, "fixture event kind is invalid")
    require(value.get("protocol") == "dot", "fixture protocol changed")
    require(value.get("sni") in {HOST, WRONG_HOST, ""}, "fixture TLS identity exceeded its whitelist")
    require(type(value.get("tls_version")) is int and value["tls_version"] in {0x303, 0x304}
            and value.get("alpn") == "", "fixture negotiated unsupported TLS or ALPN")
    if value["kind"] == "request":
        require(isinstance(value.get("name"), str) and 0 < len(value["name"]) <= 253,
                "fixture question name exceeds its bound")
        for field in ["id", "qtype", "qclass", "wire_bytes"]:
            require(type(value.get(field)) is int, "fixture DNS scalar is not an integer")
        require(0 <= value["id"] <= 65535 and value["qtype"] in {1, 16, 28}
                and value["qclass"] == 1 and 17 <= value["wire_bytes"] <= 65535,
                "fixture framed DNS metadata is invalid")
    return value


class DotFixture(DohFixture):
    def __init__(self, binary):
        super().__init__(binary, "dot")

    def read_events(self):
        try:
            while True:
                line = self.process.stdout.readline(MAX_EVENT_BYTES + 1)
                if not line:
                    break
                event = checked_event(line)
                with self.lock:
                    require(len(self.records) < MAX_EVENTS, "fixture ledger event budget exceeded")
                    self.records.append(event)
                if event["kind"] == "error":
                    raise AssertionError("DoT fixture reported failure")
                if event["kind"] == "ready":
                    self.readiness.set()
        except BaseException as error:
            with self.lock:
                self.error = type(error).__name__
        finally:
            self.readiness.set()


def configuration(mixed, dns_port, fixture, bootstrap, main, *, policy_name=None, host=HOST):
    config = doh_configuration(mixed, dns_port, fixture, bootstrap, main, policy_name=policy_name, host=host)
    endpoint = f"tls://{host}:{fixture.port}"
    if policy_name is None:
        config["dns"]["nameserver"] = [endpoint]
    else:
        config["dns"]["nameserver-policy"] = {policy_name: [endpoint]}
    return config


def assert_identity(records, name, qtype, *, host=HOST):
    requests = [item for item in records if item["kind"] == "request"]
    require(len(requests) == 1, "one functional DoT question did not produce exactly one framed query")
    record = requests[0]
    checked_event(json.dumps(record).encode())
    require(record["name"] == name and record["qtype"] == qtype and record["qclass"] == 1
            and record["sni"] == ("" if host == IP_HOST else host), "DoT TLS identity or question changed")


def assert_rejected(records, host):
    require(not any(item["kind"] == "request" for item in records), "certificate rejection still sent application DNS")
    require(any(item["kind"] == "hello" and item["sni"] == host for item in records),
            "certificate rejection did not attempt the configured TLS identity")


def servfail(port, name):
    require(query(port, name, 1, identifier=0x4261)["rcode"] == 2,
            "failed DoT exchange did not return SERVFAIL")


def run_case(engine, binary, fixture_binary, case, artifact_directory=None):
    host = IP_HOST if case == "literal-ip-service-a" else WRONG_HOST if case == "wrong-hostname-servfail" else HOST
    name = case + ".synthetic.test"
    with DotFixture(fixture_binary) as fixture, Upstream() as bootstrap, Upstream() as main:
        mixed = free_port()
        for _ in range(32):
            dns_port = free_port()
            if dns_port != mixed:
                break
        else:
            raise AssertionError("fixture port allocation budget exhausted")
        config = configuration(mixed, dns_port, fixture, bootstrap, main,
                               policy_name=name if case == "policy-replaces-main" else None, host=host)
        if artifact_directory:
            artifact_directory.mkdir(parents=True, exist_ok=True)
            (artifact_directory / f"{engine}-{case}.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        with DohCandidate(engine, binary, mixed, json.dumps(config),
                          environment=fixture.environment(trusted=case != "wrong-ca-servfail")):
            if "address-resolver" in case:
                with EchoEndpoint() as echo, GoLoopbackBridge(mixed) as bridge:
                    exchange(bridge.port, "http" if case.startswith("http") else "socks5", echo.port, host=name)
            elif case.endswith("servfail"):
                servfail(dns_port, name)
            else:
                kind = 16 if case == "tcp-service-txt" else 1
                response = query(dns_port, name, kind, tcp=case.startswith("tcp"), identifier=0x4261)
                expected = [b"synthetic"] if kind == 16 else "127.0.0.1"
                require(response["rcode"] == 0 and len(response["answers"]) == 1
                        and response["answers"][0]["type"] == kind and response["answers"][0]["data"] == expected,
                        "DoT service answer changed")
        records = fixture.wait_for(lambda values: any(item["kind"] == ("hello" if case.endswith("servfail") else "request") for item in values))
        if case.endswith("servfail"):
            assert_rejected(records, host)
        else:
            assert_identity(records, name, 16 if case == "tcp-service-txt" else 1, host=host)
        with bootstrap.lock:
            bootstrap_records = list(bootstrap.records)
        with main.lock:
            main_records = list(main.records)
        assert_bootstrap(bootstrap_records, main_records, host)
        evidence = {"endpoint": f"tls://{host}:{fixture.port}", "question": name,
                    "bootstrap_queries": len(bootstrap_records), "plain_main_queries": len(main_records),
                    "framed_queries": sum(item["kind"] == "request" for item in records),
                    "tls_hellos": sum(item["kind"] == "hello" for item in records), "ledger": records}
        if artifact_directory:
            (artifact_directory / f"{engine}-{case}-ledger.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--fixture-binary", required=True, type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--artifact-dir", type=Path)
    args = parser.parse_args()
    if not args.go_only and args.rust_binary is None:
        parser.error("--rust-binary is required unless --go-only")
    checks, results, evidence = Checks(), {}, {}
    emit("SCOPE", endpoints="synthetic loopback TLS framed DNS/echo", request_retries=0,
         subscriptions=False, real_nodes=False, trust="temporary child-process CA only",
         failure_contract="SERVFAIL and zero application DNS required", go_failure_repeats="recorded, never hidden")
    engines = [("go", args.go_binary)] + ([] if args.go_only else [("rust", args.rust_binary)])
    for engine, binary in engines:
        results[engine], evidence[engine] = {}, {}
        for case in CASES:
            before = checks.failed
            def check(case=case):
                evidence[engine][case] = run_case(engine, binary, args.fixture_binary, case, args.artifact_dir)
            checks.case(engine + "/dot/" + case, check)
            results[engine][case] = checks.failed == before
    paired = sum(all(results[engine][case] for engine in ["go", "rust"]) for case in CASES) if not args.go_only else 0
    if not args.go_only and paired != len(CASES):
        checks.failed += 1
        emit("FAIL", case="dot/common-case-completeness", expected=len(CASES), passed=paired)
    summary = {"planned_common_cases": len(CASES), "common_strict_cases": paired, "strict_passed": checks.passed,
               "strict_failed": checks.failed, "results": results, "evidence": evidence, "go_only_diagnostic": args.go_only}
    emit("SUMMARY", **summary)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return int(checks.failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
