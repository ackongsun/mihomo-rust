#!/usr/bin/env python3
"""Ten one-attempt synthetic DoH cases against prebuilt Go and Rust cores.

The prebuilt standard-library Go fixture supplies loopback TLS HTTP/1 or HTTP/2
and temporary certificates. All DNS, bootstrap and echo targets are synthetic
loopback endpoints. Readiness and local ledger observation may poll; functional
requests are never retried. No subscriptions, system trust changes or real
proxy nodes are used. A failed DNS exchange must return SERVFAIL, not merely
remain unanswered during an observation window.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from dns_interop import Upstream, query
from go_loopback import GoLoopbackBridge
from tcp_interop import Candidate, Checks, EchoEndpoint, binary_path, emit, exchange, free_port, require

HOST = "doh.synthetic.test"
WRONG_HOST = "wrong.synthetic.test"
IP_HOST = "127.0.0.1"
MAX_EVENT_BYTES = 2048
MAX_EVENTS = 512
CASES = ("h1-udp-service-a", "h2-tcp-service-a", "h1-literal-ip-service-a", "h2-literal-ip-service-a",
         "h1-service-txt", "h1-http-address-resolver",
         "h2-socks-address-resolver", "h2-policy-http500-no-main-fallback", "wrong-ca-servfail", "wrong-hostname-servfail")


def checked_event(line):
    require(isinstance(line, bytes) and len(line) <= MAX_EVENT_BYTES, "fixture event exceeds its bound")
    try:
        value = json.loads(line)
    except (ValueError, UnicodeError) as error:
        raise AssertionError("fixture emitted invalid JSON") from error
    require(isinstance(value, dict), "fixture event is not an object")
    kind = value.get("kind")
    require(kind in {"ready", "hello", "request", "error"}, "fixture event kind is invalid")
    if kind == "ready":
        require(type(value.get("port")) is int and 1 <= value["port"] <= 65535, "fixture readiness port is invalid")
        require(value.get("root") == "root.pem" and value.get("wrong_root") == "wrong-root.pem", "fixture certificate names escaped their owner")
    elif kind == "hello":
        require(value.get("sni") in {HOST, WRONG_HOST, "", "unsupported"}, "fixture TLS identity exceeded its whitelist")
    elif kind == "request":
        require(value.get("method") == "GET" and value.get("path") == "/dns-query", "fixture HTTP request changed")
        require(isinstance(value.get("name"), str) and 0 < len(value["name"]) <= 253, "fixture question name exceeds its bound")
        for field in ["protocol", "id", "qtype", "qclass", "body_bytes", "status"]:
            require(type(value.get(field)) is int, "fixture request scalar is not an integer")
        require(value["protocol"] in {1, 2} and 0 <= value["id"] <= 65535
                and value["qtype"] in {1, 16, 28} and value["qclass"] == 1
                and value["body_bytes"] == 0 and value["status"] in {200, 500}, "fixture request metadata is invalid")
    return value


class DohFixture:
    def __init__(self, binary, protocol, status=200):
        self.binary, self.protocol, self.status = binary, protocol, status
        self.thread = None
        self.process = None
        self.records = []
        self.lock = threading.Lock()
        self.error = None
        self.readiness = threading.Event()

    def __enter__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="mihomo-doh-fixture-")
        self.root = Path(self.directory.name)
        self.capture = (self.root / "fixture-stderr.log").open("wb")
        (self.root / "empty-trust").mkdir()
        try:
            environment = dict(os.environ, GODEBUG="")
            self.process = subprocess.Popen([str(self.binary), "--directory", str(self.root), "--protocol", self.protocol, "--status", str(self.status)],
                                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=self.capture, env=environment)
            self.thread = threading.Thread(target=self.read_events, name="doh-fixture-ledger")
            self.thread.start()
            require(self.readiness.wait(5), "DoH fixture readiness deadline")
            self.check()
            ready = next((item for item in self.events() if item["kind"] == "ready"), None)
            require(ready is not None, "DoH fixture failed before readiness")
            self.port = ready["port"]
            require((self.root / "root.pem").is_file() and (self.root / "wrong-root.pem").is_file(), "DoH fixture did not create its private CA files")
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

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
                    raise AssertionError("DoH fixture reported failure")
                if event["kind"] == "ready":
                    self.readiness.set()
        except BaseException as error:
            with self.lock:
                self.error = type(error).__name__
        finally:
            self.readiness.set()

    def check(self):
        with self.lock:
            require(self.error is None, "DoH fixture ledger failed")

    def events(self):
        self.check()
        with self.lock:
            return list(self.records)

    def wait_for(self, predicate):
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            values = self.events()
            if predicate(values):
                return values
            time.sleep(.005)
        raise AssertionError("fixture ledger observation deadline")

    def environment(self, *, trusted=True):
        # The pinned core was built by Go 1.27 with an older module's default
        # x509sslcertoverrideplatform=0. Explicitly enable SSL_CERT_FILE on
        # Darwin without changing system trust or bypassing verification.
        return {"SSL_CERT_FILE": str(self.root / ("root.pem" if trusted else "wrong-root.pem")),
                "SSL_CERT_DIR": str(self.root / "empty-trust"), "GODEBUG": "x509sslcertoverrideplatform=1"}

    def __exit__(self, *_):
        original_failure = sys.exc_info()[0] is not None
        failure = None
        try:
            if self.process is not None:
                if self.process.poll() is None:
                    self.process.terminate()
                    try:
                        self.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.process.kill()
                        self.process.wait(timeout=5)
                        raise AssertionError("DoH fixture required forced termination")
                require(self.process.returncode == 0, "DoH fixture exited unsuccessfully")
        except BaseException as error:
            failure = error
        finally:
            if self.thread is not None:
                self.thread.join(3)
                if self.thread.is_alive():
                    failure = AssertionError("DoH fixture ledger did not stop")
            if self.process is not None and self.process.stdout is not None:
                self.process.stdout.close()
            self.capture.close()
            self.directory.cleanup()
        if failure is not None and not original_failure:
            raise failure
        if not original_failure:
            self.check()


class DohCandidate(Candidate):
    """Reuse Candidate's bounded termination with DNS readiness and child CA env."""
    def __enter__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="mihomo-doh-core-")
        root = Path(self.directory.name)
        (root / "config.yaml").write_text(self.config, encoding="utf-8")
        self.capture = (root / "startup.log").open("wb")
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith(("CLASH_", "MIHOMO_"))
                       and key.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}}
        environment.update(self.environment)
        environment["NO_PROXY"] = "*"
        config = json.loads(self.config)
        dns_port = int(config["dns"]["listen"].rsplit(":", 1)[1])
        try:
            self.process = subprocess.Popen([str(self.binary), "-d", str(root)], cwd=root, env=environment,
                                            stdin=subprocess.DEVNULL, stdout=self.capture, stderr=self.capture)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                require(self.process.poll() is None, "candidate exited before DoH readiness")
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=.1), socket.create_connection(("127.0.0.1", dns_port), timeout=.1):
                        # Do not reserve/probe UDP by binding: that can steal its
                        # port during Go's asynchronous DNS listener startup.
                        if self.name != "go" or "DNS server(UDP) listening at:" in (root / "startup.log").read_text(errors="replace"):
                            return self
                except OSError:
                    pass
                time.sleep(.02)
            raise AssertionError("candidate DNS TCP/UDP readiness deadline")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *arguments):
        try:
            return super().__exit__(*arguments)
        finally:
            self.capture.close()


def configuration(mixed, dns_port, fixture, bootstrap, main, *, policy_name=None, host=HOST):
    endpoint = f"https://{host}:{fixture.port}/dns-query"
    dns = {"enable": True, "listen": f"127.0.0.1:{dns_port}", "enhanced-mode": "normal", "ipv6": False,
           "use-hosts": False, "use-system-hosts": False,
           "default-nameserver": [f"127.0.0.1:{bootstrap.port}"], "nameserver": [endpoint]}
    if policy_name is not None:
        dns["nameserver"] = [f"127.0.0.1:{main.port}"]
        dns["nameserver-policy"] = {policy_name: [endpoint]}
    return {"mixed-port": mixed, "allow-lan": False, "bind-address": "127.0.0.1", "mode": "rule", "ipv6": False,
            "log-level": "info", "geo-auto-update": False,
            "geox-url": {key: f"http://127.0.0.1:{main.port}/unused" for key in ["geo-ip", "geo-site", "mmdb", "asn"]},
            "profile": {"store-selected": False, "store-fake-ip": False}, "dns": dns, "rules": ["MATCH,DIRECT"]}


def assert_identity(records, name, qtype, port, protocol, *, status=200, host=HOST):
    requests = [record for record in records if record["kind"] == "request"]
    require(bool(requests), "DoH origin received no functional GET")
    sni = "" if host == IP_HOST else host
    for record in requests:
        require(record["method"] == "GET" and record["path"] == "/dns-query"
                and record["authority"] == f"{host}:{port}" and record["sni"] == sni
                and record["protocol"] == (2 if protocol == "h2" else 1), "DoH HTTP identity or ALPN changed")
        require(record["id"] == 0 and record["name"] == name and record["qtype"] == qtype
                and record["qclass"] == 1 and record["body_bytes"] == 0
                and record["accept"] == "application/dns-message" and record["status"] == status,
                "DoH GET DNS identity or question changed")


def assert_bootstrap(bootstrap, main, host):
    if host == IP_HOST:
        require(not bootstrap, "literal-IP DoH unexpectedly used bootstrap DNS")
    else:
        require(0 < len(bootstrap) <= 32 and all(record[0] == host for record in bootstrap),
                "endpoint bootstrap leaked a client question or omitted the explicit default role")
    require(not main, "DoH exchange silently fell back to plain main DNS")


def servfail(port, name):
    response = query(port, name, 1, identifier=0x4261)
    require(response["rcode"] == 2, "failed DoH exchange did not return SERVFAIL")


def run_case(engine, binary, fixture_binary, case):
    protocol = "h2" if case.startswith("h2") else "h1"
    status = 500 if "http500" in case else 200
    host = IP_HOST if "literal-ip" in case else WRONG_HOST if case == "wrong-hostname-servfail" else HOST
    name = case + ".synthetic.test"
    with DohFixture(fixture_binary, protocol, status) as fixture, Upstream() as bootstrap, Upstream() as main:
        mixed = free_port()
        for _ in range(32):
            dns_port = free_port()
            if dns_port != mixed:
                break
        else:
            raise AssertionError("fixture port allocation budget exhausted")
        config = configuration(mixed, dns_port, fixture, bootstrap, main,
                               policy_name=name if status == 500 else None, host=host)
        trusted = case != "wrong-ca-servfail"
        with DohCandidate(engine, binary, mixed, json.dumps(config), environment=fixture.environment(trusted=trusted)):
            if "address-resolver" in case:
                with EchoEndpoint() as echo, GoLoopbackBridge(mixed) as bridge:
                    exchange(bridge.port, "http" if "http-address" in case else "socks5", echo.port, host=name)
            elif case.endswith("servfail") or status == 500:
                servfail(dns_port, name)
            else:
                kind = 16 if case == "h1-service-txt" else 1
                response = query(dns_port, name, kind, tcp=case == "h2-tcp-service-a", identifier=0x4261)
                expected = [b"synthetic"] if kind == 16 else "127.0.0.1"
                require(response["rcode"] == 0 and len(response["answers"]) == 1
                        and response["answers"][0]["type"] == kind and response["answers"][0]["data"] == expected,
                        "DoH service answer changed")
        records = fixture.wait_for(lambda values: any(item["kind"] == ("hello" if case.endswith("servfail") else "request") for item in values))
        if case.endswith("servfail"):
            require(not any(item["kind"] == "request" for item in records), "TLS verification failure still sent an HTTP GET")
            require(any(item["kind"] == "hello" and item["sni"] == host for item in records), "TLS rejection did not attempt the configured peer identity")
        else:
            assert_identity(records, name, 16 if case == "h1-service-txt" else 1, fixture.port, protocol, status=status, host=host)
        with bootstrap.lock:
            bootstrap_records = list(bootstrap.records)
        with main.lock:
            main_records = list(main.records)
        assert_bootstrap(bootstrap_records, main_records, host)
        return {"protocol": protocol, "bootstrap_queries": len(bootstrap_records),
                "http_requests": sum(item["kind"] == "request" for item in records), "plain_main_queries": len(main_records)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--fixture-binary", required=True, type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    if not args.go_only and args.rust_binary is None:
        parser.error("--rust-binary is required unless --go-only")
    checks, results, evidence = Checks(), {}, {}
    emit("SCOPE", endpoints="synthetic loopback TLS H1/H2 DNS/echo", request_retries=0, subscriptions=False, real_nodes=False,
         trust="temporary child-process CA only", failure_contract="SERVFAIL required")
    engines = [("go", args.go_binary)] + ([] if args.go_only else [("rust", args.rust_binary)])
    for engine, binary in engines:
        results[engine], evidence[engine] = {}, {}
        for case in CASES:
            before = checks.failed
            def check(case=case):
                evidence[engine][case] = run_case(engine, binary, args.fixture_binary, case)
            checks.case(engine + "/doh/" + case, check)
            results[engine][case] = checks.failed == before
    paired = sum(all(results[engine][case] for engine in ["go", "rust"]) for case in CASES) if not args.go_only else 0
    if not args.go_only and paired != len(CASES):
        checks.failed += 1
        emit("FAIL", case="doh/common-case-completeness", expected=len(CASES), passed=paired)
    summary = {"planned_common_cases": len(CASES), "common_strict_cases": paired, "strict_passed": checks.passed,
               "strict_failed": checks.failed, "results": results, "evidence": evidence, "go_only_diagnostic": args.go_only}
    emit("SUMMARY", **summary)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return int(checks.failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
