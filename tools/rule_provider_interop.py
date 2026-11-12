#!/usr/bin/env python3
"""One-attempt, loopback-only rule-provider acceptance against Go and Rust.

Uses prebuilt binaries, private configurations and pinned synthetic Go MRS
fixtures. Readiness may be polled; functional requests are never retried.
Known malformed-resource, wildcard and inline-view differences are reported
separately from common strict cases. No subscription or user cache is read.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime
import hashlib
import http.client
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

from controller_interop import (ControllerCandidate, TOKEN, expect_status, get,
                                read_head, request)
from dns_interop import Upstream
from go_loopback import GoLoopbackBridge
from tcp_interop import Checks, EchoEndpoint, binary_path, emit, exchange, free_port, require

MAX_FIXTURE_HEX = 64 * 1024
MAX_ORIGIN_BODY = 4 * 1024 * 1024
PLANNED_COMMON_CASES = 34
FIXTURES = Path(__file__).resolve().parents[1] / "crates/mihomo-rule-provider/fixtures"
FIXTURE_DIGESTS = {
    "domain": "e237ad6acbc6bdbfc375384c763d7a0b723f10a1a21b62939c1e4bb3ee2f5783",
    "ipcidr": "f5b0027eab1204bef7fdf00a0d90b67e2c3020b80fe032f6d0c0fb91bdddeaba",
}


def decode_fixture_hex(text, digest):
    require(isinstance(text, str) and len(text) <= MAX_FIXTURE_HEX, "MRS fixture exceeds its bound")
    try:
        value = bytes.fromhex(text)
    except ValueError as error:
        raise AssertionError("MRS fixture is not valid hex") from error
    require(hashlib.sha256(value).hexdigest() == digest, "pinned MRS fixture digest changed")
    return value


def load_fixture(behavior):
    require(behavior in FIXTURE_DIGESTS, "unknown synthetic MRS fixture")
    with (FIXTURES / (behavior + ".mrs.hex")).open(encoding="ascii") as source:
        return decode_fixture_hex(source.read(MAX_FIXTURE_HEX + 1), FIXTURE_DIGESTS[behavior])


def public_metadata(entry, name):
    require(isinstance(entry, dict), "provider metadata is not an object")
    require(entry.get("name") == name and entry.get("type") == "Rule", "provider identity differs")
    require(entry.get("behavior") in {"Domain", "IPCIDR", "Classical"}, "provider behavior differs")
    vehicle = entry.get("vehicleType")
    require(vehicle in {"File", "HTTP", "Inline"}, "provider source differs")
    require(type(entry.get("ruleCount")) is int and 0 <= entry["ruleCount"] <= 262144,
            "provider count is invalid")
    if vehicle != "Inline":
        require(entry.get("format") in {"YamlRule", "TextRule", "MrsRule"}, "provider format differs")
    timestamp = entry.get("updatedAt")
    require(isinstance(timestamp, str) and len(timestamp) <= 64
            and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})", timestamp),
            "provider timestamp is not RFC3339")
    try:
        parsed = datetime.fromisoformat(timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp)
        require(parsed.tzinfo is not None, "provider timestamp lacks its timezone")
    except ValueError as error:
        raise AssertionError("provider timestamp is not RFC3339") from error
    # Inline payload and wrapper telemetry are intentionally not compared.
    keys = ["name", "type", "behavior", "vehicleType", "ruleCount", "updatedAt"]
    if "format" in entry:
        keys.append("format")
    return {key: entry[key] for key in keys}


def write_source(directory, name, body):
    require(isinstance(name, str) and name not in {"", ".", ".."}
            and Path(name).name == name and "/" not in name and "\\" not in name,
            "fixture source name must be one relative component")
    require(isinstance(body, bytes) and len(body) <= MAX_ORIGIN_BODY, "fixture source exceeds its bound")
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / name
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".provider-", dir=directory, delete=False) as output:
            temporary = Path(output.name)
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
        if os.name == "posix":
            temporary.chmod(0o444)
        os.replace(temporary, target)
        temporary = None
        return target
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def fingerprint(path):
    metadata = path.stat()
    return (metadata.st_ino, metadata.st_mtime_ns, metadata.st_size,
            metadata.st_mode & 0o777, hashlib.sha256(read_source(path)).hexdigest())


def read_source(path):
    with path.open("rb") as source:
        body = source.read(MAX_ORIGIN_BODY + 1)
    require(len(body) <= MAX_ORIGIN_BODY, "provider cache/source exceeds its fixture bound")
    return body


class ProviderCandidate(ControllerCandidate):
    def __enter__(self):
        try:
            return super().__enter__()
        except BaseException:
            # ControllerCandidate already reaps a process that was launched;
            # this also closes the capture when Popen itself failed.
            output = getattr(self, "output", None)
            if output is not None and not output.closed:
                output.close()
            raise


class RuleOrigin:
    """One owned worker, one active socket, 256 requests and a 4 MiB body cap."""
    def __init__(self, body):
        require(isinstance(body, bytes) and len(body) <= MAX_ORIGIN_BODY, "origin body exceeds its bound")
        self.response = (200, body)
        self.lock = threading.Lock()
        self.events = 0
        self.error = None

    def __enter__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind(("127.0.0.1", 0))
            self.listener.listen(4)
            self.listener.settimeout(.1)
            self.port = self.listener.getsockname()[1]
            self.stopped = threading.Event()
            self.thread = threading.Thread(target=self.serve, name="rule-provider-origin")
            self.thread.start()
            return self
        except BaseException:
            self.listener.close()
            raise

    def set(self, status, body):
        require(type(status) is int and 100 <= status <= 599, "invalid synthetic HTTP status")
        require(isinstance(body, bytes) and len(body) <= MAX_ORIGIN_BODY, "origin body exceeds its bound")
        with self.lock:
            self.response = (status, body)

    def count(self):
        with self.lock:
            return self.events

    def serve(self):
        try:
            while not self.stopped.is_set():
                try:
                    stream, _ = self.listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                with stream:
                    stream.settimeout(2)
                    try:
                        line = read_head(stream).split(b"\r\n", 1)[0].split()
                        require(len(line) == 3 and line[0] == b"GET", "invalid provider origin request")
                        with self.lock:
                            require(self.events < 256, "provider origin request budget exceeded")
                            self.events += 1
                            status, body = self.response
                        header = f"HTTP/1.1 {status} Fixture\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                        stream.sendall(header.encode("ascii") + body)
                    except (OSError, AssertionError) as error:
                        if not self.stopped.is_set():
                            self.error = type(error).__name__
                        return
        finally:
            self.listener.close()

    def __exit__(self, *_):
        self.stopped.set()
        self.listener.close()
        self.thread.join(3)
        require(not self.thread.is_alive(), "provider HTTP origin did not stop")
        require(self.error is None, "provider HTTP origin failed")


def configuration(dns, disabled, providers, rules):
    ports = []
    for _ in range(3):
        for _attempt in range(32):
            port = free_port()
            if port not in ports:
                ports.append(port)
                break
        else:
            raise AssertionError("fixture port allocation budget exhausted")
    return {
        "mixed-port": ports[0], "external-controller": f"127.0.0.1:{ports[1]}",
        "secret": TOKEN, "allow-lan": False, "bind-address": "127.0.0.1", "mode": "rule",
        # Go's outbound rule resolution follows this switch independently of dns.ipv6.
        "ipv6": False,
        "log-level": "silent", "geo-auto-update": False,
        "geox-url": {key: f"http://127.0.0.1:{disabled}/unused" for key in ["geo-ip", "geo-site", "mmdb", "asn"]},
        "profile": {"store-selected": False, "store-fake-ip": False},
        "dns": {"enable": True, "listen": f"127.0.0.1:{ports[2]}", "enhanced-mode": "normal", "ipv6": False,
                "nameserver": [f"127.0.0.1:{dns.port}"], "use-hosts": False, "use-system-hosts": False},
        "rule-providers": providers, "rules": rules,
    }


def api(candidate, method, path):
    try:
        return request(candidate.api, method, path)
    except http.client.HTTPException as error:
        raise AssertionError("provider controller response failed") from error


def view(candidate, name="p"):
    response = expect_status(api(candidate, "GET", "/providers/rules"), 200).json()
    require(isinstance(response.get("providers"), dict) and name in response["providers"], "provider inventory omitted its name")
    return public_metadata(response["providers"][name], name)


def ready(candidate, expected):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        require(candidate.process.poll() is None, "candidate exited during provider initialization")
        try:
            value = get(candidate.api, "/providers/rules")["providers"]
            if all(public_metadata(value[name], name)["ruleCount"] == count for name, count in expected.items()):
                with socket.create_connection(("127.0.0.1", candidate.config["mixed-port"]), timeout=.1):
                    return
        except (OSError, http.client.HTTPException, AssertionError, KeyError):
            pass
        time.sleep(.02)
    raise AssertionError("providers did not finish initialization")


@contextmanager
def session(name, binary, directory, dns, disabled, providers, rules, expected):
    config = configuration(dns, disabled, providers, rules)
    with ProviderCandidate(name, binary, config, directory) as candidate:
        ready(candidate, expected)
        with GoLoopbackBridge(config["mixed-port"]) as bridge:
            candidate.tunnel_port = bridge.port
            yield candidate


class Suite:
    def __init__(self):
        self.strict, self.policy = Checks(), Checks()
        self.results, self.observations = {}, {}

    def case(self, engine, name, check):
        before = self.strict.failed
        result = self.strict.case(engine + "/" + name, check)
        self.results.setdefault(engine, {})[name] = self.strict.failed == before
        return result

    def observe(self, engine, name, result):
        self.observations.setdefault(name, {})[engine] = result


def tunnel(candidate, protocol, echo, *, host="127.0.0.1", delivered):
    return exchange(candidate.tunnel_port, protocol, echo.port, host=host, expected=delivered)


def run_catalog(suite, engine, binary, root, dns, disabled, echo, blocked):
    directory = root / "catalog"
    mrs = load_fixture("domain")
    sources = {
        "domain.yaml": b'payload:\n  - "no-dns.yaml.provider.test"\n',
        "classical.yaml": f'payload:\n  - "DOMAIN,no-dns.classical-yaml.provider.test"\n  - "DST-PORT,{blocked.port}"\n'.encode(),
        "classical.txt": b"# synthetic\nDOMAIN,no-dns.classical-text.provider.test\n",
        "domain.mrs": mrs,
    }
    paths = [write_source(directory, name, body) for name, body in sources.items()]
    before = {path.name: fingerprint(path) for path in paths}
    with RuleOrigin(mrs) as origin:
        providers = {
            "inline": {"type": "inline", "behavior": "domain", "payload": ["no-dns.inline.provider.test"]},
            "yaml": {"type": "file", "behavior": "domain", "path": "domain.yaml"},
            "classical-yaml": {"type": "file", "behavior": "classical", "path": "classical.yaml"},
            "classical-text": {"type": "file", "behavior": "classical", "format": "text", "path": "classical.txt"},
            "mrs": {"type": "file", "behavior": "domain", "format": "mrs", "path": "domain.mrs"},
            "http-mrs": {"type": "http", "behavior": "domain", "format": "mrs", "path": "cache.mrs", "url": f"http://127.0.0.1:{origin.port}/rules", "interval": 0},
        }
        order = ["inline", "yaml", "classical-yaml", "classical-text", "mrs", "http-mrs"]
        rules = [f"RULE-SET,{name},REJECT" for name in order] + ["MATCH,DIRECT"]
        counts = dict(zip(order, [1, 1, 2, 1, 8, 8]))
        with session(engine, binary, directory, dns, disabled, providers, rules, counts) as candidate:
            def inventory():
                expected = [("inline", "Inline", "Domain", None), ("yaml", "File", "Domain", "YamlRule"),
                            ("classical-yaml", "File", "Classical", "YamlRule"), ("classical-text", "File", "Classical", "TextRule"),
                            ("mrs", "File", "Domain", "MrsRule"), ("http-mrs", "HTTP", "Domain", "MrsRule")]
                for name, vehicle, behavior, form in expected:
                    value = view(candidate, name)
                    require(value["vehicleType"] == vehicle and value["behavior"] == behavior
                            and value["ruleCount"] == counts[name], "provider public metadata differs")
                    if form is not None:
                        require(value["format"] == form, "provider format differs")
            suite.case(engine, "catalog-public-metadata", inventory)
            def identities():
                values = expect_status(api(candidate, "GET", "/rules"), 200).json()["rules"]
                require(len(values) == len(rules), "RULE-SET was expanded in the public rule inventory")
                for index, name in enumerate(order):
                    value = values[index]
                    require(value["index"] == index and value["type"] == "RuleSet" and value["payload"] == name
                            and value["proxy"] == "REJECT" and value["size"] == -1, "outer rule identity differs")
            suite.case(engine, "catalog-outer-rule-identities", identities)
            suite.case(engine, "file-sources-remain-read-only", lambda: require(
                before == {path.name: fingerprint(path) for path in paths}, "loading rewrote a file provider source"))
            suite.case(engine, "http-domain-mrs-cache-bytes", lambda: require(
                origin.count() == 1 and read_source(directory / "cache.mrs") == mrs, "binary MRS download/cache differs"))
            for case, protocol, host, endpoint, delivered in [
                ("inline-domain-socks-reject", "socks5", "no-dns.inline.provider.test", echo, False),
                ("yaml-domain-http-reject", "http", "no-dns.yaml.provider.test", echo, False),
                ("yaml-classical-socks-reject", "socks5", "no-dns.classical-yaml.provider.test", echo, False),
                ("yaml-classical-port-http-reject", "http", "127.0.0.1", blocked, False),
                ("text-classical-http-reject", "http", "no-dns.classical-text.provider.test", echo, False),
                ("mrs-domain-subdomain-socks-reject", "socks5", "www.only.test", echo, False),
                ("mrs-domain-apex-http-reject", "http", "include.test", echo, False),
                ("literal-socks-direct-echo", "socks5", "127.0.0.1", echo, True),
                ("literal-http-direct-echo", "http", "127.0.0.1", echo, True),
            ]:
                suite.case(engine, case, lambda protocol=protocol, host=host, endpoint=endpoint, delivered=delivered:
                           tunnel(candidate, protocol, endpoint, host=host, delivered=delivered))
            names = ["no-dns.inline.provider.test", "no-dns.yaml.provider.test", "no-dns.classical-yaml.provider.test",
                     "no-dns.classical-text.provider.test", "www.only.test", "include.test"]
            suite.case(engine, "domain-matches-did-not-query-dns", lambda: require(
                all(dns.count(name) == 0 for name in names), "domain provider disclosed a rejected domain to DNS"))
            raw = expect_status(api(candidate, "GET", "/providers/rules"), 200).json()["providers"]["inline"]
            suite.observe(engine, "inline-payload-view", {"payload_present": "payload" in raw})


def run_ip(suite, engine, binary, root, dns, disabled, echo):
    for suffix, form, body, count, host in [("text", "text", b"127.0.0.2/32\n", 1, "127.0.0.2"),
                                            ("mrs", "mrs", load_fixture("ipcidr"), 5, "127.0.0.1")]:
        directory = root / ("ip-" + suffix)
        source = write_source(directory, "ip.rules", body)
        before = fingerprint(source)
        providers = {"p": {"type": "file", "behavior": "ipcidr", "format": form, "path": source.name}}
        with session(engine, binary, directory, dns, disabled, providers, ["RULE-SET,p,REJECT", "MATCH,DIRECT"], {"p": count}) as candidate:
            def metadata():
                value = view(candidate)
                require(value["behavior"] == "IPCIDR" and value["ruleCount"] == count
                        and fingerprint(source) == before, "IP provider metadata or source ownership differs")
            suite.case(engine, "ip-" + suffix + "-metadata-source", metadata)
            suite.case(engine, "ip-" + suffix + "-socks-reject", lambda: tunnel(candidate, "socks5", echo, host=host, delivered=False))
            if suffix == "text":
                suite.case(engine, "ip-text-negative-literal-http-direct", lambda: tunnel(candidate, "http", echo, delivered=True))


def run_http(suite, engine, binary, root, dns, disabled, echo, *, warm):
    directory = root / ("http-warm" if warm else "http-cold")
    initial = b"no-dns.cached.provider.test\n" if warm else b"no-dns.old.provider.test\n"
    if warm:
        cache = write_source(directory, "cache.rules", initial)
        # This is an owned HTTP cache, not a read-only file-provider source.
        # Go replaces cache bytes by opening the existing file for writing.
        if os.name == "posix":
            cache.chmod(0o644)
    with RuleOrigin(initial) as origin:
        if warm:
            origin.set(500, b"unavailable")
        providers = {"p": {"type": "http", "behavior": "domain", "format": "text", "path": "cache.rules",
                           "url": f"http://127.0.0.1:{origin.port}/rules", "interval": 0}}
        with session(engine, binary, directory, dns, disabled, providers, ["RULE-SET,p,REJECT", "MATCH,DIRECT"], {"p": 1}) as candidate:
            before = view(candidate)
            suite.case(engine, "http-warm-interval0-no-fetch" if warm else "http-cold-load-cache", lambda: require(
                origin.count() == (0 if warm else 1) and read_source(directory / "cache.rules") == initial,
                "initial HTTP cache precedence or interval-zero behavior differs"))
            changed = b"no-dns.new.provider.test\n"
            def update():
                origin.set(200, changed)
                expect_status(api(candidate, "PUT", "/providers/rules/p"), 204)
                require(view(candidate)["updatedAt"] != before["updatedAt"], "successful provider refresh did not update time")
                require(read_source(directory / "cache.rules") == changed, "successful provider refresh did not commit cache")
                require(origin.count() == (1 if warm else 2), "interval-zero manual refresh request count differs")
            suite.case(engine, "http-warm-manual-put" if warm else "http-interval0-manual-put", update)
            suite.case(engine, "http-warm-refreshed-socks-reject" if warm else "http-refreshed-socks-reject",
                       lambda: tunnel(candidate, "socks5", echo, host="no-dns.new.provider.test", delivered=False))
            if warm:
                return
            suite.case(engine, "http-refreshed-negative-literal-direct", lambda: tunnel(candidate, "http", echo, delivered=True))
            committed = view(candidate)
            def failure():
                origin.set(500, b"unavailable")
                expect_status(api(candidate, "PUT", "/providers/rules/p"), 503)
                require(view(candidate)["updatedAt"] == committed["updatedAt"], "failed refresh changed public timestamp")
                require(read_source(directory / "cache.rules") == changed, "failed refresh changed cached bytes")
                require(origin.count() == 3, "HTTP failure request was lost or retried")
            suite.case(engine, "http500-preserves-time-cache", failure)
            suite.case(engine, "http500-preserves-routing", lambda: tunnel(candidate, "socks5", echo, host="no-dns.new.provider.test", delivered=False))
            malformed = b"valid.policy.test\ninvalid/pattern\n"
            origin.set(200, malformed)
            result = api(candidate, "PUT", "/providers/rules/p")
            observed = {"status": result.status, "rule_count": view(candidate)["ruleCount"],
                        "cache_replaced": read_source(directory / "cache.rules") == malformed}
            suite.observe(engine, "malformed-resource-transaction", observed)
            suite.policy.case(engine + "/malformed-resource-policy", lambda: require(
                result.status == (503 if engine == "rust" else 204), "known invalid-entry policy changed"))


def run_semantics(suite, engine, binary, root, dns, disabled, echo):
    for suffix, payload, modifiers in [
        ("lazy", ["DOMAIN,no-dns.lazy.provider.test", "IP-CIDR,127.0.0.0/8"], ""),
        ("no-resolve", ["IP-CIDR,127.0.0.0/8", "DOMAIN,no-dns.no-resolve.provider.test"], ",no-resolve"),
        ("source", ["IP-CIDR,127.0.0.0/8"], ",src"),
    ]:
        directory = root / suffix
        source = write_source(directory, "classical.txt", ("\n".join(payload) + "\n").encode())
        providers = {"p": {"type": "file", "behavior": "classical", "format": "text", "path": source.name}}
        with session(engine, binary, directory, dns, disabled, providers, [f"RULE-SET,p,REJECT{modifiers}", "MATCH,DIRECT"], {"p": len(payload)}) as candidate:
            host = f"no-dns.{suffix}.provider.test"
            def without_dns():
                tunnel(candidate, "socks5", echo, host=host, delivered=False)
                require(dns.count(host) == 0, "provider modifier/order caused an unexpected DNS lookup")
            suite.case(engine, suffix + "-domain-no-dns", without_dns)
            if suffix == "lazy":
                def reached_ip():
                    hostname = "resolve-ip.provider.test"
                    baseline = dns.count(hostname)
                    tunnel(candidate, "http", echo, host=hostname, delivered=False)
                    require(dns.count(hostname) - baseline == 1, "reached classical IP rule did not use one controlled DNS query")
                suite.case(engine, "lazy-reached-ip-resolves-locally", reached_ip)
            elif suffix == "no-resolve":
                suite.case(engine, "no-resolve-known-ip-still-matches", lambda: tunnel(candidate, "http", echo, delivered=False))
            else:
                def source_port():
                    write_source(directory, source.name, f"SRC-PORT,{echo.port}\n".encode())
                    before = fingerprint(source)
                    expect_status(api(candidate, "PUT", "/providers/rules/p"), 204)
                    tunnel(candidate, "http", echo, delivered=False)
                    require(fingerprint(source) == before, "manual file refresh rewrote its source")
                suite.case(engine, "source-port-swap-file-manual-readonly", source_port)


def run_wildcard_policy(suite, engine, binary, root, dns, disabled, echo):
    providers = {"p": {"type": "inline", "behavior": "domain", "payload": ["*.test", "a.foo.test"]}}
    with session(engine, binary, root / "wildcard-policy", dns, disabled, providers,
                 ["RULE-SET,p,REJECT", "MATCH,DIRECT"], {"p": 2}) as candidate:
        # A known Go compressed-set miss is permitted to resolve only through
        # the controlled loopback DNS fixture; this is not a common strict case.
        result = tunnel(candidate, "socks5", echo, host="foo.test", delivered=None)
        observed = {"delivered": result["delivered"]}
        suite.observe(engine, "wildcard-complete-backtracking", observed)
        suite.policy.case(engine + "/wildcard-backtracking-policy", lambda: require(
            result["delivered"] == (engine == "go"), "known compressed-wildcard policy changed"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", "--rust-bin", required=True, type=binary_path)
    parser.add_argument("--go-binary", "--go-bin", required=True, type=binary_path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    suite = Suite()
    emit("SCOPE", real_nodes=False, subscriptions=False, request_retries=0,
         endpoints="synthetic loopback HTTP/DNS/echo", readiness_polling=True)
    with tempfile.TemporaryDirectory(prefix="mihomo-rule-provider-interop-") as temporary:
        root = Path(temporary)
        for engine, binary in [("go", args.go_binary), ("rust", args.rust_binary)]:
            try:
                with EchoEndpoint() as echo, EchoEndpoint() as blocked, Upstream() as dns, socket.socket() as disabled:
                    disabled.bind(("127.0.0.1", 0))
                    port = disabled.getsockname()[1]
                    candidate_root = root / engine
                    run_catalog(suite, engine, binary, candidate_root, dns, port, echo, blocked)
                    run_ip(suite, engine, binary, candidate_root, dns, port, echo)
                    run_http(suite, engine, binary, candidate_root, dns, port, echo, warm=False)
                    run_http(suite, engine, binary, candidate_root, dns, port, echo, warm=True)
                    run_semantics(suite, engine, binary, candidate_root, dns, port, echo)
                    run_wildcard_policy(suite, engine, binary, candidate_root, dns, port, echo)
            except (AssertionError, OSError, ValueError, KeyError, http.client.HTTPException, subprocess.SubprocessError) as error:
                suite.strict.failed += 1
                emit("FAIL", case=engine + "/fixture-or-candidate-lifecycle", error=type(error).__name__)
    for name, values in suite.observations.items():
        suite.strict.observe(name, values)
    common = set(suite.results.get("go", {})) & set(suite.results.get("rust", {}))
    paired_passed = sum(all(suite.results[engine][case] for engine in ["go", "rust"]) for case in common)
    if paired_passed != PLANNED_COMMON_CASES:
        suite.strict.failed += 1
        emit("FAIL", case="common-case-completeness", expected=PLANNED_COMMON_CASES, passed=paired_passed)
    summary = {"planned_common_cases": PLANNED_COMMON_CASES, "common_strict_cases": paired_passed,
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
