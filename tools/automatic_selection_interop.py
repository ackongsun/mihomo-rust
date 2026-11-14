#!/usr/bin/env python3
"""All-local automatic selection acceptance against prebuilt Go and Rust.

Only readiness reads repeat. Functional mutations, probes, flows and reloads
are sent once. The exclusive JSONL artifact includes actual TCP markers,
fixed/now, TERM exit codes and before/after input SHA256 digests.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import socket
import subprocess
import threading
import time
from urllib.parse import urlencode

from controller_interop import (
    HeadOrigin, TOKEN, expect_error, expect_status, fixture_environment,
    get, named_path, read_head, request,
)
from tcp_interop import Candidate, binary_path, free_port, require

AUTO = "自动选择"
FALLBACK = "备选"
GROUPS = (AUTO, FALLBACK)


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def configuration(api, mixed, origin, proxy_a, proxy_b):
    url = f"http://127.0.0.1:{origin}/health"
    automatic = [
        {"name": name, "type": kind, "proxies": ["node-a", "node-b"],
         "url": url, "interval": 1, "timeout": 1000,
         **({"tolerance": 0} if kind == "url-test" else {})}
        for name, kind in ((AUTO, "url-test"), (FALLBACK, "fallback"), ("balanced", "load-balance"))
    ]
    return {
        "external-controller": f"127.0.0.1:{api}", "secret": TOKEN,
        "mixed-port": mixed, "allow-lan": False, "bind-address": "127.0.0.1",
        "mode": "rule", "log-level": "silent", "dns": {"enable": False},
        "geo-auto-update": False, "profile": {"store-selected": True},
        "geox-url": {key: f"http://127.0.0.1:{origin}/unused-{key}"
                     for key in ("geo-ip", "geo-site", "mmdb", "asn")},
        "proxies": [{"name": name, "type": "http", "server": "127.0.0.1", "port": port}
                    for name, port in (("node-a", proxy_a), ("node-b", proxy_b))],
        "proxy-groups": [
            {"name": "choice", "type": "select", "proxies": [AUTO, FALLBACK, "node-a", "node-b"]},
            *automatic,
        ],
        "rules": ["MATCH,choice"],
    }


def candidate_configuration(name, api, mixed, origin, proxy_a, proxy_b):
    config = configuration(api, mixed, origin, proxy_a, proxy_b)
    if name == "go":
        for group in config["proxy-groups"][1:]:
            group["lazy"] = False
    return config


class MarkerProxy(HeadOrigin):
    """One bounded fixture thread; accepts only the owned literal target."""

    def __init__(self, origin_port, marker, delay):
        self.origin_port, self.marker = origin_port, marker
        self.settings = threading.Lock()
        self.delay, self.alive = delay, True
        self.completed_heads = 0

    def head_count(self):
        with self.lock:
            return self.completed_heads

    def set_health(self, *, delay=None, alive=None):
        with self.settings:
            if delay is not None:
                self.delay = delay
            if alive is not None:
                self.alive = alive

    def serve(self):
        while not self.stopped.is_set():
            try:
                stream, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with stream:
                try:
                    first = read_head(stream).split(b"\r\n", 1)[0].decode("ascii").split()
                    require(first == ["CONNECT", f"127.0.0.1:{self.origin_port}", "HTTP/1.1"],
                            "marker proxy received a non-owned destination")
                    stream.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    method, path, _ = read_head(stream).split(b"\r\n", 1)[0].decode("ascii").split()
                    require((method, path) in (("HEAD", "/health"), ("GET", "/flow")),
                            "marker proxy received an unexpected request")
                    with self.lock:
                        require(len(self.events) < 2048, "marker request budget exceeded")
                        self.events.append((method, path))
                    with self.settings:
                        alive, delay = self.alive, self.delay
                    if method == "HEAD":
                        if not alive:
                            with self.lock:
                                self.completed_heads += 1
                            continue
                        time.sleep(delay)
                    body = self.marker.encode() if method == "GET" else b""
                    status = 200 if method == "GET" else 204
                    stream.sendall(f"HTTP/1.1 {status} Fixture\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
                    if method == "HEAD":
                        with self.lock:
                            self.completed_heads += 1
                except (AssertionError, OSError, UnicodeError, ValueError):
                    continue


class Report:
    def __init__(self, output):
        self.output, self.failed = output, 0

    def emit(self, kind, **fields):
        text = json.dumps({"kind": kind, **fields}, sort_keys=True, ensure_ascii=False)
        self.output.write(text + "\n")
        self.output.flush()
        print(text, flush=True)

    def case(self, name, function):
        try:
            function()
        except (AssertionError, OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException) as error:
            self.failed += 1
            self.emit("FAIL", case=name, error=str(error))
        else:
            self.emit("PASS", case=name)


def state(candidate, group, report, label):
    value = get(candidate.api, named_path("proxies", group))
    report.emit("VIEW", candidate=candidate.name, label=label, group=group,
                now=value.get("now"), fixed=value.get("fixed"),
                health_stale=value.get("health-stale"), last_probe_age_ms=value.get("last-probe-age-ms"))
    if group in GROUPS:
        require("fixed" in value, "automatic group fixed field missing")
        require(isinstance(value["fixed"], str), "automatic group fixed field must be a string")
        require(isinstance(value.get("now"), str) and value["now"], "automatic group now must be a nonempty string")
    return value


def put(candidate, group, member, report):
    response = expect_status(request(candidate.api, "PUT", named_path("proxies", group), body={"name": member}), 204)
    report.emit("MUTATION", candidate=candidate.name, method="PUT", group=group, member=member, status=response.status)


def unfix(candidate, group, report):
    response = expect_status(request(candidate.api, "DELETE", named_path("proxies", group)), 204)
    report.emit("MUTATION", candidate=candidate.name, method="DELETE", group=group, status=response.status)


def readiness_predicate(name, groups, histories, head_counts, *, baseline=None,
                        expected=None, node_alive=(True, True), elapsed_ms=None):
    """Go API histories and Rust automatic routing health are separate evidence."""
    if len(head_counts) != 2 or not all(type(count) is int and count > 0 for count in head_counts):
        return False
    if baseline is not None and (len(baseline) != 2 or not all(
        count > before for count, before in zip(head_counts, baseline)
    )):
        return False
    if name == "go":
        if len(histories) != len(node_alive) or not all(
            history and type(history[-1].get("delay")) is int
            and (history[-1]["delay"] > 0) == alive
            for history, alive in zip(histories, node_alive)
        ):
            return False
    elif name == "rust":
        if not groups or not all(
            group.get("health-stale") is False
            and type(group.get("last-probe-age-ms")) is int
            and group["last-probe-age-ms"] >= 0
            and (elapsed_ms is None or group["last-probe-age-ms"] <= elapsed_ms)
            for group in groups.values()
        ):
            return False
    else:
        return False
    return all(all(groups.get(group, {}).get(key) == value for key, value in fields.items())
               for group, fields in (expected or {}).items())


def ready(candidate, config, report, proxies, *, phase="initial", baseline=None,
          expected=None, node_alive=(True, True)):
    """Bounded, recorded read-only polling of phase-specific health publication."""
    started = time.monotonic()
    deadline = started + 15
    url = config["proxy-groups"][1]["url"]
    poll = 0
    while time.monotonic() < deadline:
        poll += 1
        require(candidate.process.poll() is None, "candidate exited during health readiness")
        try:
            nodes = ([get(candidate.api, named_path("proxies", name)) for name in ("node-a", "node-b")]
                     if candidate.name == "go" else [])
            groups = {name: get(candidate.api, named_path("proxies", name)) for name in (*GROUPS, "balanced")}
            histories = [node.get("extra", {}).get(url, {}).get("history", []) for node in nodes]
            counts = [proxy.head_count() for proxy in proxies]
            elapsed_ms = int((time.monotonic() - started) * 1000)
            complete = readiness_predicate(candidate.name, groups, histories, counts,
                                           baseline=baseline, expected=expected, node_alive=node_alive,
                                           elapsed_ms=elapsed_ms if baseline is not None else None)
            report.emit("READINESS_POLL", candidate=candidate.name, phase=phase, poll=poll,
                        elapsed_ms=elapsed_ms, complete=complete, head_counts=counts,
                        baseline=baseline, expected=expected,
                        groups={name: {key: value.get(key) for key in
                                       ("now", "fixed", "health-stale", "last-probe-age-ms")}
                                for name, value in groups.items()},
                        latest_history=[history[-1:] for history in histories])
            if complete:
                report.emit("READY", candidate=candidate.name, phase=phase, polls=poll,
                            criterion="post-up and per-URL positive HEAD history" if candidate.name == "go"
                            else "fresh routing group last-probe and owned completed HEAD counts")
                return
        except (OSError, http.client.HTTPException) as error:
            report.emit("READINESS_POLL", candidate=candidate.name, phase=phase, poll=poll, error=str(error))
        time.sleep(.05)
    report.emit("READINESS_TIMEOUT", candidate=candidate.name, phase=phase, polls=poll, timeout_seconds=15)
    raise AssertionError(f"{phase} health publication did not become ready within 15s")


def flow(candidate, origin, expected, proxy_a, proxy_b, report):
    offsets = [len(proxy.records()) for proxy in (proxy_a, proxy_b)]
    connection = http.client.HTTPConnection("127.0.0.1", candidate.port, timeout=4)
    try:
        connection.request("GET", f"http://127.0.0.1:{origin.port}/flow", headers={"Connection": "close"})
        response = connection.getresponse()
        body = response.read(1025)
        require(response.status == 200 and body == expected.encode(), "actual TCP flow differs from selected marker")
    finally:
        connection.close()
    chain = [[name, proxy.records()[offset:]] for name, proxy, offset in
             zip(("node-a", "node-b"), (proxy_a, proxy_b), offsets)]
    require(sum(records.count(("GET", "/flow")) for _, records in chain) == 1,
            "actual flow duplicated or bypassed owned proxy hops")
    report.emit("FLOW", candidate=candidate.name, marker=body.decode(), chain=chain)


def restart(candidate, report):
    directory = Path(candidate.directory.name)
    candidate.process.terminate()
    code = candidate.process.wait(timeout=5)
    require(code == 0, "restart TERM did not exit zero")
    report.emit("LIFECYCLE", candidate=candidate.name, action="restart-TERM", returncode=code)
    marker = directory / "candidate.ready"
    marker.unlink(missing_ok=True)
    command = [str(candidate.binary), "-d", str(directory)]
    if candidate.name == "go":
        command += ["-post-up", "printf ready > candidate.ready"]
    candidate.process = subprocess.Popen(command, cwd=directory, env=fixture_environment(), stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        require(candidate.process.poll() is None, "candidate exited before restart readiness")
        try:
            if (candidate.name != "go" or (marker.is_file() and marker.read_bytes() == b"ready")) \
                    and request(candidate.api, "GET", "/version").status == 200:
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(.02)
    raise AssertionError("candidate did not become ready after restart")


def reload(candidate, config, report):
    response = expect_status(request(candidate.api, "PUT", "/configs", body={"payload": json.dumps(config)}), 204)
    report.emit("MUTATION", candidate=candidate.name, method="PUT", group="configs", status=response.status)


def run_candidate(name, binary, origin, proxy_a, proxy_b, report):
    config = candidate_configuration(name, free_port(), free_port(), origin.port, proxy_a.port, proxy_b.port)
    report.emit("FIXTURE_POLICY", candidate=name,
                health_scheduling="Go-only lazy:false requests eager health" if name == "go"
                else "Rust native eager scheduler; lazy field omitted")
    candidate = Candidate(name, binary, config["mixed-port"], json.dumps(config), go_ready=name == "go")
    candidate.api = int(config["external-controller"].rsplit(":", 1)[1])
    with candidate:
        config_path = Path(candidate.directory.name) / "config.yaml"
        config_before = digest(config_path)
        proxies = (proxy_a, proxy_b)
        ready(candidate, config, report, proxies)

        def acceptance():
            for group in GROUPS:
                initial = state(candidate, group, report, "initial")
                require(initial["fixed"] == "", "automatic default became fixed")
                put(candidate, group, initial["now"], report)
                require(state(candidate, group, report, "put-current")["fixed"] == initial["now"],
                        "PUT current now failed to establish fixed")
                unfix(candidate, group, report)
            for group in ("choice", *GROUPS):
                put(candidate, group, "node-b", report)
                before = state(candidate, group, report, "before-bad-member")
                for member in ("", "missing", "balanced"):
                    expect_error(request(candidate.api, "PUT", named_path("proxies", group), body={"name": member}),
                                 400, "Selector update error: proxy not exist")
                    after = state(candidate, group, report, "after-bad-member")
                    require((after.get("fixed"), after["now"]) == (before.get("fixed"), before["now"]),
                            "rejected member changed fixed or now")
            for group in ("balanced", "node-a", "choice"):
                expect_error(request(candidate.api, "DELETE", named_path("proxies", group)), 400, "Body invalid")
                require("fixed" not in get(candidate.api, named_path("proxies", group)), "non-automatic fixed leaked")
            for group in ("balanced", "node-a"):
                expect_error(request(candidate.api, "PUT", named_path("proxies", group), body={"name": "node-b"}),
                             400, "Must be a Selector")
            for method in ("PUT", "DELETE"):
                expect_error(request(candidate.api, method, "/proxies/missing", body={"name": "node-b"}), 404, "Resource not found")
        report.case(name + "/PUT-errors-same-now-and-view-contract", acceptance)

        def health_contract():
            baseline = [proxy.head_count() for proxy in proxies]
            proxy_a.set_health(delay=.02, alive=True)
            proxy_b.set_health(delay=.08, alive=True)
            ready(candidate, config, report, proxies, phase="healthy-baseline", baseline=baseline)
            for group in GROUPS:
                put(candidate, "choice", group, report)
                put(candidate, group, "node-b", report)
                require(state(candidate, group, report, "healthy-fixed")["now"] == "node-b", "faster node overrode fixed")
                flow(candidate, origin, "node-b", proxy_a, proxy_b, report)
                baseline = [proxy.head_count() for proxy in proxies]
                proxy_b.set_health(alive=False)
                ready(candidate, config, report, proxies, phase=group + "/dead-publication",
                      baseline=baseline, node_alive=(True, False),
                      expected={group: {"now": "node-a", "fixed": "node-b" if group == AUTO else ""}})
                # Actual fallback resolution is Go's lazy-unfix boundary.
                flow(candidate, origin, "node-a", proxy_a, proxy_b, report)
                dead = state(candidate, group, report, "dead-fixed")
                require(dead["now"] == "node-a", "dead fixed remained now")
                require(dead["fixed"] == ("node-b" if group == AUTO else ""), "fixed death semantics differ")
                report.emit("POLICY", candidate=name, group=group,
                            clearing="retain for recovery" if group == AUTO else
                            "Go lazy group resolution" if name == "go" else "Rust probe publication")
                expected = "node-b" if group == AUTO else "node-a"
                baseline = [proxy.head_count() for proxy in proxies]
                proxy_b.set_health(alive=True)
                ready(candidate, config, report, proxies, phase=group + "/recovery-publication",
                      baseline=baseline,
                      expected={group: {"now": expected, "fixed": "node-b" if group == AUTO else ""}})
                require(state(candidate, group, report, "recovered")["now"] == expected, "fixed recovery differs")
                flow(candidate, origin, expected, proxy_a, proxy_b, report)
                unfix(candidate, group, report)
                ready(candidate, config, report, proxies, phase=group + "/unfixed-publication",
                      expected={group: {"now": "node-a", "fixed": ""}})
                require(state(candidate, group, report, "unfixed")["fixed"] == "", "DELETE retained fixed")
                flow(candidate, origin, "node-a", proxy_a, proxy_b, report)
        report.case(name + "/healthy-dead-recovery-actual-TCP", health_contract)

        def delay_contract():
            url = config["proxy-groups"][1]["url"]
            for group in GROUPS:
                for query, status, message in (
                    ({"url": url, "timeout": "bad"}, 400, "Body invalid"),
                    ({"url": url, "timeout": 0}, 504, "get delay: all proxies timeout"),
                    ({"url": url, "timeout": 1000, "expected": "garbage"}, 400, "Body invalid"),
                ):
                    put(candidate, group, "node-b", report)
                    query_text = "?" + urlencode(query)
                    expect_status(request(candidate.api, "GET", named_path("proxies", group, "delay") + query_text), status)
                    require(state(candidate, group, report, "single-delay")["fixed"] == "node-b", "single delay cleared fixed")
                    expect_error(request(candidate.api, "GET", named_path("group", group, "delay") + query_text), status, message)
                    require(state(candidate, group, report, "group-delay")["fixed"] == "", "group delay retained fixed")
                put(candidate, group, "node-b", report)
                expect_status(request(candidate.api, "GET", named_path("group", group, "delay") + "?" + urlencode({"url": url, "timeout": 1000})), 200)
                require(state(candidate, group, report, "valid-group-delay")["fixed"] == "", "valid group delay retained fixed")
            put(candidate, "choice", "node-b", report)
            expect_error(request(candidate.api, "GET", "/group/choice/delay?timeout=bad"), 400, "Body invalid")
            require(state(candidate, "choice", report, "selector-delay")["now"] == "node-b", "manual selection changed")
            expect_error(request(candidate.api, "GET", "/group/balanced/delay?timeout=bad"), 400, "Body invalid")
        report.case(name + "/group-delay-unfix-before-validation", delay_contract)

        def persistence():
            proxy_a.set_health(delay=.08, alive=True)
            proxy_b.set_health(delay=.02, alive=True)
            for group in GROUPS:
                put(candidate, group, "node-a", report)
            restart(candidate, report)
            ready(candidate, config, report, proxies, phase="restart-fixed")
            for group in GROUPS:
                require(state(candidate, group, report, "restart-fixed")["fixed"] == "node-a", "fixed lost on restart")
                put(candidate, "choice", group, report)
                flow(candidate, origin, "node-a", proxy_a, proxy_b, report)
            reload(candidate, config, report)
            ready(candidate, config, report, proxies, phase="reload-fixed")
            for group in GROUPS:
                require(state(candidate, group, report, "reload-fixed")["fixed"] == "node-a", "fixed lost on reload")
                put(candidate, "choice", group, report)
                flow(candidate, origin, "node-a", proxy_a, proxy_b, report)
            unfix(candidate, AUTO, report)
            expect_error(request(candidate.api, "GET", named_path("group", FALLBACK, "delay") + "?timeout=bad"), 400, "Body invalid")
            ready(candidate, config, report, proxies, phase="dynamic-now-publication",
                  expected={AUTO: {"now": "node-b", "fixed": ""}, FALLBACK: {"fixed": ""}})
            require(state(candidate, AUTO, report, "dynamic-now")["now"] == "node-b", "unfixed did not follow faster member")
            reload(candidate, config, report)
            ready(candidate, config, report, proxies, phase="reload-cleared",
                  expected={AUTO: {"now": "node-b", "fixed": ""}, FALLBACK: {"fixed": ""}})
            for group in GROUPS:
                require(state(candidate, group, report, "reload-cleared")["fixed"] == "", "reload resurrected fixed")
            restart(candidate, report)
            ready(candidate, config, report, proxies, phase="restart-cleared",
                  expected={AUTO: {"now": "node-b", "fixed": ""}, FALLBACK: {"fixed": ""}})
            for group in GROUPS:
                require(state(candidate, group, report, "restart-cleared")["fixed"] == "", "restart pinned dynamic now")
            put(candidate, "choice", AUTO, report)
            flow(candidate, origin, "node-b", proxy_a, proxy_b, report)
        report.case(name + "/fixed-restart-reload-and-clear-tombstone", persistence)
        config_after = digest(config_path)
        require(config_before == config_after, "candidate modified input config")
        report.emit("INPUT", candidate=name, input="synthetic-config", sha256_before=config_before, sha256_after=config_after)
    report.emit("LIFECYCLE", candidate=name, action="final-TERM", returncode=candidate.process.returncode)
    require(candidate.process.returncode == 0, "final TERM did not exit zero")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", required=True, type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    with args.output.open("x", encoding="utf-8") as output:
        report = Report(output)
        binaries = {"go": args.go_binary, "rust": args.rust_binary}
        before = {name: digest(binary) for name, binary in binaries.items()}
        report.emit("SCOPE", real_nodes=False, subscriptions=False, request_retries=0,
                    health_targets="owned literal loopback HEAD only", device_validation=False)
        with HeadOrigin() as origin, MarkerProxy(origin.port, "node-a", .02) as proxy_a, MarkerProxy(origin.port, "node-b", .08) as proxy_b:
            for name, binary in binaries.items():
                proxy_a.set_health(delay=.02, alive=True)
                proxy_b.set_health(delay=.08, alive=True)
                report.case(name + "/candidate-lifecycle", lambda name=name, binary=binary: run_candidate(name, binary, origin, proxy_a, proxy_b, report))
        for name, binary in binaries.items():
            after = digest(binary)
            report.emit("INPUT", candidate=name, input="binary", sha256_before=before[name], sha256_after=after)
            if before[name] != after:
                report.failed += 1
                report.emit("FAIL", case=name + "/binary-input-unchanged", error="binary input changed")
        report.emit("SUMMARY", failed=report.failed)
        return int(bool(report.failed))


if __name__ == "__main__":
    raise SystemExit(main())
