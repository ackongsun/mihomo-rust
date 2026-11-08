#!/usr/bin/env python3
"""Synthetic installed-assets UI interoperability; no subscriptions are read."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from controller_interop import fixture_environment
from tcp_interop import binary_path, require
import tproxy_interop as shared
import tun_interop as tun

SMALL_CAP = 65536
STREAM_CAP = 64 * 1024 * 1024
CHUNK = 16384
LARGE_BYTES = 16 * 1024 * 1024 + 37
HOLD_BYTES = 128 * 1024 * 1024
MTIME = 1700000000
TOKEN = "synthetic-ui-secret"
_NATIVE_DEADLINE = ContextVar("ui_native_deadline", default=None)
ORIGIN = "https://ui.synthetic.test"
SAFE_HEADERS = ("content-length", "content-type", "location", "last-modified",
                "content-range", "accept-ranges", "etag", "access-control-allow-origin",
                "access-control-allow-methods", "access-control-allow-private-network", "vary")
SMALL_ASSETS = {
    "index.html": b"<!doctype html><title>Synthetic UI</title>\n",
    "style.css": b"body { color: #123456; }\n",
    "app.js": b"window.synthetic = true;\n",
    "data.bin": bytes(range(64)),
    "zero.bin": b"",
    "nested/index.html": b"synthetic nested index\n",
    "no-index/entry.txt": b"synthetic listing entry\n",
    "dashboard/installed.txt": b"nonempty updater destination\n",
    ".hidden.txt": b"synthetic dotfile\n",
    "\u8282\u70b9.txt": b"synthetic unicode asset\n",
    "literal\\name.txt": b"synthetic backslash asset\n",
}


def pattern(offset, length):
    cycle = bytes((index * 17 + 31) % 251 for index in range(251))
    start = offset % 251
    return (cycle * ((start + length + 250) // 251))[start:start + length]


def build_assets(root):
    root = Path(root)
    public = root / "public-assets"
    public.mkdir(parents=True, exist_ok=True)
    for name, body in SMALL_ASSETS.items():
        destination = public / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(body)
    outside = root / "outside.txt"
    outside.write_bytes(b"synthetic linked outside root\n")
    (public / "linked.txt").symlink_to("../outside.txt")
    digest = hashlib.sha256()
    with (public / "large.bin").open("wb") as stream:
        for offset in range(0, LARGE_BYTES, CHUNK):
            chunk = pattern(offset, min(CHUNK, LARGE_BYTES - offset))
            stream.write(chunk)
            digest.update(chunk)
    with (public / "hold.bin").open("wb") as stream:
        stream.truncate(HOLD_BYTES)
    for path in public.rglob("*"):
        os.utime(path, (MTIME, MTIME), follow_symlinks=False)
    os.utime(outside, (MTIME, MTIME))
    os.utime(public, (MTIME, MTIME))
    return {"root": public, "large_sha256": digest.hexdigest()}


def configuration(api, mixed, sentinel, *, path="public-assets", name="", url=None, controller=True):
    value = {
        "mixed-port": mixed, "bind-address": "127.0.0.1", "allow-lan": False,
        "secret": TOKEN, "mode": "rule", "log-level": "silent",
        "external-ui": path, "external-ui-name": name,
        "external-ui-url": url if url is not None else f"http://synthetic:marker@127.0.0.1:{sentinel}/never-download?marker=synthetic",
        "external-controller-cors": {"allow-origins": [ORIGIN], "allow-private-network": True},
        "dns": {"enable": False}, "geo-auto-update": False,
        "geox-url": {key: f"http://127.0.0.1:{sentinel}/unused-{key}" for key in ["geo-ip", "geo-site", "mmdb", "asn"]},
        # Counterfactual manual update must actually reach the local sentinel.
        # Go's updater uses the running core rule engine before fallback dial.
        "rules": ["IP-CIDR,127.0.0.1/32,DIRECT,no-resolve", "MATCH,REJECT"],
    }
    if controller:
        value["external-controller"] = f"127.0.0.1:{api}"
    return value


def read_stream(stream, *, maximum, expected_bytes=None, expected_pattern=False, prefix_bytes=256):
    require(type(maximum) is int and 0 < maximum <= STREAM_CAP, "invalid actual body budget")
    require(type(prefix_bytes) is int and 0 <= prefix_bytes <= CHUNK, "invalid retained prefix budget")
    require(expected_bytes is None or type(expected_bytes) is int and 0 <= expected_bytes <= maximum,
            "complete body metadata exceeds actual read budget")
    digest, prefix, count = hashlib.sha256(), bytearray(), 0
    while True:
        chunk = stream.read(min(CHUNK, maximum - count + 1))
        if not chunk:
            break
        require(count + len(chunk) <= maximum, "UI response exceeds actual read budget")
        if expected_pattern:
            require(chunk == pattern(count, len(chunk)), "UI streamed body pattern differs")
        digest.update(chunk)
        prefix.extend(chunk[:max(0, prefix_bytes - len(prefix))])
        count += len(chunk)
    require(expected_bytes is None or count == expected_bytes, "UI response body was truncated or length differs")
    return {"bytes": count, "sha256": digest.hexdigest(), "prefix_hex": prefix.hex(), "complete": True}


def assert_common(reference, actual, *, body=True):
    require(actual["status"] == reference["status"], "UI HTTP status differs from fixed Go")
    require(actual["headers"] == reference["headers"], "UI exact response headers differ from fixed Go")
    if body:
        for key in ["body_hex", "bytes", "sha256", "fnv1a64"]:
            if key in reference:
                require(key in actual and actual[key] == reference[key], "UI exact body evidence differs from fixed Go")


def policy_for(case):
    if case in {"multipart-range", "if-range-valid", "directory-listing", "capacity", "automatic-download", "ui-prefix-not-public"}:
        return "rust-policy"
    if case in {"etag-if-match", "etag-if-none-match", "backslash"}:
        return "go-observation"
    return "common-strict"


def record(label, name, evidence, *, scope=None):
    scope = scope or policy_for(name)
    return {**evidence, "category": "go-observation" if label == "go" else scope,
            "comparison_scope": scope}


def validate_probe_report(report, *, mode, expected_bytes=None):
    require(isinstance(report, dict) and report.get("event") == "result" and report.get("mode") == mode,
            "invalid UI probe result envelope")
    require(type(report.get("status")) is int and 100 <= report["status"] <= 599, "invalid UI probe status")
    require(type(report.get("bytes")) is int and 0 <= report["bytes"] <= STREAM_CAP, "invalid UI probe actual byte count")
    require(bool(re.fullmatch(r"[0-9a-f]{16}", report.get("fnv1a64", ""))), "invalid UI probe digest")
    prefix = report.get("prefix_hex", "")
    require(isinstance(prefix, str) and len(prefix) <= CHUNK * 2 and bool(re.fullmatch(r"(?:[0-9a-f]{2})*", prefix)), "invalid UI probe retained prefix")
    require(len(prefix) // 2 <= report["bytes"], "UI probe prefix exceeds consumed bytes")
    for key in ["local", "peer"]:
        try:
            host, port = report[key].rsplit(":", 1)
            require(ipaddress.ip_address(host.strip("[]")).is_loopback and 0 < int(port) <= 65535, "UI probe socket is outside loopback")
        except (KeyError, ValueError, TypeError) as error:
            raise AssertionError("invalid UI probe socket ownership") from error
    for key in ["complete", "partial", "closed", "verified"]:
        require(type(report.get(key)) is bool, "UI probe completion flags must be typed")
    if mode == "complete":
        require(report["complete"] and report["verified"] and report["closed"] and not report["partial"], "UI probe did not verify a complete body")
        require(expected_bytes is None or report["bytes"] == expected_bytes, "UI probe complete length differs")
    else:
        require(mode in {"partial", "hold"} and not report["complete"] and not report["verified"], "UI partial evidence claimed complete verification")
        require(report["partial"] == (mode == "partial"), "UI partial mode flag differs")
        if mode == "hold":
            require(report["closed"], "held UI response lacks real wire closure")
            require(expected_bytes is None or report["bytes"] < expected_bytes, "held UI response unexpectedly completed")
        else:
            require(report["bytes"] <= CHUNK, "UI partial consumed more than its bounded prefix")


def sentinel_is_lazy(evidence, alive):
    require(alive, "lazy-download sentinel is not alive")
    require(any(item.get("event") == "ready" and item.get("kind") == "sentinel" for item in evidence), "lazy-download sentinel never became ready")
    validate_sentinel_counts(evidence)
    require(all(item.get("accepts", 0) == 0 and item.get("requests", 0) == 0 for item in evidence), "lazy UI URL caused network activity")


def validate_sentinel_counts(evidence):
    for item in evidence:
        if item.get("event") in {"counts", "result"}:
            accepts, requests = item.get("accepts"), item.get("requests")
            require(type(accepts) is int and type(requests) is int and 0 <= requests <= accepts <= 32,
                    "invalid bounded sentinel counters")


def parse_arguments(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--rust", type=Path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--http-only", action="store_true", help="only the original installed-assets HTTP reference batch")
    parser.add_argument("--device", metavar="SSH_HOST")
    parser.add_argument("--probe", type=Path)
    parser.add_argument("--timer", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args(arguments)
    if not args.go_only and not args.rust:
        parser.error("comparison requires --rust; use --go-only for reference baseline")
    if args.device and (not args.probe or not args.timer):
        parser.error("device acceptance requires private --probe and --timer binaries")
    if not 60 <= args.timeout <= 1800:
        parser.error("timeout must be between 60 and 1800 seconds")
    return args


class Candidate:
    def __init__(self, name, binary, root, config):
        self.name, self.binary, self.config = name, Path(binary), config
        self.directory, self.cwd = Path(root) / ("run-" + name), Path(root) / ("cwd-" + name)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.cwd.mkdir(parents=True, exist_ok=True)
        self.process, self.output = None, None

    def __enter__(self):
        try:
            self.launch()
            self.wait_ready()
            return self
        except BaseException:
            self.close(suppress=True)
            raise

    def launch(self):
        bounded_deadline(15)
        (self.directory / "config.yaml").write_text(json.dumps(self.config), encoding="utf-8")
        self.output = (self.directory / "startup.log").open("wb")
        self.process = subprocess.Popen([str(self.binary), "-d", str(self.directory)], cwd=self.cwd,
                                        env=fixture_environment(), stdin=subprocess.DEVNULL,
                                        stdout=self.output, stderr=self.output)

    def wait_ready(self):
        deadline = bounded_deadline(15)
        address = self.config.get("external-controller")
        while time.monotonic() < deadline:
            require(self.process.poll() is None, "candidate exited before readiness")
            try:
                if address:
                    response = request(int(address.rsplit(":", 1)[1]), "GET", "/version", headers={"Authorization": "Bearer " + TOKEN})
                    if response["status"] == 200:
                        return
                else:
                    with socket.create_connection(("127.0.0.1", self.config["mixed-port"]), timeout=.2):
                        return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(.02)
        raise AssertionError("candidate readiness deadline exceeded")

    def close(self, *, suppress=False):
        try:
            if self.process is not None:
                if self.process.poll() is None:
                    self.process.terminate()
                    try:
                        code = self.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.process.kill()
                        self.process.wait(timeout=5)
                        raise AssertionError("UI candidate required forced termination") from None
                else:
                    code = self.process.returncode
                require(code == 0, "UI candidate did not shut down successfully")
            if self.output is not None:
                require(self.output.tell() <= SMALL_CAP, "UI startup output exceeds fixture budget")
        except Exception:
            if not suppress:
                raise
        finally:
            if self.output is not None:
                self.output.close()
            self.output, self.process = None, None

    def __exit__(self, kind, *_):
        self.close(suppress=kind is not None)


def prepare_namespace(namespace):
    namespace.run(["ip", "link", "set", "lo", "up"])


def probe_spec(port, method, path, *, headers=None, mode="complete", expected_bytes=None,
               expected_pattern=False, release_file=None):
    return {"address": f"127.0.0.1:{port}", "method": method, "path": path,
            "headers": [[key, value] for key, value in (headers or {}).items()], "body_hex": "",
            "mode": mode, "timeout_ms": 30000, "max_body_bytes": STREAM_CAP,
            "prefix_bytes": CHUNK, "expected_status": None, "expected_bytes": expected_bytes,
            "expected_pattern": expected_pattern, "release_file": release_file}


def remote_request(namespace, directory, spec, processes, logs, name):
    path = directory + "/" + name + ".request.json"
    namespace.device.write(path, json.dumps(spec))
    result = tun.foreground(namespace, [directory + "/probe", "request", "--request", path],
                            directory + "/" + name, processes, logs, timeout=30)
    require(result.returncode == 0, "UI probe failed")
    records = parse_records(result.stdout)
    require(len(records) == 1, "UI probe returned unexpected event count")
    report = records[0]
    validate_probe_report(report, mode=spec["mode"], expected_bytes=spec["expected_bytes"])
    require(report["peer"] == spec["address"], "UI probe connected to a different controller")
    return report


def parse_records(value):
    require(len(value.encode()) <= SMALL_CAP, "UI fixture evidence exceeds budget")
    try:
        return [json.loads(line) for line in value.splitlines() if line]
    except (ValueError, UnicodeError) as error:
        raise AssertionError("invalid UI fixture evidence JSON") from error


def request(port, method, path, *, headers=None, large=False, expected_bytes=None, expected_pattern=False):
    connection = DeadlineConnection(port, bounded_deadline(30 if large else 5))
    try:
        connection.request(method, path, headers={"Connection": "close", **(headers or {})})
        with connection.getresponse() as response:
            if response.fp is not None:
                response.fp.finish_headers()
            selected = {key.lower(): value for key, value in response.getheaders() if key.lower() in SAFE_HEADERS}
            require(sum(len(key) + len(value) for key, value in response.getheaders()) <= 8192 and len(response.getheaders()) <= 64,
                    "UI response header budget exceeded")
            if large:
                evidence = read_stream(response, maximum=STREAM_CAP, expected_bytes=expected_bytes,
                                       expected_pattern=expected_pattern)
            else:
                body = response.read(SMALL_CAP + 1)
                require(len(body) <= SMALL_CAP, "small UI response exceeds budget")
                evidence = {"body_hex": body.hex(), "bytes": len(body), "complete": True}
            return {"status": response.status, "headers": selected, **evidence}
    finally:
        connection.close()


class Sentinel:
    """No readiness connection: listener bind and thread event are the witness."""
    def __enter__(self):
        bounded_deadline(2)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(32)
        self.listener.settimeout(.1)
        self.port = self.listener.getsockname()[1]
        self.condition, self.stopped = threading.Condition(), threading.Event()
        self.accepts, self.requests = 0, 0
        self.active = None
        self.thread = threading.Thread(target=self.serve, daemon=True, name="ui-sentinel")
        self.thread.start()
        return self

    def serve(self):
        while not self.stopped.is_set():
            try:
                stream, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self.condition:
                self.accepts += 1
                self.active = stream
                self.condition.notify_all()
            with stream:
                try:
                    if read_sentinel_head(stream, time.monotonic() + 2):
                        with self.condition:
                            self.requests += 1
                            self.condition.notify_all()
                    stream.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except (OSError, AssertionError):
                    pass
                finally:
                    with self.condition:
                        if self.active is stream:
                            self.active = None
            if self.accepts >= 32:
                return

    def evidence(self):
        with self.condition:
            return [{"event": "ready", "kind": "sentinel", "address": f"127.0.0.1:{self.port}"},
                    {"event": "counts", "accepts": self.accepts, "requests": self.requests}]

    def lazy(self):
        sentinel_is_lazy(self.evidence(), self.thread.is_alive())

    def wait_request(self):
        with self.condition:
            require(self.condition.wait_for(lambda: self.requests > 0, timeout=max(.001, bounded_deadline(5) - time.monotonic())), "Go active-download branch never reached sentinel")

    def __exit__(self, kind, *_):
        self.stopped.set()
        self.listener.close()
        with self.condition:
            active = self.active
        if active is not None:
            try:
                active.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            active.close()
        self.thread.join(3)
        if kind is None:
            require(not self.thread.is_alive(), "UI sentinel failed to stop")


@dataclass(frozen=True)
class Case:
    name: str
    path: str
    status: int | None
    body: bytes | None = None
    method: str = "GET"
    headers: tuple = ()
    location: str | None = None
    large: bool = False


def cases():
    date = "Tue, 14 Nov 2023 22:13:20 GMT"
    result = [
        Case("index", "/ui/", 200, SMALL_ASSETS["index.html"]),
        Case("redirect", "/ui?synthetic=1", 307, location="/ui/"),
        Case("index-redirect", "/ui/index.html?synthetic=1", 301, location="./?synthetic=1"),
        Case("nested-directory-redirect", "/ui/nested?synthetic=1", 301, location="nested/?synthetic=1"),
        Case("nested-index-redirect", "/ui/nested/index.html?synthetic=1", 301, location="./?synthetic=1"),
        Case("file-slash-redirect", "/ui/style.css/?synthetic=1", 301, location="../style.css?synthetic=1"),
        Case("nested-index", "/ui/nested/", 200, SMALL_ASSETS["nested/index.html"]),
        Case("css", "/ui/style.css", 200, SMALL_ASSETS["style.css"]),
        Case("javascript", "/ui/app.js", 200, SMALL_ASSETS["app.js"]),
        Case("binary", "/ui/data.bin", 200, SMALL_ASSETS["data.bin"]),
        Case("zero", "/ui/zero.bin", 200, b""),
        Case("unicode", "/ui/%E8%8A%82%E7%82%B9.txt", 200, SMALL_ASSETS["\u8282\u70b9.txt"]),
        Case("dotfile", "/ui/.hidden.txt", 200, SMALL_ASSETS[".hidden.txt"]),
        Case("external-symlink", "/ui/linked.txt", 200, b"synthetic linked outside root\n"),
        Case("missing", "/ui/missing.synthetic", 404),
        Case("head", "/ui/", 405, method="HEAD"),
        Case("post", "/ui/", 405, method="POST"),
        Case("ordinary-options", "/ui/", 405, method="OPTIONS"),
        Case("head-redirect", "/ui", 405, method="HEAD"),
        Case("range-single", "/ui/data.bin", 206, bytes(range(4, 13)), headers=(("Range", "bytes=4-12"),)),
        Case("range-suffix", "/ui/data.bin", 206, bytes(range(58, 64)), headers=(("Range", "bytes=-6"),)),
        Case("range-open", "/ui/data.bin", 206, bytes(range(60, 64)), headers=(("Range", "bytes=60-"),)),
        Case("range-unsatisfiable", "/ui/data.bin", 416, headers=(("Range", "bytes=999-"),)),
        Case("range-invalid", "/ui/data.bin", 416, headers=(("Range", "bytes=invalid"),)),
        Case("range-zero", "/ui/zero.bin", 200, b"", headers=(("Range", "bytes=0-1"),)),
        Case("modified-since-equal", "/ui/data.bin", 304, headers=(("If-Modified-Since", date),)),
        Case("modified-since-stale", "/ui/data.bin", 200, SMALL_ASSETS["data.bin"], headers=(("If-Modified-Since", "Mon, 13 Nov 2023 22:13:20 GMT"),)),
        Case("unmodified-since-stale", "/ui/data.bin", 412, headers=(("If-Unmodified-Since", "Mon, 13 Nov 2023 22:13:20 GMT"),)),
        Case("unmodified-since-equal", "/ui/data.bin", 200, SMALL_ASSETS["data.bin"], headers=(("If-Unmodified-Since", date),)),
        Case("if-range-stale", "/ui/data.bin", 200, SMALL_ASSETS["data.bin"], headers=(("Range", "bytes=4-12"), ("If-Range", "Mon, 13 Nov 2023 22:13:20 GMT"))),
        Case("if-range-invalid", "/ui/data.bin", 200, SMALL_ASSETS["data.bin"], headers=(("Range", "bytes=4-12"), ("If-Range", "invalid"))),
        Case("if-range-valid", "/ui/data.bin", 206, bytes(range(4, 13)), headers=(("Range", "bytes=4-12"), ("If-Range", date))),
        Case("multipart-range", "/ui/data.bin", 206, headers=(("Range", "bytes=0-1,4-5"),)),
        Case("directory-listing", "/ui/no-index/", 200),
        Case("etag-if-match", "/ui/data.bin", None, headers=(("If-Match", '"synthetic-etag"'),)),
        Case("etag-if-none-match", "/ui/data.bin", None, headers=(("If-None-Match", '"synthetic-etag"'),)),
        Case("backslash", "/ui/literal%5Cname.txt", None),
        Case("traversal", "/ui/%2e%2e/config.yaml", 404),
        Case("double-traversal", "/ui/%252e%252e/config.yaml", 404),
        Case("invalid-percent", "/ui/%zz", None),
        Case("wrong-ui-secret", "/ui/style.css", 200, SMALL_ASSETS["style.css"], headers=(("Authorization", "Bearer synthetic-wrong"),)),
        Case("rest-no-secret", "/version", 401),
        Case("rest-wrong-secret", "/version", 401, headers=(("Authorization", "Bearer synthetic-wrong"),)),
        Case("ui-query-not-rest-auth", "/version?token=" + TOKEN, 401),
        Case("ui-prefix-not-public", "/ui2", 404),
        Case("upgrade-protected", "/upgrade/ui", 401, method="POST"),
        Case("large-stream", "/ui/large.bin", 200, large=True),
    ]
    return result


def case_evidence(case, result):
    """Keep only contract-relevant safe evidence, never error/query echo bodies."""
    evidence = {"status": result["status"], "headers": {}}
    if case.location is not None:
        evidence["headers"] = {key: value for key, value in result["headers"].items() if key == "location"}
    elif case.body is not None or case.large:
        evidence["headers"] = {key: value for key, value in result["headers"].items()
                               if key in {"content-length", "content-type", "content-range", "last-modified", "accept-ranges", "etag"}}
        for key in ["bytes", "sha256", "fnv1a64"]:
            if key in result:
                evidence[key] = result[key]
        if "body_hex" in result:
            evidence["sha256"] = hashlib.sha256(bytes.fromhex(result["body_hex"])).hexdigest()
    elif case.name in {"multipart-range", "directory-listing", "backslash", "etag-if-match", "etag-if-none-match"}:
        evidence["headers"] = {key: value for key, value in result["headers"].items() if key in SAFE_HEADERS}
        evidence["bytes"] = result["bytes"]
    return evidence


def validate_case(case, result, label):
    status, expected_body = case.status, case.body
    if label == "rust":
        if case.name == "if-range-valid":
            status, expected_body = 200, SMALL_ASSETS["data.bin"]
        elif case.name == "multipart-range":
            status = 416
        elif case.name == "directory-listing":
            status = 404
        elif case.name == "ui-prefix-not-public":
            status = 401
    if status is not None:
        require(result["status"] == status, "UI case status differs: " + case.name)
    if expected_body is not None:
        require(result.get("body_hex") == expected_body.hex(), "UI asset bytes differ: " + case.name)
        require(result["headers"].get("content-length") == str(len(expected_body)), "UI asset Content-Length differs: " + case.name)
    if case.location is not None:
        require(result["headers"].get("location") == case.location, "UI redirect Location differs: " + case.name)


def native_matrix(binary, label, root, records, *, resources=False):
    from tcp_interop import free_port
    with Sentinel() as sentinel:
        config = configuration(free_port(), free_port(), sentinel.port)
        candidate = Candidate(label, binary, root, config)
        assets = build_assets(candidate.directory)
        with candidate:
            port = int(config["external-controller"].rsplit(":", 1)[1])
            for case in cases():
                result = request(port, case.method, case.path, headers=dict(case.headers), large=case.large,
                                 expected_bytes=LARGE_BYTES if case.large else None, expected_pattern=case.large)
                evidence = record(label, case.name, case_evidence(case, result))
                emit_case(label, case.name, evidence)
                validate_case(case, result, label)
                if case.large:
                    require(result["sha256"] == assets["large_sha256"], "UI large body digest differs from installed asset")
                records[case.name] = evidence
            response = request(port, "GET", "/style.synthetic", headers={"Authorization": "Bearer " + TOKEN})
            require(response["status"] == 404, "REST unknown route changed")
            cors = request(port, "GET", "/ui/style.css", headers={"Origin": ORIGIN})
            require(cors["status"] == 200 and cors["headers"].get("access-control-allow-origin") == ORIGIN,
                    "UI CORS actual-response origin differs")
            preflight = request(port, "OPTIONS", "/ui/style.css", headers={"Origin": ORIGIN, "Access-Control-Request-Method": "GET"})
            require(preflight["status"] == 200 and preflight["headers"].get("access-control-allow-origin") == ORIGIN,
                    "UI CORS preflight requires secret or lost origin")
            records["cors"] = record(label, "cors", {"actual_status": cors["status"], "preflight_status": preflight["status"]})
            emit_case(label, "cors", records["cors"])
            sentinel.lazy()
            records["installed-lazy-url"] = record(label, "installed-lazy-url", {"accepts": 0, "requests": 0})
            emit_case(label, "installed-lazy-url", records["installed-lazy-url"])
            # The final explicit updater call is separate from lazy-startup proof.
            # A local403 prevents archive acceptance or network access elsewhere.
            upgrade = request(port, "POST", "/upgrade/ui", headers={"Authorization": "Bearer " + TOKEN})
            emit_case(label, "upgrade-authenticated", record(label, "upgrade-authenticated", {"status": upgrade["status"],
                                                       "accepts": sentinel.accepts, "requests": sentinel.requests}, scope="rust-policy"))
            require(upgrade["status"] == (501 if label == "rust" else 500), "UI manual updater result differs")
            if label == "go":
                sentinel.wait_request()
                require(sentinel.accepts == 1 and sentinel.requests == 1, "Go manual UI updater retried")
            else:
                sentinel.lazy()
            records["upgrade-authenticated"] = record(label, "upgrade-authenticated", {"status": upgrade["status"],
                                                "accepts": sentinel.accepts, "requests": sentinel.requests}, scope="rust-policy")
            if resources:
                native_capacity(candidate, port, label, records)
        if resources:
            with Candidate(label, binary, root, config):
                response = request(port, "GET", "/ui/style.css")
                require(response["status"] == 200 and response["body_hex"] == SMALL_ASSETS["style.css"].hex(), "UI same-port restart failed")
            records["same-port-restart"] = record(label, "same-port-restart", {"ui_status": 200, "ports_reused": True})
            emit_case(label, "same-port-restart", records["same-port-restart"])


def emit_case(label, name, evidence):
    print(json.dumps({"event": "case-observation", "candidate": label, "case": name, **evidence}, sort_keys=True), flush=True)


def compare_records(reference, actual):
    counts = {"common-strict": 0, "rust-policy": 0, "go-observation": 0}
    require(set(actual) == set(reference), "UI candidate case inventories differ")
    for name, baseline in reference.items():
        category = baseline.get("comparison_scope", policy_for(name))
        require(actual[name].get("comparison_scope", category) == category, "UI comparison scopes differ")
        counts[category] += 1
        if category == "rust-policy":
            # The Go value is its own reference observation, never Rust policy.
            counts["go-observation"] += 1
        if category == "common-strict":
            try:
                if "status" in baseline:
                    assert_common(baseline, actual[name], body=True)
                else:
                    require({key: value for key, value in baseline.items() if key != "category"}
                            == {key: value for key, value in actual[name].items() if key != "category"},
                            "UI common lifecycle evidence differs")
            except AssertionError:
                safe_name = name if isinstance(name, str) and re.fullmatch(r"[a-z0-9-]{1,96}", name) else "unidentified"
                event = {"event": "comparison-failed", "case": safe_name, "comparison_scope": category,
                         "differing_headers": [key for key in SAFE_HEADERS
                             if baseline.get("headers", {}).get(key) != actual[name].get("headers", {}).get(key)],
                         "body_evidence_diff": any(key in baseline and baseline[key] != actual[name].get(key)
                             for key in ["body_hex", "bytes", "sha256", "fnv1a64"])}
                for label, value in [("go_status", baseline.get("status")), ("rust_status", actual[name].get("status"))]:
                    if type(value) is int and 100 <= value <= 599:
                        event[label] = value
                print(json.dumps(event, sort_keys=True), flush=True)
                raise
    return counts


def main(arguments=None):
    args = parse_arguments(arguments)
    args.go = binary_path(args.go)
    if args.rust:
        args.rust = binary_path(args.rust)
    if args.device:
        return device_main(args)
    report = {"scope": "installed-external-ui", "go_only": args.go_only,
              "reference_commit": "ac017cdd246ce8bd547653d927e7bf77d7ee73d5", "candidates": {}}
    with native_budget(args.timeout), tempfile.TemporaryDirectory(prefix="mihomo-ui-") as temporary:
        for label, binary in [("go", args.go)] + ([] if args.go_only else [("rust", args.rust)]):
            records = {}
            native_matrix(binary, label, Path(temporary) / label, records, resources=not args.http_only)
            if not args.http_only:
                native_startup_matrix(binary, label, Path(temporary) / (label + "-startup"), records)
            report["candidates"][label] = records
    if not args.go_only:
        try:
            report["counts"] = compare_records(report["candidates"]["go"], report["candidates"]["rust"])
        except AssertionError:
            write_failed_report(args.output, report)
            raise
    else:
        report["counts"] = {"go-baseline-observations": len(report["candidates"]["go"])}
    write_report(args.output, report)
    print(json.dumps({"status": "passed", "scope": report["scope"], "go_only": args.go_only, "counts": report["counts"]}, sort_keys=True), flush=True)
    return report


def write_report(destination, report):
    if destination:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("x", encoding="utf-8") as output:
            json.dump(report, output, sort_keys=True, indent=2)
            output.write("\n")


def write_failed_report(destination, report):
    report["comparison_complete"] = False
    report.pop("counts", None)
    try:
        write_report(destination, report)
    except Exception:
        print(json.dumps({"event": "failure-report-unavailable", "comparison_complete": False}), flush=True)


def device_main(args):
    evidence_dir = args.evidence_dir or Path("target") / ("ui-device-" + str(time.time_ns()))
    evidence_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    device = shared.Device(args.device, args.timeout, evidence_dir)
    device.run("""set -eu
test "$(uname -s)" = Linux
test "$(id -u)" = 0
for tool in ip readlink tr sha256sum dd chmod ls cat sleep mv touch ln mkdir rm; do
 command -v "$tool" >/dev/null 2>&1 || exit 1
done
""")
    baseline = tun.host_network_snapshot(device)
    directory, inode, owner_written = None, None, False
    token = uuid.uuid4().hex
    report = {"scope": "installed-external-ui-private-netns", "go_only": args.go_only,
              "reference_commit": "ac017cdd246ce8bd547653d927e7bf77d7ee73d5", "candidates": {}}
    comparison_failed = False
    try:
        directory = device.run("umask 077\nmktemp -d /tmp/mihomo-rust-tproxy.XXXXXX\n").stdout.strip()
        shared.validate_directory(directory)
        inode = tun.directory_identity(device, directory)
        device.write(directory + "/owner", token)
        owner_written = True
        artifacts = [("go", args.go), ("probe", binary_path(args.probe)), ("timer", binary_path(args.timer))]
        if not args.go_only:
            artifacts.append(("rust", args.rust))
        for name, path in artifacts:
            device.upload(path, directory + "/" + name)
        with tempfile.TemporaryDirectory(prefix="mihomo-ui-assets-") as temporary:
            build_assets(Path(temporary))
            upload_assets(device, Path(temporary), directory + "/assets")
        for label in ["go"] + ([] if args.go_only else ["rust"]):
            records = {}
            report["candidates"][label] = records
            device_candidate(device, directory, label, records, http_only=args.http_only)
        try:
            report["counts"] = ({"go-baseline-observations": len(report["candidates"]["go"])} if args.go_only
                                else compare_records(report["candidates"]["go"], report["candidates"]["rust"]))
        except AssertionError:
            comparison_failed = True
            raise
    finally:
        original_failure = sys.exc_info()[1]
        device.deadline = max(device.deadline, time.monotonic() + 90)
        try:
            require(tun.host_network_snapshot(device) == baseline, "parent network changed during private UI acceptance")
            require(device.cleanup_ok, "UI namespace cleanup did not complete")
            require(directory is not None, "private UI directory identity unavailable")
            tun.cleanup_directory(device, directory, inode, token, owner_written=owner_written)
            report["parent_network_unchanged"] = True
            report["private_cleanup_complete"] = True
        except Exception:
            device.cleanup_ok = False
            print(json.dumps({"status": "failed", "case": "UI private cleanup or parent network preservation",
                              "primary_failure_preserved": original_failure is not None}), flush=True)
            if original_failure is None:
                raise AssertionError("UI private cleanup or parent network preservation failed") from None
        if comparison_failed:
            write_failed_report(args.output, report)
    write_report(args.output, report)
    print(json.dumps({"status": "passed", "scope": report["scope"], "counts": report["counts"]}, sort_keys=True), flush=True)
    return report


def startup_scenarios():
    values = [
        ("all-empty", "", "", "", True, False, "none"),
        ("url-alone", "", "", None, True, False, "none"),
        ("named-base", "public-assets", "dashboard", None, True, False, "installed"),
        ("lazy-invalid-url", "public-assets", "", "not a URL %%%, arbitrary synthetic", True, False, "installed"),
        ("name-alone", "", "nested/dashboard", None, True, False, "name-only"),
        ("controller-disabled", "public-assets", "", None, False, False, "installed"),
        ("missing-updater", "missing-assets", "", None, True, True, "none"),
        ("empty-updater", "empty-assets", "", None, True, True, "empty"),
        ("named-missing-updater", "public-assets", "absent-dashboard", None, True, True, "installed"),
        ("disabled-missing-updater", "missing-assets", "", None, False, True, "none"),
    ]
    return [{"name": name, "ui_path": path, "ui_name": ui_name, "url": url,
             "controller": controller, "active_download": active, "layout": layout}
            for name, path, ui_name, url, controller, active, layout in values]


def normalize_remote(report):
    result = {"status": report["status"], "headers": {key: value for key, value in report["headers"].items() if key in SAFE_HEADERS},
              "bytes": report["bytes"], "fnv1a64": report["fnv1a64"], "complete": report["complete"]}
    if len(report["prefix_hex"]) // 2 == report["bytes"]:
        result["body_hex"] = report["prefix_hex"]
    return result


def read_closed(stream, *, maximum, prefix_bytes=256, deadline=None):
    require(type(maximum) is int and 0 < maximum <= STREAM_CAP, "invalid wire drain budget")
    require(type(prefix_bytes) is int and 0 <= prefix_bytes <= CHUNK, "invalid wire retained prefix")
    count, prefix = 0, bytearray()
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "wire drain deadline exceeded before EOF")
            stream.settimeout(remaining)
        try:
            chunk = stream.recv(min(CHUNK, maximum - count + 1))
        except (ConnectionResetError, ConnectionAbortedError):
            break
        if not chunk:
            break
        require(count + len(chunk) <= maximum, "wire drain exceeded actual read budget before EOF")
        prefix.extend(chunk[:max(0, prefix_bytes - len(prefix))])
        count += len(chunk)
    return {"bytes": count, "prefix_hex": prefix.hex(), "closed": True, "complete": False, "verified": False}


def capacity_result(label, status, rest_status):
    require(status == (503 if label == "rust" else 200), "UI ninth-response admission result differs")
    require(rest_status == 200, "UI admission exhausted protected REST")
    return {"category": "rust-policy" if label == "rust" else "go-observation",
            "held": 8, "ninth_status": status, "rest_status": rest_status}


def upload_assets(device, local, remote):
    local = Path(local)
    directories = sorted({remote, remote + "/public-assets", *[remote + "/public-assets/" + str(Path(name).parent)
                          for name in SMALL_ASSETS if Path(name).parent != Path(".")]})
    device.run("umask 077\n" + shlex.join(["mkdir", "-p", *directories]))
    for path in sorted(local.rglob("*")):
        if path.is_dir() or path.is_symlink() or path.name in {"hold.bin", "zero.bin"}:
            continue
        device.upload(path, remote + "/" + str(path.relative_to(local)))
    commands = ["set -eu", "umask 077",
                ": > " + shlex.quote(remote + "/public-assets/zero.bin"),
                shlex.join(["dd", "if=/dev/zero", "of=" + remote + "/public-assets/hold.bin", "bs=1048576", "seek=128", "count=0"]),
                "ln -s ../outside.txt " + shlex.quote(remote + "/public-assets/linked.txt"),
                "TZ=UTC", "export TZ"]
    files = [remote + "/outside.txt", *[remote + "/public-assets/" + name for name in SMALL_ASSETS],
             remote + "/public-assets/large.bin", remote + "/public-assets/hold.bin", *directories]
    commands.append(shlex.join(["touch", "-t", "202311142213.20", *files]))
    device.run("\n".join(commands))


def cleanup_namespace(namespace, processes, logs, *, original_failure=None):
    failed = False
    for process in reversed(processes):
        try:
            process.stop()
        except Exception:
            failed = True
    for path in logs:
        try:
            namespace.device.save_log(path)
        except Exception:
            failed = True
    try:
        tun.wait_namespace_empty(namespace)
        namespace.close()
    except Exception:
        failed = True
    if failed:
        namespace.device.cleanup_ok = False
        if original_failure is None:
            raise AssertionError("UI fixture cleanup failed")
        print(json.dumps({"status": "failed", "case": "UI fixture cleanup", "primary_failure_preserved": True}), flush=True)


class HeldResponse:
    def __init__(self, port):
        self.stream = DeadlineSocket(bounded_deadline(5))
        try:
            self.stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            self.stream.settimeout(max(.001, bounded_deadline(5) - time.monotonic()))
            self.stream.connect(("127.0.0.1", port))
            self.stream.sendall(b"GET /ui/hold.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            self.stream.deadline = bounded_deadline(2)
            from controller_interop import read_head
            lines = read_head(self.stream).split(b"\r\n")
            require(len(lines) <= 67, "held UI response has too many headers")
            self.status = int(lines[0].split(b" ")[1])
            self.headers = {}
            for line in lines[1:]:
                if line:
                    key, value = line.split(b":", 1)
                    self.headers[key.decode("ascii").lower()] = value.decode("ascii").strip()
            require(self.status in {200, 503}, "held UI response has unexpected status")
            if self.status == 200:
                require(self.headers.get("content-length") == str(HOLD_BYTES), "held UI metadata length differs")
            self.deadline = bounded_deadline(25)
            self.stream.deadline = self.deadline
        except BaseException:
            self.stream.close()
            raise

    def closed_evidence(self):
        value = read_closed(self.stream, maximum=STREAM_CAP, deadline=self.deadline)
        require(value["bytes"] < HOLD_BYTES, "held UI response accidentally completed")
        return value

    def close(self):
        self.stream.close()


def native_capacity(candidate, port, label, records):
    held = []
    try:
        for _ in range(8):
            response = HeldResponse(port)
            held.append(response)
            require(response.status == 200, "UI rejected within eight active responses")
        ninth = HeldResponse(port)
        try:
            rest = request(port, "GET", "/version", headers={"Authorization": "Bearer " + TOKEN})
            evidence = capacity_result(label, ninth.status, rest["status"])
            records["capacity"] = record(label, "capacity", {key: value for key, value in evidence.items() if key != "category"}, scope="rust-policy")
            emit_case(label, "capacity", records["capacity"])
        finally:
            ninth.close()
        # TERM before consuming held response bodies; EOF/reset is observed on
        # each wire and never inferred from our client socket drop.
        require(candidate.process is not None and candidate.process.poll() is None, "native UI candidate exited before TERM")
        os.kill(candidate.process.pid, signal.SIGTERM)
        require(candidate.process.wait(timeout=5) == 0, "native UI candidate did not exit normally after TERM")
        candidate.close()
        results = [response.closed_evidence() for response in held]
        require(all(value["closed"] and not value["complete"] for value in results), "UI TERM did not close held wires")
        records["term-held-responses"] = record(label, "term-held-responses", {"connections": len(results),
            "term_sent": True, "exit_status_verified": True,
            "closed": True, "complete": False, "verified": False}, scope="common-strict")
        emit_case(label, "term-held-responses", records["term-held-responses"])
    finally:
        for response in held:
            response.close()


def prepare_startup_layout(directory, scenario):
    directory = Path(directory)
    if scenario["layout"] == "installed":
        public = directory / "public-assets"
        public.mkdir()
        (public / "index.html").write_bytes(SMALL_ASSETS["index.html"])
        if scenario["ui_name"] == "dashboard":
            (public / "dashboard").mkdir()
            (public / "dashboard" / "installed.txt").write_bytes(b"synthetic updater marker\n")
    elif scenario["layout"] == "name-only":
        destination = directory / "ui" / scenario["ui_name"]
        destination.mkdir(parents=True)
        (destination / "installed.txt").write_bytes(b"synthetic name-only marker\n")
    elif scenario["layout"] == "empty":
        (directory / scenario["ui_path"]).mkdir()


def native_startup_matrix(binary, label, root, records):
    from tcp_interop import free_port
    for scenario in startup_scenarios():
        name = "startup-" + scenario["name"]
        with Sentinel() as sentinel:
            api, mixed = free_port(), free_port()
            config = configuration(api, mixed, sentinel.port, path=scenario["ui_path"], name=scenario["ui_name"],
                                   url=scenario["url"], controller=scenario["controller"])
            candidate = Candidate(label, binary, root / scenario["name"], config)
            prepare_startup_layout(candidate.directory, scenario)
            if label == "rust" and scenario["active_download"]:
                try:
                    candidate.launch()
                    code = candidate.process.wait(timeout=max(.001, bounded_deadline(5) - time.monotonic()))
                    require(code > 0 and code not in {125, 126, 127}, "Rust download-required startup did not fail explicitly")
                    candidate.output.flush()
                    with (candidate.directory / "startup.log").open("rb") as output:
                        diagnostics = output.read(SMALL_CAP + 1)
                    require(len(diagnostics) <= SMALL_CAP and b"initializing required controller UI resources" in diagnostics,
                            "Rust startup failure lacked required UI resource context")
                    sentinel.lazy()
                    with ExitStack() as sockets:
                        for port in [api, mixed]:
                            listener = sockets.enter_context(socket.socket())
                            listener.bind(("127.0.0.1", port))
                    evidence = {"startup": "rejected-required-download", "accepts": 0, "requests": 0, "ports_reusable": True}
                finally:
                    candidate.close(suppress=True)
            else:
                with candidate:
                    if scenario["active_download"]:
                        sentinel.wait_request()
                        require(sentinel.accepts == 1 and sentinel.requests == 1, "Go automatic UI download retried")
                    else:
                        sentinel.lazy()
                    evidence = {"startup": "ready", "accepts": sentinel.accepts, "requests": sentinel.requests}
                    if scenario["controller"] and not scenario["active_download"]:
                        result = request(api, "GET", "/ui/")
                        if scenario["ui_path"]:
                            require(result["status"] == 200 and result["body_hex"] == SMALL_ASSETS["index.html"].hex(),
                                    "UI serving root incorrectly appends updater name")
                            evidence["ui_route"] = True
                        else:
                            require(result["status"] == (404 if label == "go" else 401), "inert/name-only UI unexpectedly registered a public route")
                            evidence["ui_route"] = False
                            fallback_name = name + "-fallback"
                            records[fallback_name] = record(label, fallback_name, {"status": result["status"], "headers": {}}, scope="rust-policy")
                            emit_case(label, fallback_name, records[fallback_name])
                if not scenario["active_download"]:
                    sentinel.lazy()
            records[name] = record(label, name, evidence, scope="rust-policy" if scenario["active_download"] else "common-strict")
            emit_case(label, name, records[name])
    native_check_config(binary, label, root / "pure-check", records)


def native_check_config(binary, label, root, records):
    with Sentinel() as sentinel, ExitStack() as sockets:
        listeners = []
        for _ in range(2):
            listener = sockets.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listeners.append(listener.getsockname()[1])
        config = configuration(*listeners, sentinel.port, path="missing-assets", name="missing-dashboard")
        candidate = Candidate(label, binary, root, config)
        (candidate.directory / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
        code, _ = run_bounded_command([str(binary), "-t", "-d", str(candidate.directory)], candidate.cwd, 10)
        require(code == 0,
                "pure UI config test inspected resources, bound sockets or failed")
        require(not (candidate.directory / "missing-assets").exists(), "config test created UI assets")
        sentinel.lazy()
        records["pure-config-check"] = record(label, "pure-config-check", {"returncode": 0, "accepts": 0, "requests": 0,
            "ui_assets_created": False, "occupied_ports_ignored": True})
        emit_case(label, "pure-config-check", records["pure-config-check"])


def stop_owned(process, processes):
    process.stop()
    processes.remove(process)


def remote_sentinel_start(namespace, directory, processes, logs, tag, *, port=18094):
    log = directory + "/" + tag + "-sentinel.jsonl"
    logs.append(log)
    process = tun.spawn(namespace, [directory + "/probe", "sentinel", "--listen", f"127.0.0.1:{port}",
                                   "--duration-ms", "600000", "--max-connections", "32"], log, processes)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        require(process.alive(), "private UI sentinel exited before readiness")
        records = parse_records(namespace.device.read_log(log))
        if any(item.get("event") == "ready" and item.get("kind") == "sentinel" for item in records):
            ready = next(item for item in records if item.get("event") == "ready" and item.get("kind") == "sentinel")
            require(ready.get("address") == f"127.0.0.1:{port}", "private sentinel bound a different address")
            sentinel_is_lazy(records, True)
            return process, log
        time.sleep(.05)
    raise AssertionError("private UI sentinel readiness deadline exceeded")


def remote_sentinel_counts(namespace, process, log, *, lazy=False, active=False):
    deadline = time.monotonic() + 5
    while True:
        alive = process.alive()
        records = parse_records(namespace.device.read_log(log))
        validate_sentinel_counts(records)
        if lazy:
            sentinel_is_lazy(records, alive)
        accepts = max((item.get("accepts", 0) for item in records), default=0)
        requests = max((item.get("requests", 0) for item in records), default=0)
        require(alive, "private UI sentinel expired before evidence")
        if not active or requests:
            if active:
                require(accepts == 1 and requests == 1, "Go UI download did not make exactly one sentinel request")
            return {"accepts": accepts, "requests": requests}
        require(time.monotonic() < deadline, "Go UI download never reached private sentinel")
        time.sleep(.05)


def listener_owned(table, links, port):
    require(len(table.encode()) <= SMALL_CAP and len(links.encode()) <= SMALL_CAP, "private listener evidence exceeds budget")
    owners = set()
    for value in links.splitlines():
        match = re.fullmatch(r"socket:\[([1-9][0-9]*)\]", value)
        require(match is not None, "invalid private process socket ownership")
        owners.add(match.group(1))
    require(len(owners) <= 128, "private process socket count exceeds fixture bound")
    for line in table.splitlines()[1:]:
        fields = line.split()
        require(len(fields) >= 10, "invalid private TCP listener snapshot")
        if fields[1] == f"0100007F:{port:04X}" and fields[3] == "0A" and fields[9] in owners:
            return True
    return False


def remote_listener_ready(namespace, process, port):
    # Kernel LISTEN + socket inode owned by the exact PID/start/argv/netns.
    # This is readiness only, including controller-disabled startup; it does
    # not send a functional HTTP request or consume a sentinel connection.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        require(process.alive(), "private UI candidate exited before listener readiness")
        table = namespace.run(["cat", "/proc/net/tcp"]).stdout
        script = f'''for fd in /proc/{process.pid}/fd/*; do
 link=$(readlink "$fd" 2>/dev/null) || continue
 case "$link" in socket:\\[*\\]) printf '%s\\n' "$link";; esac
done'''
        links = namespace.run(["/bin/sh", "-c", script]).stdout
        if listener_owned(table, links, port):
            require(process.alive(), "private UI listener process identity changed")
            return
        time.sleep(.05)
    raise AssertionError("private UI listener readiness deadline exceeded")


def remote_config(namespace, directory, run_name, config, *, scenario=None, shared_assets=False):
    run_dir = directory + "/" + run_name
    namespace.device.run("umask 077\n" + shlex.join(["mkdir", "-p", run_dir]))
    namespace.device.write(run_dir + "/config.yaml", json.dumps(config))
    if shared_assets:
        namespace.device.run(shlex.join(["ln", "-s", "../assets/public-assets", run_dir + "/public-assets"]))
    elif scenario:
        with tempfile.TemporaryDirectory(prefix="mihomo-ui-startup-") as temporary:
            local = Path(temporary)
            prepare_startup_layout(local, scenario)
            for path in sorted(local.rglob("*")):
                destination = run_dir + "/" + str(path.relative_to(local))
                if path.is_dir():
                    namespace.device.run(shlex.join(["mkdir", "-p", destination]))
                else:
                    namespace.device.upload(path, destination)
    return run_dir


def remote_candidate_start(namespace, directory, label, run_dir, processes):
    # Candidate logs are private temporary files and are not exported: even a
    # Go initialization error may include its configured URL or filesystem path.
    process = tun.spawn(namespace, [directory + "/" + label, "-d", run_dir], run_dir + "/candidate.log", processes)
    remote_listener_ready(namespace, process, 18095)
    return process


class RemoteHold:
    def __init__(self, namespace, directory, processes, logs, label):
        self.namespace, self.directory, self.processes = namespace, directory, processes
        self.release = directory + "/" + label + "-release"
        stem = directory + "/" + label + "-hold"
        spec_path = stem + ".request.json"
        namespace.device.write(spec_path, json.dumps(probe_spec(18093, "GET", "/ui/hold.bin", mode="hold",
            expected_bytes=HOLD_BYTES, release_file=self.release)))
        self.stdout, self.stderr, self.status, log = (stem + suffix for suffix in [".stdout", ".stderr", ".status", ".supervisor.log"])
        logs.extend([self.stdout, self.stderr, log])
        shell = getattr(namespace, "_tun_command_shell", None)
        if shell is None:
            shell = namespace.run(["readlink", "-f", "/bin/sh"]).stdout.strip()
            require(shell.startswith("/") and len(shell) <= 4096 and "\n" not in shell and "\0" not in shell,
                    "invalid private UI supervisor shell")
        wrapper = ["/bin/sh", "-c", tun.target_command_script(self.stdout, self.stderr, self.status), "ui-hold-owner",
                   directory + "/timer", "-k", "2", "30", directory + "/probe", "request", "--request", spec_path]
        self.deadline = time.monotonic() + 35
        self.process = tun.spawn(namespace, wrapper, log, processes, expected_binary=shell)
        ready_deadline = time.monotonic() + 5
        while time.monotonic() < ready_deadline:
            require(self.process.alive(), "UI hold supervisor exited before headers")
            records = parse_records(read_ready_log(namespace.device, self.stdout))
            if records:
                ready = records[0]
                require(ready.get("event") == "ready" and ready.get("mode") == "hold" and ready.get("status") == 200
                        and ready.get("peer") == "127.0.0.1:18093", "invalid held UI header readiness")
                return
            time.sleep(.05)
        raise AssertionError("UI hold header readiness deadline exceeded")

    def release_and_finish(self):
        self.namespace.device.write(self.release, "release")
        while time.monotonic() < self.deadline:
            result = self.namespace.run(["/bin/sh", "-c", 'if test -f "$1"; then cat "$1"; else exit 3; fi',
                                         "ui-hold-status", self.status], check=False, timeout=5)
            if result.returncode == 0:
                require(result.stdout.strip() == "0", "UI hold did not observe bounded real EOF/reset")
                records = parse_records(self.namespace.device.read_log(self.stdout))
                require(len(records) == 2, "UI hold emitted unexpected evidence count")
                report = records[1]
                validate_probe_report(report, mode="hold", expected_bytes=HOLD_BYTES)
                require(report["peer"] == "127.0.0.1:18093", "UI hold peer changed")
                stop_owned(self.process, self.processes)
                return report
            require(result.returncode == 3 and self.process.alive(), "UI hold owner exited without status")
            time.sleep(.05)
        raise AssertionError("UI hold exceeded its bounded lifecycle")


def device_candidate(device, directory, label, records, *, http_only):
    parent = shared.parse_namespace_identity(device.run(shared.READ_NAMESPACE).stdout)
    namespace, processes, logs = None, [], []
    try:
        namespace = shared.Namespace(device, "mh-tpx-" + uuid.uuid4().hex[:8] + "-r", parent)
        namespace._tun_timer = directory + "/timer"
        prepare_namespace(namespace)
        sentinel, sentinel_log = remote_sentinel_start(namespace, directory, processes, logs, label + "-http")
        config = configuration(18093, 18095, 18094)
        run_dir = remote_config(namespace, directory, label + "-http", config, shared_assets=True)
        running = remote_candidate_start(namespace, directory, label, run_dir, processes)
        remote_listener_ready(namespace, running, 18093)
        readiness = remote_request(namespace, directory, probe_spec(18093, "GET", "/version", headers={"Authorization": "Bearer " + TOKEN}),
                                   processes, logs, label + "-version-ready")
        require(readiness["status"] == 200, "private UI protected controller readiness failed")
        for case in cases():
            spec = probe_spec(18093, case.method, case.path, headers=dict(case.headers),
                              expected_bytes=LARGE_BYTES if case.large else None, expected_pattern=case.large)
            if case.body is None and not case.large:
                spec["prefix_bytes"] = 0
            response = normalize_remote(remote_request(namespace, directory, spec, processes, logs, label + "-" + case.name))
            evidence = record(label, case.name, case_evidence(case, response))
            emit_case(label, case.name, evidence)
            validate_case(case, response, label)
            records[case.name] = evidence
        cors = normalize_remote(remote_request(namespace, directory, probe_spec(18093, "GET", "/ui/style.css", headers={"Origin": ORIGIN}),
                                               processes, logs, label + "-cors"))
        preflight = normalize_remote(remote_request(namespace, directory, probe_spec(18093, "OPTIONS", "/ui/style.css",
            headers={"Origin": ORIGIN, "Access-Control-Request-Method": "GET"}), processes, logs, label + "-preflight"))
        require(cors["status"] == 200 and cors["headers"].get("access-control-allow-origin") == ORIGIN,
                "private UI CORS actual response differs")
        require(preflight["status"] == 200 and preflight["headers"].get("access-control-allow-origin") == ORIGIN,
                "private UI CORS preflight differs")
        records["cors"] = record(label, "cors", {"actual_status": cors["status"], "preflight_status": preflight["status"]})
        emit_case(label, "cors", records["cors"])
        zero = remote_sentinel_counts(namespace, sentinel, sentinel_log, lazy=True)
        records["installed-lazy-url"] = record(label, "installed-lazy-url", zero)
        emit_case(label, "installed-lazy-url", records["installed-lazy-url"])
        spec = probe_spec(18093, "POST", "/upgrade/ui", headers={"Authorization": "Bearer " + TOKEN})
        spec["prefix_bytes"] = 0
        upgrade = remote_request(namespace, directory, spec, processes, logs, label + "-manual-upgrade")
        counts = remote_sentinel_counts(namespace, sentinel, sentinel_log, lazy=label == "rust", active=label == "go")
        records["upgrade-authenticated"] = record(label, "upgrade-authenticated", {"status": upgrade["status"], **counts}, scope="rust-policy")
        emit_case(label, "upgrade-authenticated", records["upgrade-authenticated"])
        require(upgrade["status"] == (500 if label == "go" else 501), "private UI manual updater result differs")
        if not http_only:
            partial = remote_request(namespace, directory, probe_spec(18093, "GET", "/ui/hold.bin", mode="partial", expected_bytes=HOLD_BYTES),
                                     processes, logs, label + "-partial")
            require(partial["bytes"] == CHUNK and running.alive(), "private UI partial cancellation fixture failed")
            records["partial-client-close"] = record(label, "partial-client-close", {"bytes": partial["bytes"],
                "complete": False, "verified": False, "candidate_alive": True})
            emit_case(label, "partial-client-close", records["partial-client-close"])
            held = RemoteHold(namespace, directory, processes, logs, label)
            term = terminate_candidate(running, processes)
            closed = held.release_and_finish()
            records["term-held-response"] = record(label, "term-held-response", {"connections": 1,
                "closed": closed["closed"], "complete": False, "verified": False, **term})
            emit_case(label, "term-held-response", records["term-held-response"])
            restarted = remote_candidate_start(namespace, directory, label, run_dir, processes)
            remote_listener_ready(namespace, restarted, 18093)
            response = normalize_remote(remote_request(namespace, directory, probe_spec(18093, "GET", "/ui/style.css"),
                                                       processes, logs, label + "-restart"))
            require(response["status"] == 200 and response.get("body_hex") == SMALL_ASSETS["style.css"].hex(), "private UI same-port restart failed")
            records["same-port-restart"] = record(label, "same-port-restart", {"ui_status": 200, "ports_reused": True})
            emit_case(label, "same-port-restart", records["same-port-restart"])
            stop_owned(restarted, processes)
        else:
            stop_owned(running, processes)
        stop_owned(sentinel, processes)
        if not http_only:
            device_startup_matrix(namespace, directory, label, records, processes, logs)
    finally:
        original_failure = sys.exc_info()[1]
        if namespace is not None:
            run_cleanup(device, lambda: cleanup_namespace(namespace, processes, logs, original_failure=original_failure))


def device_startup_matrix(namespace, directory, label, records, processes, logs):
    for scenario in startup_scenarios():
        name = "startup-" + scenario["name"]
        sentinel, sentinel_log = remote_sentinel_start(namespace, directory, processes, logs, label + "-" + name)
        config = configuration(18093, 18095, 18094, path=scenario["ui_path"], name=scenario["ui_name"],
                               url=scenario["url"], controller=scenario["controller"])
        run_dir = remote_config(namespace, directory, label + "-" + name, config, scenario=scenario)
        if label == "rust" and scenario["active_download"]:
            # These candidate diagnostics remain private; only fixed predicates
            # are reported, with no URL/path text from stdout/stderr.
            result = tun.foreground(namespace, [directory + "/" + label, "-d", run_dir], run_dir + "/failure",
                                    processes, [], timeout=8)
            require(result.returncode > 0 and result.returncode not in {124, 125, 126, 127, 137, 143},
                    "private Rust required-download startup did not fail promptly")
            require("initializing required controller UI resources" in result.stdout + result.stderr,
                    "private Rust startup failed outside required UI boundary")
            counts = remote_sentinel_counts(namespace, sentinel, sentinel_log, lazy=True)
            evidence = {"startup": "rejected-required-download", **counts}
        else:
            running = remote_candidate_start(namespace, directory, label, run_dir, processes)
            counts = remote_sentinel_counts(namespace, sentinel, sentinel_log, lazy=not scenario["active_download"], active=scenario["active_download"])
            evidence = {"startup": "ready", **counts}
            if scenario["controller"] and not scenario["active_download"]:
                remote_listener_ready(namespace, running, 18093)
                response = normalize_remote(remote_request(namespace, directory, probe_spec(18093, "GET", "/ui/"),
                                                           processes, logs, label + "-" + name + "-ui"))
                if scenario["ui_path"]:
                    require(response["status"] == 200 and response.get("body_hex") == SMALL_ASSETS["index.html"].hex(),
                            "private UI serving root incorrectly appends updater name")
                    evidence["ui_route"] = True
                else:
                    require(response["status"] == (404 if label == "go" else 401), "private inert/name-only UI route is public")
                    evidence["ui_route"] = False
                    fallback = name + "-fallback"
                    records[fallback] = record(label, fallback, {"status": response["status"], "headers": {}}, scope="rust-policy")
                    emit_case(label, fallback, records[fallback])
            stop_owned(running, processes)
        stop_owned(sentinel, processes)
        records[name] = record(label, name, evidence, scope="rust-policy" if scenario["active_download"] else "common-strict")
        emit_case(label, name, records[name])
    # A final real startup reuses controller + mixed ports after all rejected
    # startup attempts. No successful bind is inferred from PID exit alone.
    sentinel, sentinel_log = remote_sentinel_start(namespace, directory, processes, logs, label + "-final")
    config = configuration(18093, 18095, 18094)
    run_dir = remote_config(namespace, directory, label + "-final", config, shared_assets=True)
    running = remote_candidate_start(namespace, directory, label, run_dir, processes)
    remote_listener_ready(namespace, running, 18093)
    response = normalize_remote(remote_request(namespace, directory, probe_spec(18093, "GET", "/ui/style.css"),
                                               processes, logs, label + "-final-ui"))
    require(response["status"] == 200 and response.get("body_hex") == SMALL_ASSETS["style.css"].hex(), "private UI failed-startup ports were not reusable")
    remote_sentinel_counts(namespace, sentinel, sentinel_log, lazy=True)
    stop_owned(running, processes)
    stop_owned(sentinel, processes)
    records["startup-failure-port-reuse"] = record(label, "startup-failure-port-reuse", {"mixed_owned": True,
        "controller_owned": True, "ui_status": 200})
    emit_case(label, "startup-failure-port-reuse", records["startup-failure-port-reuse"])
    device_check_config(namespace, directory, label, records, processes, logs)


def device_check_config(namespace, directory, label, records, processes, logs):
    guards = []
    for port, tag in [(18094, "url"), (18093, "api"), (18095, "mixed")]:
        guards.append(remote_sentinel_start(namespace, directory, processes, logs, label + "-check-" + tag, port=port))
    config = configuration(18093, 18095, 18094, path="missing-assets", name="missing-dashboard")
    run_dir = remote_config(namespace, directory, label + "-pure-check", config)
    result = tun.foreground(namespace, [directory + "/" + label, "-t", "-d", run_dir], run_dir + "/check",
                            processes, [], timeout=10)
    require(result.returncode == 0 and len(result.stdout.encode()) + len(result.stderr.encode()) <= SMALL_CAP,
            "private pure UI config check inspected resources, bound sockets or failed")
    namespace.run(["/bin/sh", "-c", 'test ! -e "$1"', "ui-check-assets", run_dir + "/missing-assets"])
    for process, log in guards:
        remote_sentinel_counts(namespace, process, log, lazy=True)
    for process, _ in reversed(guards):
        stop_owned(process, processes)
    records["pure-config-check"] = record(label, "pure-config-check", {"returncode": 0, "accepts": 0, "requests": 0,
        "ui_assets_created": False, "occupied_ports_ignored": True})
    emit_case(label, "pure-config-check", records["pure-config-check"])


def bounded_deadline(seconds):
    now = time.monotonic()
    budget = _NATIVE_DEADLINE.get()
    deadline = now + seconds
    if budget is not None:
        deadline = min(deadline, budget)
    require(deadline > now, "native UI operation deadline exceeded")
    return deadline


@contextmanager
def native_budget(seconds):
    token = _NATIVE_DEADLINE.set(bounded_deadline(seconds))
    try:
        yield
    finally:
        _NATIVE_DEADLINE.reset(token)


class DeadlineSocket(socket.socket):
    def __init__(self, deadline):
        super().__init__(socket.AF_INET, socket.SOCK_STREAM)
        self.deadline = deadline

    def arm(self):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "native UI socket deadline exceeded")
        self.settimeout(remaining)

    def recv_into(self, buffer, nbytes=0, flags=0):
        self.arm()
        return super().recv_into(buffer, nbytes, flags)

    def recv(self, size, flags=0):
        self.arm()
        return super().recv(size, flags)

    def sendall(self, data, flags=0):
        self.arm()
        return super().sendall(data, flags)

    def makefile(self, mode="r", buffering=None, **options):
        require(mode == "rb" and not options, "native UI response requires binary reader")
        return HeaderReader(super().makefile("rb", buffering=0))


class HeaderReader(io.BufferedReader):
    def __init__(self, raw):
        super().__init__(raw, buffer_size=8192)
        self.in_headers, self.header_bytes, self.header_lines = True, 0, 0

    def readline(self, size=-1):
        maximum = min(size, 8193) if size >= 0 else 8193
        if self.in_headers:
            maximum = min(maximum, 8193 - self.header_bytes)
        line = super().readline(maximum)
        require(len(line) <= 8192, "native UI HTTP line exceeds budget")
        if self.in_headers:
            self.header_bytes += len(line)
            self.header_lines += 1
            require(self.header_bytes <= 8192 and self.header_lines <= 66, "native UI response headers exceed budget")
        return line

    def finish_headers(self):
        self.in_headers = False


class DeadlineConnection(http.client.HTTPConnection):
    def __init__(self, port, deadline):
        super().__init__("127.0.0.1", port, timeout=max(.001, deadline - time.monotonic()))
        self.deadline = deadline

    def connect(self):
        stream = DeadlineSocket(self.deadline)
        try:
            stream.arm()
            stream.connect((self.host, self.port))
        except BaseException:
            stream.close()
            raise
        self.sock = stream


def run_cleanup(device, callback):
    previous = device.deadline
    device.deadline = max(previous, time.monotonic() + 90)
    try:
        return callback()
    finally:
        device.deadline = previous


def terminate_candidate(process, processes):
    require(process.alive(), "private UI candidate exited before TERM")
    result = process.namespace.run(["kill", "-TERM", str(process.pid)], check=False)
    require(result.returncode == 0, "private UI TERM signal was not sent successfully")
    deadline = time.monotonic() + 5
    while process.alive():
        require(time.monotonic() < deadline, "private UI candidate did not exit after TERM")
        time.sleep(.05)
    processes.remove(process)
    return {"term_sent": True, "process_exit_observed": True, "exit_status_verified": False}


def read_sentinel_head(stream, deadline):
    data = bytearray()
    while not data.endswith(b"\r\n\r\n"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("sentinel request header deadline exceeded")
        stream.settimeout(remaining)
        chunk = stream.recv(1)
        if not chunk:
            return False
        data.extend(chunk)
        require(len(data) <= 8192, "sentinel request header budget exceeded")
    require(data.count(b"\r\n") <= 66, "sentinel request has too many headers")
    return True


def run_bounded_command(command, cwd, timeout):
    deadline = bounded_deadline(timeout)
    process = subprocess.Popen(command, cwd=cwd, env=fixture_environment(), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    count = 0
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0, "UI config check child deadline exceeded")
                events = selector.select(remaining)
                require(events, "UI config check child deadline exceeded")
                chunk = os.read(process.stdout.fileno(), min(CHUNK, SMALL_CAP - count + 1))
                if not chunk:
                    break
                count += len(chunk)
                require(count <= SMALL_CAP, "UI config check output exceeds byte budget")
        remaining = deadline - time.monotonic()
        require(remaining > 0, "UI config check child deadline exceeded")
        return process.wait(timeout=remaining), count
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        process.stdout.close()


def read_ready_log(device, path):
    result = device.run("test ! -f " + shlex.quote(path) + " || "
                        + shlex.join(["dd", "if=" + path, "bs=" + str(SMALL_CAP + 1), "count=1"]) + " 2>/dev/null")
    require(len(result.stdout.encode()) <= SMALL_CAP, "UI readiness evidence exceeds byte budget")
    return result.stdout


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException,
            shared.InteropError, argparse.ArgumentTypeError) as error:
        # Fixed context: candidate/log/spec errors may contain paths or secrets.
        print(json.dumps({"status": "failed", "scope": "installed-external-ui", "reason": type(error).__name__}), flush=True)
        raise SystemExit(1)
