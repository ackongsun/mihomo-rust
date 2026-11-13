#!/usr/bin/env python3
"""Synthetic, device-independent controller acceptance against pinned Go and Rust.

Only prebuilt binaries and the Python standard library are used. All configured
endpoints, proxy hops and HTTP probe targets are loopback. No subscriptions,
production configuration or user cache is read. Readiness may be polled;
functional requests are never retried. Rust policy differences are counted
separately from common strict behavior.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from urllib.parse import quote, urlencode

from tcp_interop import Checks, binary_path, emit, free_port, require

TOKEN = "synthetic-controller-secret"
ORIGIN = "https://dashboard.synthetic.test"
ENCODED_NAME = "节点 /%"
MAX_BODY = 1024 * 1024
REQUEST_TIMEOUT = 4.0
START_TIMEOUT = 15.0


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict
    body: bytes

    def __post_init__(self):
        require(len(self.body) <= MAX_BODY, "controller response exceeds fixture budget")

    def json(self):
        try:
            return json.loads(self.body)
        except (ValueError, UnicodeError) as error:
            raise AssertionError("controller returned invalid JSON") from error


def request(port, method, path, *, body=None, headers=None, authorization=True):
    outgoing = {"Connection": "close"}
    if authorization:
        outgoing["Authorization"] = "Bearer " + TOKEN
    outgoing.update(headers or {})
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
        outgoing.setdefault("Content-Type", "application/json")
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=REQUEST_TIMEOUT)
    try:
        connection.request(method, path, body=body, headers=outgoing)
        with connection.getresponse() as response:
            data = b"" if response.status == 101 else response.read(MAX_BODY + 1)
            return Response(response.status, {key.lower(): value for key, value in response.getheaders()}, data)
    finally:
        connection.close()


def named_path(resource, name, action=None):
    return f"/{resource}/{quote(name, safe='')}" + (f"/{action}" if action else "")


def header_tokens(value):
    return {token.strip() for token in value.split(",") if token.strip()}


def fixture_environment():
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("CLASH_", "MIHOMO_"))
                   and key.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}}
    environment["NO_PROXY"] = "*"
    return environment


def configuration(api, mixed, proxy_a, proxy_b, disabled):
    return {
        "external-controller": f"127.0.0.1:{api}", "secret": TOKEN,
        "external-controller-cors": {"allow-origins": [ORIGIN], "allow-private-network": True},
        "mixed-port": mixed, "allow-lan": False, "bind-address": "127.0.0.1",
        "mode": "rule", "log-level": "silent", "dns": {"enable": False},
        "geo-auto-update": False,
        "geox-url": {key: f"http://127.0.0.1:{disabled}/unused-{key}"
                     for key in ["geo-ip", "geo-site", "mmdb", "asn"]},
        "proxies": [
            {"name": name, "type": "http", "server": "127.0.0.1", "port": port}
            for name, port in [("node-a", proxy_a), ("node-b", proxy_b), (ENCODED_NAME, proxy_a)]
        ] + [{"name": "udp-capable", "type": "socks5", "server": "127.0.0.1", "port": disabled, "udp": True}],
        "proxy-groups": [
            {"name": "choice", "type": "select", "proxies": ["node-a", "node-b", "DIRECT", "REJECT", "udp-capable"]},
            {"name": "nested", "type": "select", "proxies": ["choice", "REJECT"]},
            {"name": "unavailable", "type": "select", "proxies": ["REJECT", "udp-capable"]},
        ],
        "rules": ["MATCH,REJECT"],
    }


def assert_view(value, name):
    require(isinstance(value, dict) and value.get("name") == name, "proxy identity differs")
    require(isinstance(value.get("type"), str) and value["type"], "proxy type missing")
    require(type(value.get("udp")) is bool and type(value.get("alive")) is bool,
            "proxy capabilities or health are not typed booleans")
    require(isinstance(value.get("history"), list) and len(value["history"]) <= 10,
            "proxy history exceeds Go's ten-entry bound")
    require(isinstance(value.get("extra"), dict), "per-URL health state missing")


def read_head(stream):
    head = bytearray()
    deadline = time.monotonic() + 2
    while not head.endswith(b"\r\n\r\n"):
        require(len(head) < 8192, "fixture HTTP header exceeds its bound")
        remaining = deadline - time.monotonic()
        require(remaining > 0, "fixture HTTP header deadline exceeded")
        stream.settimeout(remaining)
        byte = stream.recv(1)
        require(bool(byte), "fixture HTTP header was truncated")
        head.extend(byte)
    return bytes(head)


class HeadOrigin:
    def __enter__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(.1)
        self.port = self.listener.getsockname()[1]
        self.stopped, self.lock, self.events = threading.Event(), threading.Lock(), []
        self.thread = threading.Thread(target=self.serve, name="controller-head-origin", daemon=True)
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
            with stream:
                stream.settimeout(2)
                try:
                    first = read_head(stream).split(b"\r\n", 1)[0].decode("ascii").split()
                    require(len(first) == 3, "invalid synthetic origin request")
                    method, path, _ = first
                    with self.lock:
                        require(len(self.events) < 256, "origin request budget exceeded")
                        self.events.append((method, path))
                    # A measurable loopback response avoids a zero-ms Go sample.
                    time.sleep(.25 if path == "/slow" else .015)
                    status = 418 if path == "/status/418" else 302 if path == "/redirect" else 200 if method == "GET" else 204
                    body = b"controller-data-path" if method == "GET" else b""
                    location = f"Location: http://127.0.0.1:{self.port}/must-not-follow\r\n" if status == 302 else ""
                    head = f"HTTP/1.1 {status} Fixture\r\nContent-Length: {len(body)}\r\nConnection: close\r\n{location}\r\n"
                    stream.sendall(head.encode() + body)
                except (OSError, AssertionError, UnicodeError):
                    continue

    def records(self):
        with self.lock:
            return list(self.events)

    def __exit__(self, *_):
        self.stopped.set()
        self.listener.close()
        self.thread.join(3)
        require(not self.thread.is_alive(), "HTTP origin fixture did not stop")


class ConnectProxy(HeadOrigin):
    def __init__(self, origin_port):
        self.origin_port = origin_port

    def count(self):
        return len(self.records())

    def serve(self):
        while not self.stopped.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with client:
                client.settimeout(2)
                try:
                    first = read_head(client).split(b"\r\n", 1)[0].decode("ascii").split()
                    if first != ["CONNECT", f"127.0.0.1:{self.origin_port}", "HTTP/1.1"]:
                        client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        continue
                    with self.lock:
                        require(len(self.events) < 256, "proxy request budget exceeded")
                        self.events.append((first[0], first[1]))
                    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    with socket.create_connection(("127.0.0.1", self.origin_port), timeout=2) as upstream:
                        upstream.sendall(read_head(client))
                        received = 0
                        while True:
                            chunk = upstream.recv(4096)
                            if not chunk:
                                break
                            received += len(chunk)
                            require(received <= 65536, "proxy response budget exceeded")
                            client.sendall(chunk)
                except (OSError, AssertionError, UnicodeError):
                    continue


class ControllerCandidate:
    def __init__(self, name, binary, config, directory):
        self.name, self.binary, self.config, self.directory = name, binary, config, directory
        self.api = int(config["external-controller"].rsplit(":", 1)[1])

    def __enter__(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        (self.directory / "config.yaml").write_text(json.dumps(self.config), encoding="utf-8")
        self.output = (self.directory / f"fixture-startup-{time.time_ns()}.log").open("wb")
        self.process = subprocess.Popen([str(self.binary), "-d", str(self.directory)],
                                        cwd=self.directory, env=fixture_environment(), stdin=subprocess.DEVNULL,
                                        stdout=self.output, stderr=self.output)
        try:
            deadline = time.monotonic() + START_TIMEOUT
            while time.monotonic() < deadline:
                require(self.process.poll() is None, "candidate exited before controller readiness")
                try:
                    response = request(self.api, "GET", "/version", authorization=bool(self.config["secret"]))
                    if response.status == 200:
                        return self
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(.02)
            raise AssertionError("controller did not become ready")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        try:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)
                    raise AssertionError("candidate shutdown exceeded five seconds")
            require(self.process.returncode == 0, "candidate exited unsuccessfully")
            require(self.output.tell() <= MAX_BODY, "candidate fixture log exceeded its bound")
        finally:
            self.output.close()


def expect_status(response, status):
    require(response.status == status, f"controller status differs: wanted {status}, got {response.status}")
    if status == 204:
        require(response.body == b"", "204 response contains a body")
    return response


def get(port, path):
    return expect_status(request(port, "GET", path), 200).json()


def expect_error(response, status, message):
    require(expect_status(response, status).json() == {"message": message}, "fixed error JSON differs")
    return response


def assert_collection_alias(path, canonical, trailing):
    if path == "/group":
        # Go getGroups enumerates tunnel.Proxies(), a map. Only this outer
        # inventory order is unspecified; group member and history order matter.
        canonical = dict(canonical, proxies=sorted(canonical["proxies"], key=lambda group: group["name"]))
        trailing = dict(trailing, proxies=sorted(trailing["proxies"], key=lambda group: group["name"]))
    require(canonical == trailing, "collection trailing slash changed its view")


def select_member(port, group, member):
    expect_status(request(port, "PUT", named_path("proxies", group), body={"name": member}), 204)


def set_mode(port, mode):
    expect_status(request(port, "PATCH", "/configs", body={"mode": mode}), 204)


def data_path(candidate, origin, delivered):
    offset = len(origin.records())
    connection = http.client.HTTPConnection("127.0.0.1", candidate.config["mixed-port"], timeout=2)
    try:
        connection.request("GET", f"http://127.0.0.1:{origin.port}/data", headers={"Connection": "close"})
        response = connection.getresponse()
        body = response.read(65537)
        require((body == b"controller-data-path") == delivered, "actual forwarding disagrees with controller mode/selection")
    except (OSError, http.client.HTTPException):
        require(not delivered, "controller mode/selection did not forward the request")
    finally:
        connection.close()
    require(origin.records()[offset:] == ([("GET", "/data")] if delivered else []),
            "forwarding route leaked, duplicated or lost the origin request")


def delay(port, name, origin, *, path="/ok", timeout=1000, expected=None, group=False):
    parameters = {"url": f"http://127.0.0.1:{origin.port}{path}", "timeout": timeout}
    if expected is not None:
        parameters["expected"] = expected
    target = named_path("group" if group else "proxies", name, "delay") + "?" + urlencode(parameters)
    return request(port, "GET", target)


def websocket_headers():
    return {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": "c3ludGhldGljLXByb2JlIQ=="}


def run_inventory(checks, candidate):
    port = candidate.api
    def inventory():
        value = get(port, "/proxies")["proxies"]
        for name in ["DIRECT", "REJECT", "REJECT-DROP", "GLOBAL", "node-a", "node-b", ENCODED_NAME, "udp-capable", "choice", "nested", "unavailable"]:
            require(name in value, "proxy inventory omitted an active identity")
            assert_view(value[name], name)
        require(value["node-a"]["udp"] is False and value["udp-capable"]["udp"] is True, "leaf UDP capabilities differ")
        require(value["choice"]["now"] == "node-a" and value["nested"]["now"] == "choice", "group now was flattened or default differs")
        require(value["GLOBAL"]["all"] == ["DIRECT", "REJECT", "node-a", "node-b", ENCODED_NAME, "udp-capable", "choice", "nested", "unavailable"], "implicit GLOBAL member order differs")
    checks.case(candidate.name + "/proxy-inventory", inventory)
    checks.case(candidate.name + "/root", lambda: require(get(port, "/") == {"hello": "mihomo"}, "root response differs"))
    def version():
        value = get(port, "/version")
        require(value.get("meta") is True and isinstance(value.get("version"), str) and value["version"], "version does not identify the actual implementation")
    checks.case(candidate.name + "/version", version)
    for name in ["DIRECT", "node-a", "choice", "nested", ENCODED_NAME]:
        checks.case(candidate.name + "/proxy-view/" + name, lambda name=name: assert_view(get(port, named_path("proxies", name)), name))
    def groups():
        values = get(port, "/group")["proxies"]
        require({value["name"] for value in values} == {"GLOBAL", "choice", "nested", "unavailable"}, "group inventory differs")
        assert_view(get(port, "/group/nested"), "nested")
    checks.case(candidate.name + "/groups", groups)
    def rules():
        value = get(port, "/rules")["rules"]
        require(len(value) == 1 and value[0]["index"] == 0 and value[0]["type"] == "Match"
                and value[0]["payload"] == "" and value[0]["proxy"] == "REJECT" and value[0]["size"] == -1,
                "ordered rule view differs")
    checks.case(candidate.name + "/rules", rules)
    checks.case(candidate.name + "/configs", lambda: require(get(port, "/configs")["mode"] == "rule", "actual initial mode differs"))
    for resource in ["proxies", "rules"]:
        checks.case(candidate.name + "/provider-shape/" + resource,
                   lambda resource=resource: require(isinstance(get(port, "/providers/" + resource).get("providers"), dict), "provider inventory is not an object"))
    for path in ["/proxies/missing", "/group/missing", "/group/node-a"]:
        checks.case(candidate.name + "/not-found" + path,
                   lambda path=path: require(expect_status(request(port, "GET", path), 404).json() == {"message": "Resource not found"}, "404 error shape differs"))
    checks.case(candidate.name + "/unknown-route", lambda: expect_status(request(port, "GET", "/not-an-api"), 404))
    checks.case(candidate.name + "/wrong-method", lambda: expect_status(request(port, "POST", "/version"), 405))
    for path in ["/proxies", "/group", "/rules", "/configs", "/providers/proxies", "/providers/rules"]:
        def trailing_slash(path=path):
            assert_collection_alias(path, get(port, path), get(port, path + "/"))
            expect_error(request(port, "GET", path + "/", authorization=False), 401, "Unauthorized")
        checks.case(candidate.name + "/collection-trailing-slash" + path, trailing_slash)


def run_auth(checks, policies, candidate):
    port = candidate.api
    for name, headers, path in [
        ("missing", {}, "/version"), ("wrong", {"Authorization": "Bearer wrong"}, "/version"),
        ("scheme-case", {"Authorization": "bearer " + TOKEN}, "/version"),
        ("query-is-not-http-auth", {}, "/version?" + urlencode({"token": TOKEN})),
    ]:
        checks.case(candidate.name + "/auth/" + name,
                   lambda headers=headers, path=path: require(expect_status(request(port, "GET", path, authorization=False, headers=headers), 401).json() == {"message": "Unauthorized"}, "401 error shape differs"))
    for name, token, auth in [("ws-invalid", "wrong", False), ("ws-token-precedence", "wrong", True)]:
        checks.case(candidate.name + "/auth/" + name,
                   lambda token=token, auth=auth: expect_status(request(port, "GET", "/traffic?" + urlencode({"token": token}), headers=websocket_headers(), authorization=auth), 401))
    for method, path, body in [("PUT", "/proxies/choice", {"name": "DIRECT"}),
                               ("PATCH", "/configs", {"mode": "direct"})]:
        def unauthorized_mutation(method=method, path=path, body=body):
            selected = get(port, "/proxies/choice")["now"]
            mode = get(port, "/configs")["mode"]
            response = request(port, method, path, body=body,
                               headers={"Authorization": "Bearer wrong"}, authorization=False)
            require(expect_status(response, 401).json() == {"message": "Unauthorized"}, "mutation authentication error shape differs")
            require(get(port, "/proxies/choice")["now"] == selected and get(port, "/configs")["mode"] == mode,
                    "wrong controller secret changed live routing state")
        checks.case(candidate.name + "/auth/unauthorized-mutation/" + method, unauthorized_mutation)
    def valid_websocket():
        value = request(port, "GET", "/traffic?" + urlencode({"token": TOKEN}), headers=websocket_headers(), authorization=False)
        expect_status(value, 101)
    policies.case(candidate.name + "/ws-token-valid-telemetry-boundary", valid_websocket)
    def cors():
        response = expect_status(request(port, "GET", "/version", headers={"Origin": ORIGIN}), 200)
        require(response.headers.get("access-control-allow-origin") == ORIGIN, "CORS allowed origin differs")
        denied = request(port, "GET", "/version", headers={"Origin": "https://denied.synthetic.test"})
        require("access-control-allow-origin" not in denied.headers, "CORS granted a foreign origin")
    checks.case(candidate.name + "/cors-origins", cors)
    def preflight():
        response = request(port, "OPTIONS", "/configs", authorization=False, headers={
            "Origin": ORIGIN, "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "authorization,content-type",
            "Access-Control-Request-Private-Network": "true",
        })
        require(200 <= response.status < 300, "CORS preflight incorrectly requires authentication")
        require(response.headers.get("access-control-allow-origin") == ORIGIN, "CORS preflight origin differs")
        require(response.headers.get("access-control-allow-private-network") == "true", "private-network preflight differs")
        require("PATCH" in header_tokens(response.headers.get("access-control-allow-methods", "")), "CORS preflight did not grant the actual method")
        allowed = {value.lower() for value in header_tokens(response.headers.get("access-control-allow-headers", ""))}
        require({"authorization", "content-type"} <= allowed, "CORS preflight did not grant controller headers")
    checks.case(candidate.name + "/cors-preflight-without-secret", preflight)
    for path, status in [("/version", 405), ("/not-an-api", 404)]:
        for auth in [False, True]:
            for label, headers in [
                ("no-cors", {}), ("origin-only", {"Origin": ORIGIN}),
                ("method-only", {"Access-Control-Request-Method": "GET"}),
                ("empty-method", {"Origin": ORIGIN, "Access-Control-Request-Method": ""}),
                ("denied-origin", {"Origin": "https://denied.synthetic.test"}),
            ]:
                def ordinary_options(path=path, status=status, auth=auth, headers=headers):
                    response = expect_status(request(port, "OPTIONS", path, headers=headers, authorization=auth), status)
                    expected_origin = ORIGIN if headers.get("Origin") == ORIGIN else None
                    require(response.headers.get("access-control-allow-origin") == expected_origin,
                            "ordinary OPTIONS actual-response origin differs")
                    require("Origin" in header_tokens(response.headers.get("vary", "")), "ordinary OPTIONS lost Vary Origin")
                    require("access-control-allow-methods" not in response.headers, "ordinary OPTIONS became a preflight")
                checks.case(f"{candidate.name}/ordinary-options{path}/{auth}/{label}", ordinary_options)
        def unknown_preflight(path=path):
            response = expect_status(request(port, "OPTIONS", path, authorization=False,
                                            headers={"Origin": ORIGIN, "Access-Control-Request-Method": "GET"}), 200)
            require(response.headers.get("access-control-allow-origin") == ORIGIN,
                    "real preflight was routed or authenticated")
        checks.case(candidate.name + "/preflight-before-route" + path, unknown_preflight)


def run_selection(checks, policies, candidate, origin, proxy_a, proxy_b):
    port = candidate.api
    def selection():
        select_member(port, "choice", "DIRECT")
        require(get(port, "/proxies/nested")["udp"] is True, "nested UDP capability did not follow selected DIRECT")
        select_member(port, "choice", "node-b")
        require(get(port, "/proxies/nested")["udp"] is False, "nested UDP capability did not follow selected HTTP")
        require(get(port, "/proxies/choice")["now"] == "node-b", "selection was not published")
    checks.case(candidate.name + "/selector-and-nested-udp", selection)
    for name, target, body, status, message in [
        ("missing", "missing", {"name": "DIRECT"}, 404, "Resource not found"),
        ("not-selector", "node-a", {"name": "DIRECT"}, 400, "Must be a Selector"),
        ("not-member", "choice", {"name": "nested"}, 400, "Selector update error: proxy not exist"),
        ("bad-body", "choice", b'{"name":', 400, "Body invalid"),
    ]:
        checks.case(candidate.name + "/selector-error/" + name,
                   lambda target=target, body=body, status=status, message=message: require(expect_status(request(port, "PUT", named_path("proxies", target), body=body), status).json() == {"message": message}, "selector error shape differs"))
    checks.case(candidate.name + "/manual-group-delete-is-invalid", lambda: expect_status(request(port, "DELETE", "/proxies/choice"), 400))
    def mode():
        set_mode(port, "rule")
        data_path(candidate, origin, False)
        select_member(port, "GLOBAL", "nested")
        select_member(port, "choice", "node-a")
        before = proxy_a.count()
        set_mode(port, "global")
        data_path(candidate, origin, True)
        require(proxy_a.count() == before + 1, "global mode did not use the selected nested node")
        select_member(port, "choice", "node-b")
        before = proxy_b.count()
        data_path(candidate, origin, True)
        require(proxy_b.count() == before + 1, "live group selection did not change the actual outbound")
        select_member(port, "GLOBAL", "REJECT")
        data_path(candidate, origin, False)
        set_mode(port, "direct")
        data_path(candidate, origin, True)
        require(get(port, "/configs")["mode"] == "direct", "GET configs does not expose the actual mode")
        set_mode(port, "rule")
    checks.case(candidate.name + "/actual-rule-direct-global-forwarding", mode)
    def malformed_mode():
        before = get(port, "/configs")["mode"]
        expect_status(request(port, "PATCH", "/configs", body={"mode": "invalid"}), 400)
        require(get(port, "/configs")["mode"] == before, "invalid mode partially changed runtime")
    checks.case(candidate.name + "/invalid-mode-is-atomic", malformed_mode)
    def null_mode():
        before = get(port, "/configs")["mode"]
        expect_status(request(port, "PATCH", "/configs", body={"mode": None}), 204)
        require(get(port, "/configs")["mode"] == before, "null mode changed the live mode")
    checks.case(candidate.name + "/null-mode-is-noop", null_mode)
    if candidate.name == "rust":
        def unsupported_patch():
            before = get(port, "/configs")["mode"]
            expect_status(request(port, "PATCH", "/configs", body={"mode": "direct", "tun": {"enable": True}}), 501)
            require(get(port, "/configs")["mode"] == before, "unsupported mixed PATCH partially applied")
        policies.case("rust/unsupported-patch-is-atomic", unsupported_patch)
    for name, body in [("trailing", b'{"name":"DIRECT"} {}'),
                       ("unknown", b'{"name":"DIRECT","unknown":true}'),
                       ("duplicate", b'{"name":"node-a","name":"node-b"}')]:
        def strict_json(body=body):
            expect_status(request(port, "PUT", "/proxies/choice", body=body), 204 if candidate.name == "go" else 400)
        policies.case(candidate.name + "/json-decoding/" + name, strict_json)


def run_health(checks, candidate, origin, proxy_a, proxy_b):
    port = candidate.api
    def named_probe(mode):
        set_mode(port, mode)
        select_member(port, "GLOBAL", "REJECT")
        before, offset = proxy_a.count(), len(origin.records())
        response = expect_status(delay(port, "node-a", origin), 200).json()
        require(type(response.get("delay")) is int and response["delay"] > 0, "real HEAD delay missing")
        require(proxy_a.count() == before + 1, "named probe bypassed its specified proxy")
        require(origin.records()[offset:] == [("HEAD", "/ok")], "probe method/request count differs")
    for mode in ["rule", "direct", "global"]:
        checks.case(candidate.name + "/node-delay-bypasses-mode/" + mode, lambda mode=mode: named_probe(mode))
    def selected_group():
        select_member(port, "choice", "node-b")
        before = proxy_b.count()
        expect_status(delay(port, "nested", origin), 200)
        require(proxy_b.count() == before + 1, "group proxy delay did not use the selected nested leaf")
    checks.case(candidate.name + "/proxy-delay-through-nested-group", selected_group)
    def expected_status():
        offset = len(origin.records())
        expect_status(delay(port, "node-a", origin, path="/status/418", expected="204"), 200)
        value = get(port, "/proxies/node-a")
        assert_view(value, "node-a")
        url = f"http://127.0.0.1:{origin.port}/status/418"
        require(value["alive"] is True and value["history"][-1]["delay"] > 0,
                "unexpected HTTP status changed Go's global reachability state")
        require(value["extra"][url]["alive"] is False and value["extra"][url]["history"][-1]["delay"] == 0,
                "per-URL expected-status failure was not recorded")
        require(origin.records()[offset:] == [("HEAD", "/status/418")], "expected-status test retried")
    checks.case(candidate.name + "/expected-status-has-distinct-url-health", expected_status)
    def redirect():
        offset = len(origin.records())
        expect_status(delay(port, "node-a", origin, path="/redirect"), 200)
        require(origin.records()[offset:] == [("HEAD", "/redirect")], "delay test followed an HTTP redirect")
    checks.case(candidate.name + "/head-does-not-follow-redirects", redirect)
    checks.case(candidate.name + "/rejected-delay", lambda: expect_status(delay(port, "REJECT", origin), 503))
    def timeout():
        offset = len(origin.records())
        expect_error(delay(port, "node-a", origin, path="/slow", timeout=100), 504, "Timeout")
        value = get(port, "/proxies/node-a")
        require(value["alive"] is False and value["history"][-1]["delay"] == 0, "probe timeout did not record failed health")
        require(origin.records()[offset:] == [("HEAD", "/slow")], "timed out probe was retransmitted")
    checks.case(candidate.name + "/timeout-and-failed-history", timeout)
    def group_delay():
        result = expect_status(delay(port, "choice", origin, group=True, timeout=2000), 200).json()
        require(set(result) == {"node-a", "node-b", "DIRECT"}, "group delay did not return exactly successful direct members")
        require(all(type(value) is int and value > 0 for value in result.values()), "group returned fake delays")
    checks.case(candidate.name + "/group-delay-partial-success", group_delay)
    def unavailable_group():
        offset = len(origin.records())
        expect_error(delay(port, "unavailable", origin, group=True), 504, "get delay: all proxies timeout")
        require(origin.records()[offset:] == [], "failed group delay reached the origin")
    checks.case(candidate.name + "/group-delay-all-failed", unavailable_group)
    checks.case(candidate.name + "/group-delay-leaf-not-found", lambda: expect_error(delay(port, "node-a", origin, group=True), 404, "Resource not found"))
    for group in [False, True]:
        checks.case(f"{candidate.name}/delay-missing/{group}",
                    lambda group=group: expect_error(delay(port, "missing", origin, group=group), 404, "Resource not found"))
    for name, timeout_value in [("zero", 0), ("negative", -1)]:
        checks.case(candidate.name + "/delay-expired/" + name,
                   lambda timeout_value=timeout_value: expect_error(delay(port, "node-a", origin, timeout=timeout_value), 504, "Timeout"))
    checks.case(candidate.name + "/delay-invalid-timeout", lambda: expect_error(delay(port, "node-a", origin, timeout="bad"), 400, "Body invalid"))
    checks.case(candidate.name + "/delay-invalid-expected", lambda: expect_error(delay(port, "node-a", origin, expected="garbage"), 400, "Body invalid"))
    checks.case(candidate.name + "/group-delay-invalid-timeout", lambda: expect_error(delay(port, "choice", origin, timeout="bad", group=True), 400, "Body invalid"))
    def bounded_history():
        for _ in range(11):
            expect_status(delay(port, "node-a", origin), 200)
        value = get(port, "/proxies/node-a")
        assert_view(value, "node-a")
        require(len(value["history"]) == 10 and all("time" in record for record in value["history"]), "probe history did not retain ten timestamped records")
    checks.case(candidate.name + "/history-ten-entry-bound", bounded_history)


def run_persistence(checks, name, binary, base, root):
    directory = root / (name + "-persist")
    with ControllerCandidate(name, binary, base, directory) as candidate:
        select_member(candidate.api, "choice", "node-b")
        select_member(candidate.api, "GLOBAL", "nested")
    def restored():
        with ControllerCandidate(name, binary, base, directory) as candidate:
            require(get(candidate.api, "/proxies/choice")["now"] == "node-b", "default store-selected did not survive restart")
            require(get(candidate.api, "/proxies/GLOBAL")["now"] == "nested", "GLOBAL selection did not survive restart")
    checks.case(name + "/default-selection-persistence-restart", restored)
    disabled = dict(base, profile={"store-selected": False})
    def disabled_cache():
        with ControllerCandidate(name, binary, disabled, directory) as candidate:
            require(get(candidate.api, "/proxies/choice")["now"] == "node-a", "disabled persistence read an old selection")
            select_member(candidate.api, "choice", "DIRECT")
        with ControllerCandidate(name, binary, base, directory) as candidate:
            require(get(candidate.api, "/proxies/choice")["now"] == "node-b", "disabled persistence overwrote an old selection")
    checks.case(name + "/store-selected-false-neither-reads-nor-writes", disabled_cache)
    def stale_member():
        changed = json.loads(json.dumps(base))
        changed["proxy-groups"][0]["proxies"].remove("node-b")
        with ControllerCandidate(name, binary, changed, directory) as candidate:
            require(get(candidate.api, "/proxies/choice")["now"] == "node-a", "stale cached selection did not fall back to first member")
    checks.case(name + "/stale-selected-member-falls-back-to-first", stale_member)


def run_policies(policies, candidate):
    if candidate.name != "rust":
        return
    for method, path, body in [("POST", "/upgrade/ui", None)]:
        def unsupported(method=method, path=path, body=body):
            response = expect_status(request(candidate.api, method, path, body=body), 501)
            require(isinstance(response.json().get("message"), str), "unsupported operation lacks a fixed reason")
        policies.case("rust/known-unsupported" + path, unsupported)
    def rejected_reload():
        before = get(candidate.api, "/configs")
        response = expect_status(request(candidate.api, "PUT", "/configs",
                                         body={"payload": "rules: ["}), 400)
        require(isinstance(response.json().get("message"), str), "reload rejection lacks a fixed reason")
        require(get(candidate.api, "/configs") == before, "invalid reload changed the running config")
    policies.case("rust/invalid-reload-retains-config", rejected_reload)
    def connections_snapshot():
        response = expect_status(request(candidate.api, "GET", "/connections"), 200)
        snapshot = response.json()
        require(set(snapshot) == {"downloadTotal", "uploadTotal", "connections", "memory"},
                "connection snapshot differs from the Go schema")
        require(snapshot["connections"] is None or isinstance(snapshot["connections"], list),
                "connections must be null or an array")
    policies.case("rust/connections-http-snapshot", connections_snapshot)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-bin", "--go-binary", required=True, type=binary_path)
    parser.add_argument("--rust-bin", "--rust-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    args = parser.parse_args()
    if args.go_only == bool(args.rust_bin):
        parser.error("supply --rust-bin, or --go-only without a Rust binary")
    checks, policies = Checks(), Checks()
    binaries = {"go": args.go_bin}
    if args.rust_bin:
        binaries["rust"] = args.rust_bin
    emit("SCOPE", real_nodes=False, device_required=False, request_retries=0,
         health_targets="literal loopback HTTP HEAD only", cache="independent candidate formats")
    try:
        with tempfile.TemporaryDirectory(prefix="mihomo-controller-") as temporary, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as disabled, \
                HeadOrigin() as origin, ConnectProxy(origin.port) as proxy_a, ConnectProxy(origin.port) as proxy_b:
            disabled.bind(("127.0.0.1", 0))
            disabled_port = disabled.getsockname()[1]
            root = Path(temporary)
            for name, binary in binaries.items():
                base = configuration(free_port(), free_port(), proxy_a.port, proxy_b.port, disabled_port)
                with ControllerCandidate(name, binary, base, root / name) as candidate:
                    run_inventory(checks, candidate)
                    run_auth(checks, policies, candidate)
                    run_selection(checks, policies, candidate, origin, proxy_a, proxy_b)
                    run_health(checks, candidate, origin, proxy_a, proxy_b)
                    run_policies(policies, candidate)
                run_persistence(checks, name, binary, base, root)
                anonymous = dict(base, secret="", profile={"store-selected": False})
                def no_secret():
                    with ControllerCandidate(name, binary, anonymous, root / (name + "-anonymous")) as candidate:
                        expect_status(request(candidate.api, "GET", "/version", authorization=False), 200)
                checks.case(name + "/empty-secret-disables-auth", no_secret)
                if name == "rust":
                    def cli_version():
                        result = subprocess.run([str(binary), "-v"], env=fixture_environment(), capture_output=True, timeout=5, check=False)
                        require(result.returncode == 0 and b"Mihomo" in result.stdout and len(result.stdout) <= 4096, "Rust CLI version is missing or invalid")
                    policies.case("rust/real-cli-version", cli_version)
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="controller-fixture-or-candidate-lifecycle", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed,
         policy_passed=policies.passed, policy_failed=policies.failed, go_only=args.go_only)
    return int(bool(checks.failed or policies.failed))


if __name__ == "__main__":
    raise SystemExit(main())
