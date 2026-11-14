#!/usr/bin/env python3
"""One-shot native Go/Rust PUT /configs interoperability on synthetic loopback.

Eleven shared groups cover payload/path precedence, exact force semantics,
traditional TCP listener migration, same-port SOCKS to mixed reassignment, default-file identity,
controller retention, malformed YAML, ordinary HTTP keepalive across reload
and log-level updates. Rust-only
path/body/transaction/resource and drained-file filtering policies are counted
separately. Invalid/conflicting log destinations fail transactionally; Rust-only
capacity changes are verified by reload_capacity_interop.py; enabling TUN
requires restart on Linux and is invalid on other platforms. No device,
real subscription or external endpoint is used. Functional requests never retry;
only labelled marker plus authenticated health-nonce readiness probes repeat.
"""
from __future__ import annotations

import argparse
import base64
import copy
from contextlib import ExitStack
import http.client
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

from controller_interop import ControllerCandidate, TOKEN, read_head as read_origin_head, request
from go_loopback import GoLoopbackBridge
from http_interop import (read_head as read_http_message_head, read_n as read_http_body,
                          read_response as read_http_response)
from reload_signal_interop import (IO_TIMEOUT, MAX_CONFIG_BYTES, MAX_LOG_BYTES, MAX_READY_ATTEMPTS,
                                   READY_IO_TIMEOUT, READY_TIMEOUT, Origin,
                                   SignalCandidate, Suite, Tunnel, WorkflowFailure,
                                   configuration as base_configuration,
                                   connect_socks)
from tcp_interop import EchoEndpoint, binary_path, emit, free_port, http_head, remaining, require

COMMON_GROUPS = 11
LOG_LEVEL_CYCLE = ("info", "silent", "debug", "warning", "error", "info")
REPLACEMENT_SECRET = "synthetic-http-reload-replacement-secret"
OLD_ORIGIN = "https://old.synthetic.test"
NEW_ORIGIN = "https://new.synthetic.test"
STAGE_NAMES = ("initial", "payload", "absent", "False", "1", "moved", "swapped",
               "alternate", "controller", "busy", "policy")
VIEW_KEYS = ("mixed-port", "port", "socks-port", "allow-lan", "bind-address", "mode")


def configuration(mixed, api, health, disabled, stage):
    require(stage in STAGE_NAMES, "unknown HTTP reload fixture stage")
    config = base_configuration(mixed, api, health, disabled, "initial")
    config.update({"port": 0, "socks-port": 0,
                   "authentication": [f"http-user-{stage}:http-{stage}-synthetic-password"],
                   "external-controller-cors": {"allow-origins": [OLD_ORIGIN], "allow-private-network": True},
                   "proxy-groups": [{"name": f"http-{stage}", "type": "select", "proxies": ["DIRECT", "REJECT"]}]})
    return config


def credentials(config):
    return tuple(config["authentication"][0].split(":", 1))


def redact(text):
    secrets = [TOKEN, REPLACEMENT_SECRET] + [value for stage in STAGE_NAMES
            for value in (f"http-user-{stage}", f"http-{stage}-synthetic-password")]
    for secret in sorted(secrets, key=len, reverse=True):
        text = text.replace(secret, "[synthetic-credential]")
    return text


def put(candidate, *, payload=None, path=None, force=None, expected=204):
    candidate.assert_alive()
    body = {}
    if payload is not None:
        body["payload"] = json.dumps(payload) if isinstance(payload, dict) else payload
    if path is not None:
        body["path"] = path
    route = "/configs" + ("?" + urlencode({"force": force}) if force is not None else "")
    response = request(candidate.api, "PUT", route, body=body)
    require(response.status == expected, f"PUT status {response.status}, expected {expected}")
    if expected == 204:
        require(response.body == b"", "successful PUT returned a body")
    return response


def view(candidate):
    response = request(candidate.api, "GET", "/configs")
    require(response.status == 200, "effective config unavailable")
    return response.json()


def assert_view(actual, expected):
    for key in VIEW_KEYS:
        require(actual.get(key) == expected[key], f"effective {key} differs")


def assert_transaction_failure(response, actual, current):
    require(response.status == 503, "occupied-port transaction did not fail with 503")
    assert_view(actual, current)


def level_configuration(current, level, ordinal):
    require(level in LOG_LEVEL_CYCLE, "unknown fixture logging level")
    config = copy.deepcopy(current)
    config["log-level"] = level
    if "log" in config:
        config["log"]["log-level"] = level
    config["proxy-groups"][0]["name"] = f"http-log-cycle-{ordinal}-{level}"
    return config


def expected_file_events(level):
    if level == "debug":
        return ["debug:direct", "debug:rule", "info:selection"]
    return ["info:selection"] if level == "info" else []


def record_file_triggers(candidate, config):
    # Existing mode PATCH support supplies audited DEBUG events. This does not
    # add or test PATCH support for log-level. Each action is issued once and
    # its HTTP ACK follows the synchronous tracing call at that source boundary.
    for mode in ("direct", "rule"):
        response = request(candidate.api, "PATCH", "/configs", body={"mode": mode})
        require(response.status == 204, "file-log DEBUG trigger was rejected")
    group = config["proxy-groups"][0]["name"]
    response = request(candidate.api, "PUT", "/proxies/" + group, body={"name": "DIRECT"})
    require(response.status == 204, "file-log INFO trigger was rejected")
    candidate.file_filter_expected.extend(expected_file_events(config.get("log-level", "info")))


def reload_log_levels(candidate, current, origin):
    for ordinal, level in enumerate(LOG_LEVEL_CYCLE):
        updated = level_configuration(current, level, ordinal)
        put(candidate, payload=updated)
        ready(candidate, updated)
        require(view(candidate).get("log-level") == level, "effective logging level differs after PUT")
        functional(origin, candidate, updated, f"log-level-{ordinal}-{level}")
        if candidate.name == "rust":
            record_file_triggers(candidate, updated)
        current = updated
    return current


def assert_file_filter_text(text, expected):
    events = []
    for line in text.splitlines():
        if "controller routing mode updated" in line:
            require(" DEBUG " in line, "routing-mode file event has the wrong severity")
            mode = re.search(r'\bmode=(?:"(direct|rule)"|(direct|rule))(?=\s|$)', line)
            require(mode is not None, "routing-mode file event lost its synthetic mode")
            events.append("debug:" + (mode.group(1) or mode.group(2)))
        elif "controller proxy selection accepted" in line:
            require(" INFO " in line, "selection file event has the wrong severity")
            events.append("info:selection")
    require(events == expected, "drained file DEBUG/INFO event sequence differs from committed level filters")


def assert_file_filter(candidate):
    require(candidate.process.poll() == 0, "file filter must be checked after successful process/worker drain")
    with (candidate.directory / "mihomo.log").open("rb") as source:
        data = source.read(MAX_LOG_BYTES + 1)
    require(len(data) <= MAX_LOG_BYTES, "file filtering fixture exceeded its log byte budget")
    assert_file_filter_text(data.decode("utf-8", errors="strict"), candidate.file_filter_expected)
    emit("OBSERVATION", engine="rust", case="drained-file-filter-coverage",
         verified_events=["DEBUG routing mode", "INFO selector acknowledgement"],
         warning_error_event_generation=False, completion="process exit drains tracing WorkerGuard",
         counted_as_strict_pass=False)


def write_alternate(path, config):
    data = json.dumps(config).encode()
    require(len(data) <= MAX_CONFIG_BYTES, "alternate fixture exceeds its bound")
    with path.open("xb") as output:
        output.write(data)


def probe_readiness(candidate, config, attempt):
    marker = config["proxy-groups"][0]["name"]
    nonce = f"readiness:{marker}:{attempt}".encode("ascii")
    try:
        stream, reply = connect_socks(candidate.tunnel_port, credentials(config), candidate.health_port,
                                      nonce, timeout=READY_IO_TIMEOUT)
        with stream:
            stream.shutdown(socket.SHUT_WR)
            return reply["accepted"] and remaining(stream) == b"echo:" + nonce
    except (AssertionError, OSError):
        return False


def ready(candidate, config):
    marker = config["proxy-groups"][0]["name"]
    deadline, probes = time.monotonic() + READY_TIMEOUT, 0
    for attempt in range(MAX_READY_ATTEMPTS):
        candidate.assert_alive()
        if time.monotonic() >= deadline:
            break
        try:
            response = request(candidate.api, "GET", "/proxies")
            if response.status == 200 and marker in response.json().get("proxies", {}):
                probes += 1
                if probe_readiness(candidate, config, attempt):
                    emit("READINESS", stage=marker, health_probes=probes, counted_as_strict_pass=False,
                         functional_origin_used=False)
                    return
        except (AssertionError, OSError, http.client.HTTPException):
            pass
        time.sleep(.02)
    raise AssertionError("new-auth HTTP reload health nonce readiness exceeded its bound")


class HttpCandidate(SignalCandidate):
    def assert_alive(self):
        require(self.process.poll() is None and self.process.pid == self.pid,
                "HTTP reload candidate exited or changed PID")

    def __exit__(self, *error):
        try:
            ControllerCandidate.__exit__(self, *error)
        finally:
            logs = self.logs()
            require(redact(logs) == logs, "candidate logs disclosed synthetic credentials")


def direct(origin, candidate, config, *, protocol="socks", tunnel_port=None):
    require(origin.port != candidate.health_port, "functional origin aliases readiness")
    port = candidate.tunnel_port if tunnel_port is None else tunnel_port
    if protocol == "socks":
        stream, reply = connect_socks(port, credentials(config), origin.port)
    else:
        require(protocol == "http", "unknown functional protocol")
        stream = socket.create_connection(("127.0.0.1", port), timeout=IO_TIMEOUT)
        try:
            auth = base64.b64encode(":".join(credentials(config)).encode()).decode()
            stream.sendall((f"CONNECT 127.0.0.1:{origin.port} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{origin.port}\r\nProxy-Authorization: Basic {auth}\r\n\r\n").encode())
            status, _ = http_head(stream)
            reply = {"accepted": status == 200}
        except BaseException:
            stream.close()
            raise
    upstream = None
    try:
        require(reply["accepted"], "fresh DIRECT listener request was rejected")
        upstream, peer = origin.listener.accept()
        require(peer[0] == "127.0.0.1", "functional peer is not loopback")
        upstream.settimeout(IO_TIMEOUT)
        return Tunnel(stream, upstream)
    except BaseException:
        stream.close()
        if upstream is not None:
            upstream.close()
        raise


def functional(origin, candidate, config, label, **kwargs):
    with direct(origin, candidate, config, **kwargs) as tunnel:
        tunnel.transfer(f"functional:{label}".encode())
        tunnel.half_close()


def rejected(origin, candidate, config, label):
    stream, _ = connect_socks(candidate.tunnel_port, credentials(config), origin.port,
                              f"functional:{label}".encode())
    with stream:
        require(remaining(stream, allow_reset=True) == b"", "REJECT returned application bytes")
    readable, _, _ = select.select([origin.listener], [], [], .1)
    if readable:
        leaked, _ = origin.listener.accept()
        leaked.close()
        raise AssertionError("REJECT admitted a functional origin connection")


def inactive(port):
    try:
        stream = socket.create_connection(("127.0.0.1", port), timeout=READY_IO_TIMEOUT)
    except ConnectionRefusedError:
        return
    with stream:
        raise AssertionError("disabled listener still accepts TCP")


def keepalive_configuration(current, stage, route):
    require(stage in ("payload", "policy") and route in ("DIRECT", "REJECT"),
            "unknown ordinary HTTP reload fixture stage")
    updated = copy.deepcopy(current)
    updated["authentication"] = [f"http-user-{stage}:http-{stage}-synthetic-password"]
    updated["proxy-groups"][0]["name"] = "http-keepalive-" + stage
    updated["rules"][-1] = "MATCH," + route
    return updated


def ordinary_request(stream, origin, path, config=None, *, keep_alive=False):
    require(path in ("/slow-before-reload", "/after-reload", "/fresh-auth",
                     "/before-failed-reload", "/after-failed-reload"),
            "unknown ordinary HTTP fixture path")
    auth = ""
    if config is not None:
        token = base64.b64encode(":".join(credentials(config)).encode()).decode("ascii")
        auth = f"Proxy-Authorization: Basic {token}\r\n"
    persistence = "Proxy-Connection: keep-alive\r\n" if keep_alive else ""
    # No client half-close: Hyper treats ordinary HTTP EOF as cancellation.
    stream.sendall((f"GET http://127.0.0.1:{origin.port}{path} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin.port}\r\n{auth}{persistence}\r\n").encode())


def fixed_http_head(reader):
    parsed = read_http_message_head(reader)
    require(parsed is not None, "ordinary HTTP response omitted its head")
    start, headers = parsed
    fields = start.split(b" ", 2)
    require(len(fields) >= 2 and fields[0] in (b"HTTP/1.0", b"HTTP/1.1")
            and fields[1] == b"200", "ordinary origin response was not 200")
    length = headers.get("content-length", "")
    require(length.isascii() and length.isdecimal() and int(length) <= 4096
            and "transfer-encoding" not in headers,
            "ordinary response must have one bounded Content-Length")
    return headers, int(length)


def ordinary_origin(origin, path):
    upstream, peer = origin.listener.accept()
    try:
        require(peer[0] == "127.0.0.1", "ordinary HTTP origin escaped loopback")
        upstream.settimeout(IO_TIMEOUT)
        head = read_origin_head(upstream)
        require(head.split(b"\r\n", 1)[0] == f"GET {path} HTTP/1.1".encode(),
                "ordinary HTTP origin request path or method differs")
        require(b"proxy-authorization:" not in head.lower(),
                "ordinary HTTP forwarded proxy credentials")
        return upstream
    except BaseException:
        upstream.close()
        raise


def origin_response_head(upstream, body):
    require(len(body) <= 4096, "ordinary origin body exceeds its bound")
    # Go's HTTP Transport can pool a prior upstream. Explicit close plus the
    # actual socket close below forces its next request through a fresh dial.
    upstream.sendall((f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                      "Connection: close\r\n\r\n").encode())


def ordinary_error(reader, status):
    response = read_http_response(reader)
    require(response is not None and response["status"] == status,
            "ordinary HTTP error status differs")
    require(len(response["body"]) <= 4096, "ordinary HTTP error body exceeds its bound")
    require(reader.read(1) == b"", "ordinary HTTP error did not close the client")
    return len(response["body"])


def no_ordinary_origin(origin):
    readable, _, _ = select.select([origin.listener], [], [], .1)
    if readable:
        leaked, _ = origin.listener.accept()
        leaked.close()
        raise AssertionError("rejected ordinary request reached its origin")


def ordinary_reload_rules(candidate, current, origin):
    require(current["mode"] == "rule" and current["rules"][-1] == "MATCH,DIRECT",
            "slow-body fixture must begin with DIRECT routing")
    updated = keepalive_configuration(current, "payload", "REJECT")
    body = b"old-response-prefix\x00old-response-tail\xff"
    prefix = body[:7]
    with ExitStack() as owners:
        client = owners.enter_context(socket.create_connection(
            ("127.0.0.1", candidate.tunnel_port), timeout=IO_TIMEOUT))
        client.settimeout(IO_TIMEOUT)
        reader = owners.enter_context(client.makefile("rb"))
        ordinary_request(client, origin, "/slow-before-reload", current, keep_alive=True)
        upstream = owners.enter_context(ordinary_origin(origin, "/slow-before-reload"))
        origin_response_head(upstream, body)
        upstream.sendall(prefix)
        headers, length = fixed_http_head(reader)
        require(length == len(body) and read_http_body(reader, len(prefix)) == prefix,
                "slow old response prefix differs")
        require(headers.get("proxy-connection", "").lower() == "keep-alive",
                "old response did not retain the client connection")
        put(candidate, payload=updated)
        ready(candidate, updated)
        assert_view(view(candidate), updated)
        upstream.sendall(body[len(prefix):])
        upstream.shutdown(socket.SHUT_WR)
        upstream.close()
        require(read_http_body(reader, length - len(prefix)) == body[len(prefix):],
                "reload interrupted or corrupted the old response body")
        # This is the same trusted client socket, with no second credentials.
        ordinary_request(client, origin, "/after-reload")
        trusted_error_bytes = ordinary_error(reader, 502)
        no_ordinary_origin(origin)
    errors = []
    for config, status in ((current, 403), (updated, 502)):
        with socket.create_connection(("127.0.0.1", candidate.tunnel_port), timeout=IO_TIMEOUT) as fresh:
            fresh.settimeout(IO_TIMEOUT)
            with fresh.makefile("rb") as reader:
                ordinary_request(fresh, origin, "/fresh-auth", config)
                errors.append(ordinary_error(reader, status))
        no_ordinary_origin(origin)
    emit("KEEPALIVE_EVIDENCE", engine=candidate.name, case="slow-body-then-new-rules-and-auth",
         old_body_bytes=len(body), same_client_trusted_status=502, fresh_statuses=[403, 502],
         bounded_error_body_bytes=[trusted_error_bytes, *errors], origin_connections=1,
         old_upstream_explicitly_closed=True, functional_request_retries=0)
    return updated


def ordinary_failed_reload(candidate, current, origin):
    valid = keepalive_configuration(current, "policy", "DIRECT")
    put(candidate, payload=valid)
    ready(candidate, valid)
    with ExitStack() as owners:
        client = owners.enter_context(socket.create_connection(
            ("127.0.0.1", candidate.tunnel_port), timeout=IO_TIMEOUT))
        client.settimeout(IO_TIMEOUT)
        reader = owners.enter_context(client.makefile("rb"))
        for index, path in enumerate(("/before-failed-reload", "/after-failed-reload")):
            if index:
                put(candidate, payload="rules: [\n", expected=400)
                ready(candidate, valid)
                assert_view(view(candidate), valid)
            ordinary_request(client, origin, path, valid if index == 0 else None, keep_alive=index == 0)
            with ordinary_origin(origin, path) as upstream:
                body = f"last-good-response-{index}".encode()
                origin_response_head(upstream, body)
                upstream.sendall(body)
                upstream.shutdown(socket.SHUT_WR)
            headers, length = fixed_http_head(reader)
            require(length == len(body) and read_http_body(reader, length) == body,
                    "failed reload changed the last-good ordinary HTTP route or body")
            if index == 0:
                require(headers.get("proxy-connection", "").lower() == "keep-alive",
                        "ordinary first response did not keep the client socket")
        require(reader.read(1) == b"", "final ordinary HTTP response did not close")
    emit("KEEPALIVE_EVIDENCE", engine=candidate.name, case="failed-reload-keeps-last-good",
         origin_connections=2, same_client_socket=True, old_upstream_explicitly_closed=True,
         failed_reload_status=400, functional_request_retries=0)
    return valid


def same_port_configuration(moved, identity):
    # Go recreates SOCKS before mixed. This direction first closes the source
    # listener; mixed -> SOCKS instead hits Go's existing bind-order defect.
    config = copy.deepcopy(moved)
    config.update({"mixed-port": moved["socks-port"], "port": 0, "socks-port": 0,
                   "authentication": copy.deepcopy(identity["authentication"]),
                   "proxy-groups": copy.deepcopy(identity["proxy-groups"])})
    return config


def fixed_resource_changes():
    # The config parser rejects enabled TUN on non-Linux before reload policy.
    tun_status = 409 if sys.platform == "linux" else 400
    return [({"tun": {"enable": True, "device": "syn-reload-tun", "auto-route": False}}, tun_status)]


def invalid_log_candidates(current):
    candidates = []
    for label, path in [("config", "config.yaml"), ("selection", "selected-cache"),
                        ("provider-family", "provider-family.log"),
                        ("fifo", "invalid-log-fifo"), ("directory", "invalid-log-directory")]:
        config = copy.deepcopy(current)
        config["log"] = {"log-file": path, "log-level": "debug"}
        config["log-level"] = "debug"
        if label == "provider-family":
            config["rule-providers"] = {"invalid-log-provider": {
                "type": "file", "format": "text", "behavior": "domain",
                "path": "provider-family.log.9999.gz"}}
        candidates.append((label, config))
    return candidates


def rust_policies(suite, candidate, current, origin, stack, config_for):
    def safe_paths():
        outside = candidate.directory.parent / "outside.yaml"
        write_alternate(outside, current)
        linked = candidate.directory / "linked.yaml"
        linked.symlink_to(outside)
        fifo = candidate.directory / "input.fifo"
        os.mkfifo(fifo, 0o600)
        oversized = candidate.directory / "large.yaml"
        with oversized.open("xb") as output:
            output.write(b"#" + b"x" * (4 * 1024 * 1024))
        for path in ["relative.yaml", str(outside), str(linked), str(fifo), str(oversized),
                     str(candidate.directory / ".." / "outside.yaml")]:
            put(candidate, path=path, expected=400)
        assert_view(view(candidate), current)
        functional(origin, candidate, current, "invalid-paths-retain-current")
    suite.policy.case("rust/secure-bounded-regular-file-paths", safe_paths)

    def body_limit():
        response = request(candidate.api, "PUT", "/configs", body=b" " * (MAX_CONFIG_BYTES + 1),
                           headers={"Content-Type": "application/json"})
        require(response.status == 413, "oversized HTTP reload body was not rejected with 413")
        assert_view(view(candidate), current)
        functional(origin, candidate, current, "body-limit-retains-current")
    suite.policy.case("rust/64-kib-http-body-cap", body_limit)

    def occupied():
        reservation = stack.enter_context(socket.socket())
        reservation.bind(("127.0.0.1", 0))
        reservation.listen(1)
        attempted = config_for("busy")
        attempted.update({"mixed-port": reservation.getsockname()[1], "socks-port": 0, "port": 0})
        response = put(candidate, payload=attempted, force="true", expected=503)
        assert_transaction_failure(response, view(candidate), current)
        functional(origin, candidate, current, "occupied-port-retains-old-listener")
    suite.policy.case("rust/occupied-listener-transaction-rollback", occupied)

    def fixed_resources():
        old_level = view(candidate).get("log-level")
        for change, expected in fixed_resource_changes():
            attempted = copy.deepcopy(current)
            attempted.update(change)
            put(candidate, payload=attempted, force="true", expected=expected)
            require(view(candidate).get("log-level") == old_level,
                    "rejected fixed-resource reload changed the logging level")
        assert_view(view(candidate), current)
        functional(origin, candidate, current, "fixed-resources-retain-current")
    suite.policy.case("rust/fixed-resources-require-restart-or-platform-tun-rejection", fixed_resources)

    def invalid_logs():
        os.mkfifo(candidate.directory / "invalid-log-fifo", 0o600)
        (candidate.directory / "invalid-log-directory").mkdir()
        provider = candidate.directory / "provider-family.log.9999.gz"
        provider.write_bytes(b"synthetic-source.test\n")
        original = (candidate.directory / "config.yaml").read_bytes()
        old_level = view(candidate).get("log-level")
        for label, attempted in invalid_log_candidates(current):
            put(candidate, payload=attempted, force="true", expected=503)
            require(view(candidate).get("log-level") == old_level,
                    "invalid log destination applied its requested debug level")
            record_file_triggers(candidate, current)
            functional(origin, candidate, current, "invalid-log-" + label + "-retains-current")
        require((candidate.directory / "config.yaml").read_bytes() == original, "invalid log path modified configuration")
        require(provider.read_bytes() == b"synthetic-source.test\n", "log family modified provider source")
    suite.policy.case("rust/invalid-log-config-selection-provider-family-fifo-directory-503-retains-filter", invalid_logs)


def run_engine(suite, engine, binary, directory):
    candidate = None
    try:
        with ExitStack() as stack:
            health = stack.enter_context(EchoEndpoint())
            origin = stack.enter_context(Origin())
            disabled = stack.enter_context(socket.socket())
            disabled.bind(("127.0.0.1", 0))
            mixed, api = free_port(), free_port()
            disabled_port = disabled.getsockname()[1]

            def config_for(stage):
                return configuration(mixed, api, health.port, disabled_port, stage)

            initial = config_for("initial")
            candidate = stack.enter_context(HttpCandidate(engine, binary, initial, directory, health.port, disabled_port))
            candidate.file_filter_expected = []
            candidate.tunnel_port = stack.enter_context(GoLoopbackBridge(mixed)).port
            default_bytes = (directory / "config.yaml").read_bytes()
            ready(candidate, initial)

            def payload_precedence():
                config = config_for("payload")
                config["rules"][-1] = "MATCH,REJECT"
                put(candidate, payload=config, path="../invalid-relative.yaml")
                ready(candidate, config)
                require((directory / "config.yaml").read_bytes() == default_bytes, "payload rewrote default configuration")
                assert_view(view(candidate), config)
                rejected(origin, candidate, config, "payload-precedence-reject")
            suite.common(engine, "payload-precedence-without-writing-default", payload_precedence)

            def force_variants():
                for force, stage in [(None, "absent"), ("False", "False"), ("1", "1")]:
                    config = config_for(stage)
                    config.update({"mixed-port": free_port(), "port": free_port(), "socks-port": free_port(),
                                   "allow-lan": True, "bind-address": "127.0.0.2"})
                    config["mode"] = "direct" if force == "1" else "rule"
                    config["rules"][-1] = "MATCH,REJECT"
                    put(candidate, payload=config, force=force)
                    ready(candidate, config)
                    effective = dict(config)
                    effective.update({key: initial[key] for key in VIEW_KEYS if key != "mode"})
                    assert_view(view(candidate), effective)
                    if config["mode"] == "direct":
                        functional(origin, candidate, config, "nontrue-force-direct-mode")
                    else:
                        rejected(origin, candidate, config, f"nontrue-force-{stage}-reject")
            suite.common(engine, "nontrue-force-preserves-bindings-applies-auth-rules-mode", force_variants)

            moved = config_for("moved")
            moved.update({"mixed-port": free_port(), "port": free_port(), "socks-port": free_port()})

            def migration():
                prior = config_for("1")
                old = stack.enter_context(direct(origin, candidate, prior))
                old.transfer(b"functional:before-force-listener-move")
                put(candidate, payload=moved, force="true")
                candidate.tunnel_port = stack.enter_context(GoLoopbackBridge(moved["mixed-port"])).port
                ready(candidate, moved)
                assert_view(view(candidate), moved)
                inactive(mixed)
                for key, protocol in [("mixed-port", "socks"), ("socks-port", "socks"), ("port", "http")]:
                    bridge = stack.enter_context(GoLoopbackBridge(moved[key]))
                    functional(origin, candidate, moved, "force-move-" + key, protocol=protocol, tunnel_port=bridge.port)
                old.transfer(b"functional:old-tunnel-after-force-move")
                old.half_close()
            suite.common(engine, "force-true-migrates-three-listeners-preserves-tunnel-half-close", migration)

            swapped = same_port_configuration(moved, config_for("swapped"))

            def same_port():
                old_bridge = stack.enter_context(GoLoopbackBridge(moved["socks-port"]))
                old = stack.enter_context(direct(origin, candidate, moved, tunnel_port=old_bridge.port))
                old.transfer(b"functional:before-same-port-conversion")
                put(candidate, payload=swapped, force="true")
                candidate.tunnel_port = stack.enter_context(GoLoopbackBridge(swapped["mixed-port"])).port
                ready(candidate, swapped)
                assert_view(view(candidate), swapped)
                functional(origin, candidate, swapped, "fresh-socks-after-socks-to-mixed")
                functional(origin, candidate, swapped, "fresh-http-after-socks-to-mixed", protocol="http")
                inactive(moved["port"])
                inactive(moved["mixed-port"])
                try:
                    old.transfer(b"functional:old-tunnel-after-same-port-conversion")
                    old.half_close()
                except (AssertionError, OSError) as error:
                    emit("OBSERVATION", engine=engine, case="same-port-existing-tunnel",
                         result="closed-or-reset", error=redact(str(error)), counted_as_strict_pass=False)
                    require(engine == "go", "Rust same-port conversion interrupted an existing tunnel")
                else:
                    emit("OBSERVATION", engine=engine, case="same-port-existing-tunnel",
                         result="preserved-with-half-close", counted_as_strict_pass=False)
            suite.common(engine, "same-port-socks-to-mixed-fresh-http-socks-and-old-flow-observation", same_port)

            alternate = copy.deepcopy(swapped)
            alternate.update({"authentication": config_for("alternate")["authentication"],
                              "proxy-groups": config_for("alternate")["proxy-groups"]})
            alternate["rules"][-1] = "MATCH,REJECT"

            def alternate_path():
                path = directory / "alternate.yaml"
                write_alternate(path, alternate)
                put(candidate, path=str(path))
                ready(candidate, alternate)
                assert_view(view(candidate), alternate)
                rejected(origin, candidate, alternate, "absolute-alternate-path")
                require((directory / "config.yaml").read_bytes() == default_bytes, "path reload rewrote default file")
            suite.common(engine, "absolute-alternate-file-is-one-shot", alternate_path)

            current = copy.deepcopy(initial)
            current.update({key: swapped[key] for key in VIEW_KEYS if key != "mode"})

            def default_path():
                put(candidate)
                ready(candidate, current)
                assert_view(view(candidate), current)
                functional(origin, candidate, current, "empty-object-reads-original-default")
            suite.common(engine, "empty-object-rereads-original-default-with-current-listeners", default_path)

            controller = copy.deepcopy(current)
            controller.update({"authentication": config_for("controller")["authentication"],
                               "proxy-groups": config_for("controller")["proxy-groups"]})

            def old_hub():
                before = request(api, "GET", "/configs", headers={"Origin": OLD_ORIGIN})
                require(before.headers.get("access-control-allow-origin") == OLD_ORIGIN, "initial CORS policy unavailable")
                proposed_api = free_port()
                submitted = copy.deepcopy(controller)
                submitted.update({"external-controller": f"127.0.0.1:{proposed_api}", "secret": REPLACEMENT_SECRET,
                                  "external-controller-cors": {"allow-origins": [NEW_ORIGIN], "allow-private-network": False}})
                put(candidate, payload=submitted, force="true")
                ready(candidate, controller)
                after = request(api, "GET", "/configs", headers={"Origin": OLD_ORIGIN})
                require(after.status == 200 and after.headers.get("access-control-allow-origin") == OLD_ORIGIN,
                        "reload changed the original hub or CORS")
                denied = request(api, "GET", "/configs", headers={"Authorization": "Bearer " + REPLACEMENT_SECRET})
                require(denied.status == 401, "reload changed controller authentication")
                inactive(proposed_api)
                functional(origin, candidate, controller, "original-controller-survives-submitted-hub-policy")
            suite.common(engine, "submitted-controller-secret-cors-keep-old-hub", old_hub)

            def malformed():
                put(candidate, payload="rules: [\n", expected=400)
                ready(candidate, controller)
                assert_view(view(candidate), controller)
                functional(origin, candidate, controller, "bad-yaml-keeps-last-valid-config")
                require((directory / "config.yaml").read_bytes() == default_bytes, "reload mutated the default file")
            suite.common(engine, "malformed-yaml-400-keeps-last-valid-configuration", malformed)

            controller = suite.common(engine, "ordinary-keepalive-slow-body-then-new-rules-and-new-session-auth",
                                      lambda: ordinary_reload_rules(candidate, controller, origin))
            controller = suite.common(engine, "ordinary-keepalive-failed-reload-retains-last-good-route",
                                      lambda: ordinary_failed_reload(candidate, controller, origin))

            controller = suite.common(engine, "put-log-level-info-silent-debug-warning-error-info-with-functional-data",
                                      lambda: reload_log_levels(candidate, controller, origin))
            if engine == "rust":
                rust_policies(suite, candidate, controller, origin, stack, config_for)
        if engine == "rust":
            suite.policy.case("rust/drained-file-debug-info-filtering-and-rejected-path-rotation-retention",
                              lambda: assert_file_filter(candidate))
    except WorkflowFailure:
        if candidate is not None:
            emit("DIAGNOSTIC", engine=engine, log_tail=redact(candidate.logs())[-4096:])
    except (AssertionError, OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError, RuntimeError) as error:
        suite.strict.failed += 1
        emit("FAIL", case=engine + "/fixture-or-candidate-lifecycle", error=redact(str(error)))
        if candidate is not None:
            emit("DIAGNOSTIC", engine=engine, log_tail=redact(candidate.logs())[-4096:])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", "--rust-bin", required=True, type=binary_path)
    parser.add_argument("--go-binary", "--go-bin", required=True, type=binary_path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    suite = Suite()
    emit("SCOPE", endpoints="synthetic loopback only", functional_request_retries=0,
         readiness_probes="repeatable API marker plus authenticated dedicated health nonce",
         readiness_counted_as_strict=False, full_go_reload_equivalence=False,
         rust_policies="secure paths; 64KiB body; occupied-port/invalid-log-path 503; drained file DEBUG/INFO filtering",
         rust_enabled_tun_status=409 if sys.platform == "linux" else 400,
         unsupported_reload_resources=["TUN"],
         log_level_cycle=list(LOG_LEVEL_CYCLE), go_file_filter_claim=False,
         go_204_alone_is_listener_activation=False, same_port_direction="SOCKS to mixed",
         mixed_to_socks_go_equivalence=False, same_port_old_go_flow_reset="separate observation",
         ordinary_keepalive_upstream_policy="Content-Length and Connection:close; old upstream socket actually closed",
         go_every_request_reroutes_with_pooled_upstream=False,
         ordinary_keepalive_user_metadata_equivalence=False)
    with tempfile.TemporaryDirectory(prefix="mihomo-http-reload-interop-") as temporary:
        for engine, binary in [("go", args.go_binary), ("rust", args.rust_binary)]:
            run_engine(suite, engine, binary, Path(temporary) / engine)
    common = set(suite.results.get("go", {})) & set(suite.results.get("rust", {}))
    paired = sum(all(suite.results[engine][name] for engine in ("go", "rust")) for name in common)
    if paired != COMMON_GROUPS:
        suite.strict.failed += 1
        emit("FAIL", case="http-common-group-completeness", expected=COMMON_GROUPS, passed=paired)
    summary = {"planned_common_groups": COMMON_GROUPS, "common_strict_groups": paired,
               "strict_passed": suite.strict.passed, "strict_failed": suite.strict.failed,
               "policy_passed": suite.policy.passed, "policy_failed": suite.policy.failed,
               "results": suite.results, "functional_request_retries": 0,
               "full_go_reload_equivalence": False}
    emit("SUMMARY", **summary)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return int(bool(suite.strict.failed or suite.policy.failed))


if __name__ == "__main__":
    sys.exit(main())
