#!/usr/bin/env python3
"""Synthetic loopback SIGHUP acceptance against prebuilt Go and Rust binaries.

Four common groups cover authentication/rules, existing TCP tunnels, a second
SIGHUP, half-close and malformed YAML rejection. This is not a full Go HTTP PUT
reload compatibility claim. Rust's fixed-listener RequiresRestart behavior is
one separate policy check; Go can force-recreate listeners and is not compared
against that policy. No real subscription, node, config or external endpoint is
used. Functional requests are each sent once and never retried. Only explicitly
labelled readiness probes may repeat, using their own loopback health origin,
new credentials and an exact nonce. API group visibility alone is insufficient:
Go publishes hub routes before executor completion and can still be OnSuspend.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import http.client
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

from controller_interop import ControllerCandidate, TOKEN, request
from go_loopback import GoLoopbackBridge
from tcp_interop import (Checks, EchoEndpoint, binary_path, emit, exact,
                         free_port, remaining, require, socks_address,
                         socks5_reply)

MAX_CONFIG_BYTES = 64 * 1024
MAX_LOG_BYTES = 1024 * 1024
MAX_PAYLOAD = 4096
MAX_READY_ATTEMPTS = 128
READY_TIMEOUT = 15.0
READY_IO_TIMEOUT = 0.5
IO_TIMEOUT = 4.0
COMMON_GROUPS = 4
STAGES = {
    "initial": ("initial-reload-group", ("hup-initial", "initial-synthetic-password"), "DIRECT"),
    "blocked": ("blocked-reload-group", ("hup-blocked", "blocked-synthetic-password"), "REJECT"),
    "restored": ("restored-reload-group", ("hup-restored", "restored-synthetic-password"), "DIRECT"),
}


def redact(text):
    for secret in [TOKEN] + [value for _, credentials, _ in STAGES.values() for value in credentials]:
        text = text.replace(secret, "[synthetic-credential]")
    return text


def configuration(mixed, api, health, disabled, stage):
    require(stage in STAGES, "unknown synthetic reload stage")
    ports = (mixed, api, health, disabled)
    require(all(type(port) is int and 1 <= port <= 65535 for port in ports)
            and len(set(ports)) == len(ports), "fixture ports must be distinct TCP endpoints")
    marker, credentials, route = STAGES[stage]
    return {
        "mixed-port": mixed, "external-controller": f"127.0.0.1:{api}", "secret": TOKEN,
        "allow-lan": False, "bind-address": "127.0.0.1", "mode": "rule", "log-level": "info",
        "dns": {"enable": False}, "geo-auto-update": False,
        "geox-url": {key: f"http://127.0.0.1:{disabled}/unused-{key}"
                     for key in ("geo-ip", "geo-site", "mmdb", "asn")},
        "profile": {"store-selected": False, "store-fake-ip": False},
        "authentication": [":".join(credentials)],
        "proxy-groups": [{"name": marker, "type": "select", "proxies": ["DIRECT", "REJECT"]}],
        "rules": [f"DST-PORT,{health},DIRECT", f"MATCH,{route}"],
    }


def write_config(directory, data):
    require(isinstance(data, bytes) and len(data) <= MAX_CONFIG_BYTES, "reload fixture config exceeds its bound")
    temporary = directory / "config.next"
    try:
        with temporary.open("wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, directory / "config.yaml")
    finally:
        temporary.unlink(missing_ok=True)


def connect_socks(port, credentials, target, payload=b"", *, timeout=IO_TIMEOUT):
    user, password = (value.encode("ascii") for value in credentials)
    require(0 < len(user) <= 255 and 0 < len(password) <= 255, "invalid synthetic authentication size")
    require(isinstance(payload, bytes) and len(payload) <= MAX_PAYLOAD, "synthetic tunnel payload exceeds its bound")
    stream = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        stream.settimeout(timeout)
        stream.sendall(b"\x05\x01\x02")
        require(exact(stream, 2) == b"\x05\x02", "SOCKS authentication method differs")
        stream.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
        require(exact(stream, 2) == b"\x01\x00", "new SOCKS credentials are not active")
        stream.sendall(b"\x05\x01\x00" + socks_address("127.0.0.1", target) + payload)
        return stream, socks5_reply(stream)
    except BaseException:
        stream.close()
        raise


def probe_readiness(candidate, stage, attempt):
    nonce = f"readiness:{stage}:{attempt}".encode("ascii")
    try:
        stream, reply = connect_socks(candidate.tunnel_port, STAGES[stage][1], candidate.health_port,
                                      nonce, timeout=READY_IO_TIMEOUT)
        with stream:
            stream.shutdown(socket.SHUT_WR)
            return reply["accepted"] and remaining(stream) == b"echo:" + nonce
    except (AssertionError, OSError):
        return False


def ready(candidate, stage):
    marker = STAGES[stage][0]
    deadline = time.monotonic() + READY_TIMEOUT
    probes = 0
    for attempt in range(MAX_READY_ATTEMPTS):
        candidate.assert_alive()
        if time.monotonic() >= deadline:
            break
        try:
            response = request(candidate.api, "GET", "/proxies")
            visible = response.status == 200 and marker in response.json().get("proxies", {})
            if visible:
                probes += 1
                if probe_readiness(candidate, stage, attempt):
                    emit("READINESS", stage=stage, health_probes=probes,
                         counted_as_strict_pass=False, functional_origin_used=False)
                    return
        except (AssertionError, OSError, http.client.HTTPException):
            pass
        time.sleep(.02)
    raise AssertionError("new-auth health nonce readiness did not complete within its bound")


def rejection_marker(engine):
    return "Parse config error" if engine == "go" else "runtime configuration reload rejected"


def wait_rejection(candidate, previous):
    marker = rejection_marker(candidate.name)
    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        candidate.assert_alive()
        if candidate.logs().count(marker) > previous:
            return
        time.sleep(.02)
    raise AssertionError("native rejected-config log evidence did not arrive")


class SignalCandidate(ControllerCandidate):
    def __init__(self, name, binary, config, directory, health_port, disabled_port):
        super().__init__(name, binary, config, directory)
        self.health_port, self.disabled_port = health_port, disabled_port

    def __enter__(self):
        try:
            result = super().__enter__()
            self.pid = self.process.pid
            return result
        except BaseException:
            capture = getattr(self, "output", None)
            if capture is not None and not capture.closed:
                capture.close()
            raise

    def assert_alive(self):
        require(self.process.poll() is None, "SIGHUP candidate exited or restarted")
        require(self.process.pid == self.pid, "SIGHUP changed the candidate PID")

    def logs(self):
        data = bytearray()
        for path in [Path(self.output.name), self.directory / "mihomo.log"]:
            if path.exists():
                with path.open("rb") as source:
                    data.extend(source.read(MAX_LOG_BYTES + 1))
                require(len(data) <= MAX_LOG_BYTES, "reload candidate logs exceeded fixture budget")
        return data.decode("utf-8", errors="replace")

    def hup(self, config):
        self.assert_alive()
        data = json.dumps(config).encode() if isinstance(config, dict) else config
        write_config(self.directory, data)
        self.process.send_signal(signal.SIGHUP)

    def stage(self, stage):
        config = configuration(self.config["mixed-port"], self.api, self.health_port, self.disabled_port, stage)
        self.hup(config)
        ready(self, stage)

    def __exit__(self, *error):
        try:
            super().__exit__(*error)
        finally:
            text = self.logs()
            require(redact(text) == text, "candidate logs disclosed synthetic credentials")


class Tunnel:
    def __init__(self, client, upstream):
        self.client, self.upstream = client, upstream

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.client.close()
        self.upstream.close()

    def transfer(self, payload):
        require(payload.startswith(b"functional:") and len(payload) <= MAX_PAYLOAD,
                "functional payload must be separately namespaced and bounded")
        self.client.sendall(payload)
        require(exact(self.upstream, len(payload)) == payload, "old tunnel upstream payload changed")
        reply = b"reply:" + payload
        self.upstream.sendall(reply)
        require(exact(self.client, len(reply)) == reply, "old tunnel reply was lost")

    def half_close(self):
        self.client.shutdown(socket.SHUT_WR)
        require(self.upstream.recv(1) == b"", "old tunnel did not forward write EOF")
        tail = b"functional:tail-after-half-close"
        self.upstream.sendall(tail)
        self.upstream.shutdown(socket.SHUT_WR)
        require(remaining(self.client) == tail, "old tunnel lost its tail after half-close")


class Origin:
    """A bounded, caller-driven origin: no per-connection thread or queue."""
    def __enter__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.listener.settimeout(IO_TIMEOUT)
        self.port = self.listener.getsockname()[1]
        return self

    def __exit__(self, *_):
        self.listener.close()

    def direct(self, candidate, stage):
        require(self.port != candidate.health_port, "functional origin aliases readiness origin")
        stream, reply = connect_socks(candidate.tunnel_port, STAGES[stage][1], self.port)
        upstream = None
        try:
            require(reply["accepted"], "DIRECT SOCKS request was rejected")
            upstream, peer = self.listener.accept()
            require(peer[0] == "127.0.0.1", "functional origin accepted a non-loopback peer")
            upstream.settimeout(IO_TIMEOUT)
            return Tunnel(stream, upstream)
        except BaseException:
            stream.close()
            if upstream is not None:
                upstream.close()
            raise

    def rejected(self, candidate, stage):
        require(self.port != candidate.health_port, "functional origin aliases readiness origin")
        stream, _ = connect_socks(candidate.tunnel_port, STAGES[stage][1], self.port,
                                  b"functional:must-not-forward")
        with stream:
            require(remaining(stream, allow_reset=True) == b"", "new REJECT request returned data")
        readable, _, _ = select.select([self.listener], [], [], .1)
        if readable:
            leaked, _ = self.listener.accept()
            leaked.close()
            raise AssertionError("REJECT reached the functional origin")


class WorkflowFailure(Exception):
    pass


class Suite:
    def __init__(self):
        self.strict, self.policy = Checks(), Checks()
        self.results = {}

    def common(self, engine, name, check):
        before = self.strict.failed
        result = self.strict.case(engine + "/" + name, check)
        passed = self.strict.failed == before
        self.results.setdefault(engine, {})[name] = passed
        if not passed:
            raise WorkflowFailure()
        return result


def run_engine(suite, engine, binary, root):
    candidate = None
    try:
        with ExitStack() as stack:
            health = stack.enter_context(EchoEndpoint())
            origin = stack.enter_context(Origin())
            disabled = stack.enter_context(socket.socket())
            disabled.bind(("127.0.0.1", 0))
            mixed, api = free_port(), free_port()
            config = configuration(mixed, api, health.port, disabled.getsockname()[1], "initial")
            candidate = stack.enter_context(SignalCandidate(engine, binary, config, root, health.port, disabled.getsockname()[1]))
            bridge = stack.enter_context(GoLoopbackBridge(mixed))
            candidate.tunnel_port = bridge.port

            def initial():
                ready(candidate, "initial")
                old = stack.enter_context(origin.direct(candidate, "initial"))
                old.transfer(b"functional:initial-auth-direct")
                return old
            old = suite.common(engine, "initial-direct-auth-and-retained-tunnel", initial)

            def blocked():
                candidate.stage("blocked")
                origin.rejected(candidate, "blocked")
                old.transfer(b"functional:old-tunnel-after-reject-reload")
            suite.common(engine, "hup-new-auth-reject-and-old-tunnel", blocked)

            def restored():
                candidate.stage("restored")
                with origin.direct(candidate, "restored") as current:
                    current.transfer(b"functional:second-hup-direct-new-auth")
                old.transfer(b"functional:old-tunnel-after-second-hup")
                old.half_close()
                candidate.assert_alive()
            suite.common(engine, "second-hup-direct-half-close-same-pid", restored)

            def invalid():
                previous = candidate.logs().count(rejection_marker(engine))
                candidate.hup(b"rules: [\n")
                wait_rejection(candidate, previous)
                ready(candidate, "restored")
                with origin.direct(candidate, "restored") as current:
                    current.transfer(b"functional:bad-yaml-keeps-last-config")
            suite.common(engine, "bad-yaml-log-rejection-retains-last-valid-config", invalid)

            if engine == "rust":
                def requires_restart():
                    previous = candidate.logs().count(rejection_marker(engine))
                    config = configuration(free_port(), api, health.port, disabled.getsockname()[1], "restored")
                    candidate.hup(config)
                    wait_rejection(candidate, previous)
                    require(any("runtime configuration reload rejected" in line and "restart" in line.lower()
                                for line in candidate.logs().splitlines()), "Rust did not classify port change as RequiresRestart")
                    ready(candidate, "restored")
                    with origin.direct(candidate, "restored") as current:
                        current.transfer(b"functional:requires-restart-keeps-old-listener")
                suite.policy.case("rust/fixed-listener-change-requires-restart", requires_restart)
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
    emit("SCOPE", endpoints="synthetic loopback controller, health and functional origins",
         request_retries=0, readiness_probe_retries=True, readiness_not_strict=True,
         readiness="API marker plus new-auth SOCKS health nonce; marker alone is not executor ACK",
         go_http_put_reload=False, subscriptions=False, real_nodes=False,
         rust_port_change="separate RequiresRestart policy; Go force recreation is not compared")
    with tempfile.TemporaryDirectory(prefix="mihomo-signal-reload-interop-") as temporary:
        for engine, binary in [("go", args.go_binary), ("rust", args.rust_binary)]:
            run_engine(suite, engine, binary, Path(temporary) / engine)
    common = set(suite.results.get("go", {})) & set(suite.results.get("rust", {}))
    paired = sum(all(suite.results[engine][case] for engine in ("go", "rust")) for case in common)
    if paired != COMMON_GROUPS:
        suite.strict.failed += 1
        emit("FAIL", case="sighup-common-group-completeness", expected=COMMON_GROUPS, passed=paired)
    summary = {"planned_common_groups": COMMON_GROUPS, "common_strict_groups": paired,
               "strict_passed": suite.strict.passed, "strict_failed": suite.strict.failed,
               "policy_passed": suite.policy.passed, "policy_failed": suite.policy.failed,
               "results": suite.results}
    emit("SUMMARY", **summary)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return int(bool(suite.strict.failed or suite.policy.failed))


if __name__ == "__main__":
    sys.exit(main())
