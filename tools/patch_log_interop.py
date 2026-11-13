#!/usr/bin/env python3
"""One-shot PATCH /configs mode/log-level checks against native Go and Rust.

Only synthetic loopback fixtures are used. Eight shared groups compare HTTP
status, effective values and usable TCP data flow. A separate Rust policy
verifies DEBUG/INFO file filtering after successful process/worker drain; no
Go file-filter equivalence or WARN/ERROR event generation is claimed.
Functional requests never retry. Only labelled, uncounted readiness probes do.
"""
from __future__ import annotations

import argparse
import copy
from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from controller_interop import request
from go_loopback import GoLoopbackBridge
from reload_http_interop import (HttpCandidate, MAX_CONFIG_BYTES, Origin, Suite,
                                 WorkflowFailure, assert_file_filter,
                                 configuration as http_configuration, functional,
                                 put, ready, record_file_triggers, redact, view)
from tcp_interop import EchoEndpoint, binary_path, emit, free_port, require

COMMON_GROUPS = 8
LEVELS = ("debug", "info", "warning", "error", "silent")
MIXED_LEVELS = ("DeBuG", "InFo", "WaRnInG", "ErRoR", "SiLeNt")
FILE_LEVELS = ("info", "silent", "debug", "warning", "error", "info")
INVALID_PATCHES = (
    {"mode": "direct", "log-level": "bogus"},
    {"mode": "bogus", "log-level": "debug"},
    {"mode": "direct", "log-level": 1},
    {"mode": "direct", "log-level": True},
    {"mode": [], "log-level": "debug"},
    {"mode": "rule", "log-level": "warn"},
)


def configuration(mixed, api, health, disabled):
    config = http_configuration(mixed, api, health, disabled, "initial")
    config["proxy-groups"][0]["name"] = "patch-log-initial"
    return config


def replacement(current, level, marker):
    config = copy.deepcopy(current)
    config["log-level"] = level
    if "log" in config:
        config["log"]["log-level"] = level
    config["mode"] = "rule"
    config["proxy-groups"][0]["name"] = "patch-log-" + marker
    return config


def patch_config(candidate, body, *, expected=204):
    candidate.assert_alive()
    response = request(candidate.api, "PATCH", "/configs", body=body)
    require(response.status == expected, f"PATCH status {response.status}, expected {expected}")
    if expected == 204:
        require(response.body == b"", "successful PATCH returned a body")
    return response


def assert_effective(candidate, mode, level):
    actual = view(candidate)
    require(actual.get("mode") == mode, "effective PATCH mode differs")
    require(actual.get("log-level") == level, "effective PATCH log-level differs or is not canonical")


def reject_patch(candidate, body, current):
    patch_config(candidate, body, expected=400)
    assert_effective(candidate, current["mode"], current["log-level"])


def run_engine(suite, engine, binary, directory):
    candidate = None
    try:
        with ExitStack() as stack:
            health = stack.enter_context(EchoEndpoint())
            origin = stack.enter_context(Origin())
            disabled = stack.enter_context(socket.socket())
            disabled.bind(("127.0.0.1", 0))
            mixed, api = free_port(), free_port()
            current = configuration(mixed, api, health.port, disabled.getsockname()[1])
            candidate = stack.enter_context(HttpCandidate(engine, binary, current, directory,
                                                         health.port, disabled.getsockname()[1]))
            candidate.tunnel_port = stack.enter_context(GoLoopbackBridge(mixed)).port
            default_bytes = (directory / "config.yaml").read_bytes()
            ready(candidate, current)

            def initial():
                assert_effective(candidate, "rule", "info")
                functional(origin, candidate, current, "patch-initial")
            suite.common(engine, "initial-effective-mode-level-and-data-flow", initial)

            def canonical():
                for level in LEVELS:
                    patch_config(candidate, {"log-level": level})
                    assert_effective(candidate, "rule", level)
                    functional(origin, candidate, current, "patch-level-" + level)
            suite.common(engine, "five-canonical-levels-and-effective-get", canonical)

            def mixed_case():
                for level in MIXED_LEVELS:
                    patch_config(candidate, {"log-level": level})
                    assert_effective(candidate, "rule", level.lower())
                functional(origin, candidate, current, "patch-mixed-case")
            suite.common(engine, "case-insensitive-level-values-return-canonical-get", mixed_case)

            def nullable():
                for body in ({"log-level": None}, {"mode": None, "log-level": None}, {}):
                    patch_config(candidate, body)
                    assert_effective(candidate, "rule", "silent")
                functional(origin, candidate, current, "patch-null-and-empty")
            suite.common(engine, "null-and-empty-object-retain-current", nullable)

            def combined():
                patch_config(candidate, {"mode": "DiReCt", "log-level": "WaRnInG"})
                assert_effective(candidate, "direct", "warning")
                functional(origin, candidate, current, "patch-combined")
            suite.common(engine, "mode-and-level-apply-together", combined)

            def invalid():
                expected = {"mode": "direct", "log-level": "warning"}
                for body in INVALID_PATCHES:
                    reject_patch(candidate, body, expected)
                functional(origin, candidate, current, "patch-invalid-retains-current")
            suite.common(engine, "invalid-mixed-bodies-retain-mode-and-level", invalid)

            after_patch = replacement(current, "error", "put-after-patch")

            def put_after_patch():
                patch_config(candidate, {"log-level": "debug"})
                assert_effective(candidate, "direct", "debug")
                put(candidate, payload=after_patch)
                ready(candidate, after_patch)
                assert_effective(candidate, "rule", "error")
                functional(origin, candidate, after_patch, "put-after-patch")
            suite.common(engine, "put-replaces-a-previously-patched-level", put_after_patch)

            def patch_after_put():
                updated = replacement(after_patch, "debug", "patch-after-put")
                put(candidate, payload=updated)
                ready(candidate, updated)
                assert_effective(candidate, "rule", "debug")
                patch_config(candidate, {"mode": "direct", "log-level": "info"})
                assert_effective(candidate, "direct", "info")
                put(candidate, payload="rules: [\n", expected=400)
                assert_effective(candidate, "direct", "info")
                functional(origin, candidate, updated, "failed-put-preserves-patch")
                require((directory / "config.yaml").read_bytes() == default_bytes,
                        "PATCH or payload PUT changed the default configuration file")
            suite.common(engine, "patch-after-put-and-failed-put-preserve-effective-state", patch_after_put)
    except WorkflowFailure:
        if candidate is not None:
            emit("DIAGNOSTIC", engine=engine, log_tail=redact(candidate.logs())[-4096:])
    except (AssertionError, OSError, ValueError, http.client.HTTPException,
            subprocess.SubprocessError, RuntimeError) as error:
        suite.strict.failed += 1
        emit("FAIL", case=engine + "/fixture-or-candidate-lifecycle", error=redact(str(error)))
        if candidate is not None:
            emit("DIAGNOSTIC", engine=engine, log_tail=redact(candidate.logs())[-4096:])


def run_file_policy(binary, directory):
    # A separate process keeps earlier common-case DEBUG events out of the
    # exact sequence oracle. Its file level changes exclusively through PATCH.
    with ExitStack() as stack:
        health = stack.enter_context(EchoEndpoint())
        disabled = stack.enter_context(socket.socket())
        disabled.bind(("127.0.0.1", 0))
        config = configuration(free_port(), free_port(), health.port, disabled.getsockname()[1])
        candidate = stack.enter_context(HttpCandidate("rust", binary, config, directory,
                                                      health.port, disabled.getsockname()[1]))
        candidate.tunnel_port = stack.enter_context(GoLoopbackBridge(config["mixed-port"])).port
        candidate.file_filter_expected = []
        ready(candidate, config)
        for level in FILE_LEVELS:
            patch_config(candidate, {"log-level": level})
            assert_effective(candidate, "rule", level)
            active = dict(config, **{"log-level": level})
            record_file_triggers(candidate, active)
    assert_file_filter(candidate)


def summary(suite):
    common = set(suite.results.get("go", {})) & set(suite.results.get("rust", {}))
    paired = sum(all(suite.results[engine][case] for engine in ("go", "rust")) for case in common)
    return {"planned_common_groups": COMMON_GROUPS, "common_strict_groups": paired,
            "strict_passed": suite.strict.passed, "strict_failed": suite.strict.failed,
            "policy_passed": suite.policy.passed, "policy_failed": suite.policy.failed,
            "results": suite.results, "functional_request_retries": 0,
            "go_file_filter_claim": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", "--rust-bin", required=True, type=binary_path)
    parser.add_argument("--go-binary", "--go-bin", required=True, type=binary_path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    suite = Suite()
    emit("SCOPE", endpoints="synthetic loopback only", functional_request_retries=0,
         readiness_counted_as_strict=False, readiness="API marker plus dedicated authenticated health nonce",
         subscriptions=False, real_nodes=False, go_file_filter_claim=False,
         rust_policy="drained file DEBUG/INFO filtering after PATCH; no WARN/ERROR event generation")
    with tempfile.TemporaryDirectory(prefix="mihomo-patch-log-interop-") as temporary:
        root = Path(temporary)
        for engine, binary in [("go", args.go_binary), ("rust", args.rust_binary)]:
            run_engine(suite, engine, binary, root / engine)
        suite.policy.case("rust/patch-drained-file-debug-info-filtering",
                          lambda: run_file_policy(args.rust_binary, root / "rust-file-filter"))
    if summary(suite)["common_strict_groups"] != COMMON_GROUPS:
        suite.strict.failed += 1
        emit("FAIL", case="patch-log-common-group-completeness", expected=COMMON_GROUPS,
             passed=summary(suite)["common_strict_groups"])
    result = summary(suite)
    emit("SUMMARY", **result)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return int(bool(suite.strict.failed or suite.policy.failed))


if __name__ == "__main__":
    sys.exit(main())
