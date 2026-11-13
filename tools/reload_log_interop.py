#!/usr/bin/env python3
"""Rust-only native PUT reload checks for file destinations and size rotation.

Go has no matching Rust log-path extension and is not compared. Each functional
action is submitted once. Dedicated health-nonce readiness may repeat and is
excluded from strict counts. File assertions run only after the owned process
exits successfully and its existing tracing worker drains; no sleep is used as
a queue-flush acknowledgement. Rotation with retention one and zero use separate
processes so their final on-disk evidence remains independently inspectable.
"""
from __future__ import annotations

import argparse
import copy
from contextlib import ExitStack, contextmanager
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

import reload_http_interop as http
from reload_signal_interop import Origin
from tcp_interop import Checks, EchoEndpoint, binary_path, emit, free_port, require

ROTATE_BYTES = 64 * 1024
MAX_LOG_BYTES = 1024 * 1024
MAX_FAMILY_FILES = 16
TRIGGER_GROUPS = 512
PLANNED_CASES = 4
OLD_SENTINEL = b"synthetic-old-log-prefill\n"
NEW_SENTINEL = b"synthetic-new-log-prefill\n"
ROTATION_SENTINEL = b"synthetic-rotation-prefill\n"


def configuration(mixed, api, health, disabled, filename):
    config = http.configuration(mixed, api, health, disabled, "initial")
    config["log"] = {"log-file": filename, "log-level": "info",
                     "log-max-size": MAX_LOG_BYTES, "log-max-backups": 2}
    return config


def file_configuration(current, filename, size, backups, stage, *, level="debug"):
    config = copy.deepcopy(current)
    config["log"] = {"log-file": filename, "log-level": level,
                     "log-max-size": size, "log-max-backups": backups}
    config["log-level"] = level
    config["proxy-groups"][0]["name"] = "file-log-" + stage
    return config


def rotation_prefill():
    return ROTATION_SENTINEL + b"x" * (ROTATE_BYTES - len(ROTATION_SENTINEL) - 1) + b"\n"


def trigger_batch(candidate, config, groups):
    require(type(groups) is int and 1 <= groups <= TRIGGER_GROUPS, "log trigger batch exceeds its fixed bound")
    for _ in range(groups):
        # Repeated groups are deliberate distinct load actions, never retries
        # of a failed action. The first error aborts the remaining batch.
        http.record_file_triggers(candidate, config)


def require_drained(candidate):
    require(candidate.process.poll() == 0, "file artifacts require successful process and worker drain")


def read_family(base):
    family, total = {}, 0
    for path in base.parent.iterdir():
        if path.name != base.name:
            if not path.name.startswith(base.name + "."):
                continue
            suffix = path.name[len(base.name) + 1:]
            suffix = suffix[:-3] if suffix.endswith(".gz") else suffix
            if not suffix or not suffix.lstrip("+").isdigit():
                continue
        require(len(family) < MAX_FAMILY_FILES, "log fixture family count exceeded its bound")
        require(not path.is_symlink() and path.is_file(), "log fixture family contains a nonregular file")
        with path.open("rb") as source:
            data = source.read(MAX_LOG_BYTES + 1)
        total += len(data)
        require(total <= MAX_LOG_BYTES, "log fixture family exceeds its byte budget")
        family[path.name] = data
    return family


def assert_path_artifacts(old, new, expected):
    require(old.startswith(OLD_SENTINEL), "path migration changed the old log prefill")
    require(new.startswith(NEW_SENTINEL), "path migration did not append to the requested new file")
    old_text = old.decode("utf-8", errors="strict")
    new_text = new.decode("utf-8", errors="strict")
    http.assert_file_filter_text(old_text, [])
    http.assert_file_filter_text(new_text, expected)


def assert_rotation_artifacts(files, basename, backups):
    expected = {basename} | ({basename + ".1"} if backups == 1 else set())
    require(set(files) == expected, "actual numeric backup retention differs")
    require(0 < len(files[basename]) <= ROTATE_BYTES, "active log exceeds the new exact byte limit")
    require(all(ROTATION_SENTINEL not in data for data in files.values()),
            "initial prefill survived instead of being rotated and retired")
    require(b"controller " in files[basename], "active rotated log lacks actual native trigger records")
    if backups == 1:
        require(len(files[basename + ".1"]) == ROTATE_BYTES, "retained backup does not prove a full native rotation")
    emit("FILE_EVIDENCE", max_bytes=ROTATE_BYTES, backups=backups,
         files={name: len(data) for name, data in files.items()},
         initial_prefill_retired=True, queue_completion="successful process exit")


class LogCandidate(http.HttpCandidate):
    def __init__(self, binary, config, directory, health, disabled, bases):
        super().__init__("rust", binary, config, directory, health, disabled)
        self.bases = tuple(directory / name for name in bases)
        self.file_filter_expected = []

    def logs(self):
        data = bytearray()
        output = getattr(self, "output", None)
        if output is not None:
            with Path(output.name).open("rb") as source:
                data.extend(source.read(MAX_LOG_BYTES + 1))
        for base in self.bases:
            for content in read_family(base).values():
                data.extend(content)
        require(len(data) <= MAX_LOG_BYTES, "native log fixture total logs exceeded its bound")
        return data.decode("utf-8", errors="replace")


@contextmanager
def fixture(binary, directory, filename, *, prefill=None, bases=None):
    candidate = None
    try:
        with ExitStack() as stack:
            health = stack.enter_context(EchoEndpoint())
            origin = stack.enter_context(Origin())
            disabled = stack.enter_context(socket.socket())
            disabled.bind(("127.0.0.1", 0))
            directory.mkdir(mode=0o700, parents=True)
            for name, data in (prefill or {}).items():
                require(len(data) <= MAX_LOG_BYTES, "synthetic log prefill exceeds its bound")
                (directory / name).write_bytes(data)
            config = configuration(free_port(), free_port(), health.port, disabled.getsockname()[1], filename)
            candidate = LogCandidate(binary, config, directory, health.port, disabled.getsockname()[1], bases or [filename])
            stack.enter_context(candidate)
            candidate.tunnel_port = config["mixed-port"]
            http.ready(candidate, config)
            yield candidate, config, origin
        require_drained(candidate)
    except (AssertionError, OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError, RuntimeError):
        if candidate is not None:
            emit("DIAGNOSTIC", engine="rust", log_tail=http.redact(candidate.logs())[-4096:])
        raise


def path_switch(binary, directory):
    with fixture(binary, directory, "old.log", bases=["old.log", "new.log"],
                 prefill={"old.log": OLD_SENTINEL, "new.log": NEW_SENTINEL}) as (candidate, current, origin):
        updated = file_configuration(current, "new.log", MAX_LOG_BYTES, 2, "path-switch")
        http.put(candidate, payload=updated, force="false")
        http.ready(candidate, updated)
        require(http.view(candidate).get("log-level") == "debug", "path/level transaction did not commit")
        http.functional(origin, candidate, updated, "file-path-switch")
        trigger_batch(candidate, updated, 1)
    old = read_family(directory / "old.log")
    new = read_family(directory / "new.log")
    require(set(old) == {"old.log"} and set(new) == {"new.log"}, "small path fixture unexpectedly rotated")
    assert_path_artifacts(old["old.log"], new["new.log"], candidate.file_filter_expected)


def resize_rotate(binary, directory, backups):
    with fixture(binary, directory, "core.log", prefill={"core.log": rotation_prefill()}) as (candidate, current, origin):
        updated = file_configuration(current, "core.log", ROTATE_BYTES, backups, "same-path-" + str(backups))
        http.put(candidate, payload=updated, force="false")
        http.ready(candidate, updated)
        http.functional(origin, candidate, updated, "same-path-rotation-" + str(backups))
        trigger_batch(candidate, updated, TRIGGER_GROUPS)
    assert_rotation_artifacts(read_family(directory / "core.log"), "core.log", backups)


def rejected_transactions(binary, directory):
    with fixture(binary, directory, "retained.log") as (candidate, current, origin):
        original_config = (directory / "config.yaml").read_bytes()
        os.mkfifo(directory / "failed-fifo", 0o600)
        (directory / "failed-directory").mkdir()
        protected_files = {}
        for name in ["new-family.log.9999.gz", "retained.log.9999.gz"]:
            protected_files[name] = b"synthetic-provider-source.test\n"
            (directory / name).write_bytes(protected_files[name])

        def reject(attempted, label, *, source=None):
            attempted["authentication"] = http.configuration(
                current["mixed-port"], candidate.api, candidate.health_port,
                candidate.disabled_port, "payload")["authentication"]
            attempted["rules"] = [f"DST-PORT,{candidate.health_port},DIRECT", "MATCH,REJECT"]
            if source is None:
                http.put(candidate, payload=attempted, force="true", expected=503)
            else:
                protected_files[source] = json.dumps(attempted).encode()
                (directory / source).write_bytes(protected_files[source])
                http.put(candidate, path=str(directory / source), force="true", expected=503)
            require(http.view(candidate).get("log-level") == "info", "failed file transaction changed level")
            http.functional(origin, candidate, current, "failed-log-retains-auth-route-" + label)
            http.record_file_triggers(candidate, current)

        for label, path in [("config", "config.yaml"), ("selection", "selected-cache"),
                            ("fifo", "failed-fifo"), ("directory", "failed-directory")]:
            reject(file_configuration(current, path, ROTATE_BYTES, 0, "reject-" + label), label)
        for label, filename, source in [("new-family", "new-family.log", "new-family.log.9999.gz"),
                                         ("old-family", "unused-next.log", "retained.log.9999.gz")]:
            attempted = file_configuration(current, filename, ROTATE_BYTES, 0, "reject-" + label)
            attempted["rule-providers"] = {"collision": {"type": "file", "format": "text",
                                                          "behavior": "domain", "path": source}}
            reject(attempted, label)
            require(not (directory / filename).exists(), "collision guard opened a conflicting candidate log")

        alternate = copy.deepcopy(current)
        alternate["proxy-groups"][0]["name"] = "file-log-accepted-source"
        protected_files["alternate.yaml"] = json.dumps(alternate).encode()
        (directory / "alternate.yaml").write_bytes(protected_files["alternate.yaml"])
        http.put(candidate, path=str(directory / "alternate.yaml"))
        http.ready(candidate, alternate)
        current = alternate
        reject(file_configuration(current, "alternate.yaml", ROTATE_BYTES, 0, "current-source"), "current-source")
        reject(file_configuration(current, "candidate-source.yaml", ROTATE_BYTES, 0, "candidate-source"),
               "candidate-source", source="candidate-source.yaml")
        reject(file_configuration(current, "alternate.yaml", ROTATE_BYTES, 0, "retained-source"),
               "source-retained-after-rejection")

        family_source = copy.deepcopy(current)
        family_source["proxy-groups"][0]["name"] = "file-log-accepted-family-source"
        protected_files["explicit-source.log.9999.gz"] = json.dumps(family_source).encode()
        (directory / "explicit-source.log.9999.gz").write_bytes(protected_files["explicit-source.log.9999.gz"])
        http.put(candidate, path=str(directory / "explicit-source.log.9999.gz"))
        http.ready(candidate, family_source)
        current = family_source
        reject(file_configuration(current, "explicit-source.log", ROTATE_BYTES, 0, "source-family"), "source-family")
        require((directory / "config.yaml").read_bytes() == original_config, "failed destination modified default configuration")
        require(not (directory / "selected-cache").exists(), "failed destination created selected persistence")
    retained = read_family(directory / "retained.log")
    http.assert_file_filter_text(retained["retained.log"].decode(), candidate.file_filter_expected)
    for name, original in protected_files.items():
        require((directory / name).read_bytes() == original, "log transaction changed a protected source")
    require(not (directory / "explicit-source.log").exists(), "source-family collision opened a log base")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", "--rust-bin", required=True, type=binary_path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    checks = Checks()
    emit("SCOPE", engine="rust", go_equivalence=False, endpoints="synthetic loopback only",
         planned_cases=PLANNED_CASES, functional_action_retries=0,
         readiness_counted_as_strict=False, file_checks_after_successful_exit=True,
         queue_flush_sleep=False, deliberate_rotation_trigger_groups=TRIGGER_GROUPS)
    with tempfile.TemporaryDirectory(prefix="mihomo-log-reload-native-") as temporary:
        root = Path(temporary)
        for name, action in [
            ("put-path-switch-actual-file-ownership", lambda: path_switch(args.rust_binary, root / "path")),
            ("same-path-64k-size-and-one-backup", lambda: resize_rotate(args.rust_binary, root / "one", 1)),
            ("same-path-64k-size-and-zero-backups", lambda: resize_rotate(args.rust_binary, root / "zero", 0)),
            ("failed-preparation-config-source-provider-collisions-retain-old-writer", lambda: rejected_transactions(args.rust_binary, root / "rejected")),
        ]:
            try:
                checks.case("rust/" + name, action)
            except (http.client.HTTPException, RuntimeError) as error:
                checks.failed += 1
                emit("FAIL", case="rust/" + name, error=http.redact(str(error)))
    summary = {"planned_cases": PLANNED_CASES, "strict_passed": checks.passed,
               "strict_failed": checks.failed, "functional_action_retries": 0,
               "go_equivalence": False, "file_checks_after_successful_exit": True}
    if checks.passed + checks.failed != PLANNED_CASES:
        summary["strict_failed"] += 1
        emit("FAIL", case="rust/log-file-case-completeness")
    emit("SUMMARY", **summary)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return int(bool(summary["strict_failed"]))


if __name__ == "__main__":
    sys.exit(main())
