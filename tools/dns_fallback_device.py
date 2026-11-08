#!/usr/bin/env python3
"""DNS fallback CLI acceptance in a disposable Linux loopback namespace.

Existing packet/HTTP probes own all wire parsing. Go hosts backends supply only
synthetic answers; no production service, network rule, subscription or node is
used. Legacy packet evidence proves its checked address range, not an exact IP.
"""

import argparse
from dataclasses import dataclass, replace
import ipaddress
import json
from pathlib import Path
import shlex
import sys
import time
from urllib.parse import urlencode
import uuid

import external_ui_interop as ui
import tproxy_interop as shared
import tun_interop as tun

REFERENCE_COMMIT = "ac017cdd246ce8bd547653d927e7bf77d7ee73d5"
QUERY_TIMEOUT = 5
COMMAND_TIMEOUT = 30
MAX_SECONDS = 900
OUTPUT_LIMIT = 65536
TOKEN = "synthetic-fallback-device"
SCOPE = "dns-fallback-cli-private-loopback-device"
PORTS = {"main": 18531, "fallback": 18532, "go_api": 18533,
         "rust_api": 18534, "rust_dns": 18535, "reject": 18536}
require = shared.require


@dataclass(frozen=True)
class Lane:
    name: str
    main: str
    fallback: str
    cidrs: tuple[str, ...]
    domains: tuple[str, ...] = ()
    direct: str | None = None
    geoip: bool = False


@dataclass(frozen=True)
class PrivateDirectory:
    path: str
    inode: int
    token: str
    owner_written: bool = True


class DeviceFailure(shared.InteropError):
    def __init__(self, report):
        super().__init__("private DNS fallback acceptance failed")
        self.report = report


def parse_arguments(arguments=None):
    class Parser(argparse.ArgumentParser):
        def error(self, _message):
            self.exit(2, "invalid DNS fallback device arguments\n")

    parser = Parser(description=__doc__)
    parser.add_argument("--host", required=True)
    for name in ["rust", "go", "http-probe", "dns-probe", "timer"]:
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=MAX_SECONDS)
    args = parser.parse_args(arguments)
    try:
        shared.validate_host(args.host)
        require(60 <= args.timeout <= MAX_SECONDS, "invalid acceptance deadline")
        for name in ["rust", "go", "http_probe", "dns_probe", "timer"]:
            path = getattr(args, name).expanduser().resolve()
            require(path.is_file() and 0 < path.stat().st_size <= shared.MAX_BINARY_BYTES,
                    "invalid device artifact")
            setattr(args, name, path)
        require(not args.output.exists() and not args.evidence_dir.exists(),
                "acceptance output already exists")
    except (OSError, ValueError, shared.InteropError):
        parser.error("invalid artifact or acceptance option")
    return args


def lanes():
    return [
        Lane("fallback-needed", "main", "fallback", ("127.0.0.2/32",)),
        Lane("main-qualified", "fallback", "main", ("127.0.0.2/32",)),
        Lane("forced-domain", "main", "fallback", (), ("+.test",)),
        Lane("explicit-direct", "fallback", "main", ("127.0.0.1/32",), direct="fallback"),
        Lane("required-geoip", "main", "fallback", ("127.0.0.2/32",), geoip=True),
    ]


def _base_configuration():
    return {
        "ipv6": False, "allow-lan": False, "bind-address": "127.0.0.1",
        "mode": "rule", "log-level": "silent", "geo-auto-update": False,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "rules": ["MATCH,REJECT"],
        "geox-url": {kind: f'http://127.0.0.1:{PORTS["reject"]}/unused-{kind}'
                     for kind in ["geo-ip", "geo-site", "mmdb", "asn"]},
    }


def backend_configuration(role):
    require(role in {"main", "fallback"}, "invalid synthetic backend role")
    config = _base_configuration()
    config["hosts"] = {
        "one.tproxy.test": "127.0.0.2" if role == "main" else "198.18.0.4",
        "health.fallback.test": "127.0.0.2" if role == "main" else "127.0.0.1",
    }
    config["dns"] = {
        "enable": True, "listen": f'127.0.0.1:{PORTS[role]}',
        "enhanced-mode": "normal", "ipv6": False,
        "use-hosts": True, "use-system-hosts": False,
        "nameserver": [f'127.0.0.1:{PORTS["reject"]}'],
        "default-nameserver": [f'127.0.0.1:{PORTS["reject"]}'],
        "fallback": [], "fallback-filter": {"geoip": False},
    }
    if role == "fallback":
        config["external-controller"] = f'127.0.0.1:{PORTS["go_api"]}'
    return config


def candidate_configuration(lane):
    require(lane in lanes(), "invalid synthetic acceptance lane")
    config = _base_configuration()
    config.update({
        "external-controller": f'127.0.0.1:{PORTS["rust_api"]}', "secret": TOKEN,
        "proxy-groups": [{"name": "fallback-check", "type": "select", "proxies": ["DIRECT"]}],
        "dns": {
            "enable": True, "listen": f'127.0.0.1:{PORTS["rust_dns"]}',
            "enhanced-mode": "normal", "ipv6": False,
            "use-hosts": False, "use-system-hosts": False,
            "nameserver": [f'127.0.0.1:{PORTS[lane.main]}'],
            "fallback": [f'127.0.0.1:{PORTS[lane.fallback]}'],
            "fallback-lazy-query": True,
            "fallback-filter": {"geoip": lane.geoip, "ipcidr": list(lane.cidrs),
                                "domain": list(lane.domains)},
        },
    })
    if lane.direct:
        config["dns"]["direct-nameserver"] = [f'127.0.0.1:{PORTS[lane.direct]}']
    return config


def legacy_arguments(probe, address, case):
    require(case in {"ready", "dns-udp", "dns-tcp"}, "invalid packet probe case")
    try:
        host, port = address.rsplit(":", 1)
        require(ipaddress.ip_address(host).is_loopback and 0 < int(port) <= 65535,
                "invalid packet probe address")
    except (AttributeError, TypeError, ValueError):
        raise shared.InteropError("invalid packet probe address") from None
    return [str(probe), "client", "--family", "ipv4", "--case", case,
            "--target-ip", "127.0.0.1", "--tcp-port", "1", "--udp-port", "1",
            "--udp-port2", "1", "--dns-server", address, "--timeout-ms", "5000"]


def validate_legacy(result, case):
    require(type(result.returncode) is int and result.returncode == 0,
            "packet probe did not exit successfully")
    require(case in {"dns-udp", "dns-tcp"}, "readiness is not functional DNS evidence")
    record = shared.parse_evidence(result.stdout, case, "ipv4")
    require(type(record.get("packets")) is int and record["packets"] == 1
            and type(record.get("bytes")) is int and 12 <= record["bytes"] <= 4096,
            "invalid functional packet evidence")
    return {"passed": True, "transport": case.removeprefix("dns-"),
            "question": {"name": "one.tproxy.test", "type": "A", "class": "IN"},
            "bytes": record["bytes"], "packets": 1, "exit_status_observed": True,
            "exact_answer_ip_observed": False,
            "address_assertion": "198.18/16 with host offset at least four"}


def health_spec():
    path = "/group/fallback-check/delay?" + urlencode({
        "timeout": "5000", "expected": "405",
        "url": f'http://health.fallback.test:{PORTS["go_api"]}/version',
    })
    spec = ui.probe_spec(PORTS["rust_api"], "GET", path,
                         headers={"Authorization": "Bearer " + TOKEN})
    spec.update(timeout_ms=5000, max_body_bytes=4096, prefix_bytes=256, expected_status=200)
    return spec


def validate_health(report, expected_peer):
    ui.validate_probe_report(report, mode="complete")
    require(report["status"] == 200 and report["peer"] == expected_peer
            and report["bytes"] <= 4096, "invalid direct health response")
    body = bytes.fromhex(report["prefix_hex"])
    require(len(body) == report["bytes"], "health JSON body was not completely retained")
    try:
        values = json.loads(body)
    except (UnicodeError, ValueError):
        raise shared.InteropError("invalid direct health JSON") from None
    require(isinstance(values, dict) and set(values) == {"DIRECT"}
            and type(values["DIRECT"]) is int and 0 <= values["DIRECT"] <= 65535,
            "invalid direct health result")
    return {"passed": True, "direct_delay_ms": values["DIRECT"],
            "remote_head_status_observed": False,
            "proof": "synthetic domain connected to the unique loopback controller"}


def resource_posture(entries, expected_meta):
    require(isinstance(entries, list) and all(isinstance(name, str) for name in entries)
            and len(entries) <= 128 and sum(len(name.encode()) for name in entries) <= OUTPUT_LIMIT,
            "invalid private resource listing")
    aliases = [name for name in entries if name.lower() in {"country.mmdb", "geoip.db", "geoip.metadb"}]
    require(len(aliases) == int(expected_meta), "unexpected private GeoIP resources")
    return {"database_present": bool(aliases), "synthetic_mmdb_installed": bool(expected_meta)}


def validate_startup(result, test_mode, run_directory):
    require(type(result.returncode) is int and len(result.stdout.encode()) <= OUTPUT_LIMIT
            and len(result.stderr.encode()) <= OUTPUT_LIMIT, "invalid CLI startup evidence")
    require(run_directory not in result.stdout and run_directory not in result.stderr,
            "CLI startup diagnostic leaked a private path")
    if test_mode:
        require(result.returncode == 0 and result.stdout == "configuration OK\n" and not result.stderr,
                "pure fallback configuration check failed")
    else:
        require(result.returncode == 1 and not result.stdout
                and "initializing GEOIP resources" in result.stderr,
                "missing required fallback database did not fail at resource preparation")
    return {"passed": True, "exit_code": result.returncode, "exit_status_observed": True,
            "pure_test_mode": bool(test_mode)}


def stop_owned(process):
    require(process.alive(), "private candidate exited before TERM")
    result = process.namespace.run(["kill", "-TERM", str(process.pid)])
    require(result.returncode == 0, "private TERM signal was not sent")
    deadline = time.monotonic() + QUERY_TIMEOUT
    while process.alive():
        require(time.monotonic() < deadline, "private candidate did not exit after TERM")
        time.sleep(.05)
    return {"identity_verified": True, "term_sent": True, "exited": True,
            "exit_code": None, "exit_status_observed": False}


def cleanup_private(device, namespace, processes, logs, directory, baseline, primary_failure=None):
    failed = False
    namespace_failed = False
    if namespace is not None:
        try:
            ui.cleanup_namespace(namespace, processes, logs)
        except Exception:
            failed = True
            namespace_failed = True
    unchanged = False
    try:
        unchanged = tun.host_network_snapshot(device) == baseline
        require(unchanged, "parent network changed during acceptance")
    except Exception:
        failed = True
    try:
        require(directory is not None, "private directory identity was not established")
        # Keep exact executable paths available to identity-checked recovery if
        # the namespace still has registered owners after failed cleanup.
        require(not (namespace_failed and processes), "private process cleanup is incomplete")
        tun.cleanup_directory(device, directory.path, directory.inode, directory.token,
                              owner_written=directory.owner_written)
    except Exception:
        failed = True
    failed = failed or not device.cleanup_ok
    if failed:
        device.cleanup_ok = False
        if primary_failure is None:
            raise shared.InteropError("private DNS fallback cleanup failed") from None
    return {"private_cleanup_complete": not failed, "parent_network_unchanged": unchanged,
            "primary_failure_preserved": primary_failure is not None}


def build_report(go_baseline, rust_lanes, startup, lifecycle, cleanup):
    require({"dns-udp", "dns-tcp", "head-version"}.issubset(go_baseline)
            and all(go_baseline[key].get("passed") is True for key in ["dns-udp", "dns-tcp"])
            and go_baseline["head-version"].get("status") == 405,
            "incomplete Go-only probe baseline")
    require(set(rust_lanes) == {lane.name for lane in lanes()}, "incomplete Rust CLI lanes")
    for records in rust_lanes.values():
        require({"dns-udp", "dns-tcp", "direct-health"}.issubset(records)
                and all(records[key].get("passed") is True for key in ["dns-udp", "dns-tcp", "direct-health"]),
                "incomplete Rust functional evidence")
    for key, code in [("test-mode-missing-geoip", 0), ("runtime-missing-geoip", 1)]:
        require(startup.get(key, {}).get("exit_code") == code
                and startup[key].get("exit_status_observed") is True,
                "missing observed CLI startup result")
    require(lifecycle and all(record.get("identity_verified") is True
                             and record.get("term_sent") is True and record.get("exited") is True
                             and record.get("exit_code") is None
                             and record.get("exit_status_observed") is False for record in lifecycle),
            "missing honest owned-process termination evidence")
    require(cleanup.get("private_cleanup_complete") is True
            and cleanup.get("parent_network_unchanged") is True, "private cleanup is incomplete")
    return {"status": "passed", "scope": SCOPE, "reference_commit": REFERENCE_COMMIT,
            "go-baseline": go_baseline, "rust-cli": rust_lanes, "rust-policy": startup,
            "lifecycle": lifecycle, "cleanup": cleanup,
            "claims": {"full_target_differential": False, "production_or_lan_validation": False,
                       "legacy_exact_answer_ip": False},
            "limitations": ["legacy DNS probe checks one IN A answer and a controlled address range",
                            "health endpoint success does not expose the remote HEAD status",
                            "required-geoip lane proves resource initialization, not country classification"]}


def prepare_private_namespace(namespace, directory):
    shared.validate_directory(directory)
    namespace._tun_timer = directory + "/timer"
    ui.prepare_namespace(namespace)


def probe_dns(namespace, directory, port, case, processes, logs, tag):
    require(type(port) is int and port in {PORTS["main"], PORTS["fallback"], PORTS["rust_dns"]},
            "invalid private DNS endpoint")
    command = legacy_arguments(directory + "/packet-probe", f"127.0.0.1:{port}", case)
    result = tun.foreground(namespace, command, directory + "/" + tag + "-" + case,
                            processes, logs, timeout=QUERY_TIMEOUT)
    return validate_legacy(result, case)


def functional_checks(namespace, directory, tag, processes, logs):
    records = {case: probe_dns(namespace, directory, PORTS["rust_dns"], case,
                               processes, logs, tag) for case in ["dns-udp", "dns-tcp"]}
    spec = health_spec()
    response = ui.remote_request(namespace, directory, spec, processes, logs, tag + "-health")
    records["direct-health"] = validate_health(response, spec["address"])
    return records


def _resources(namespace, run_directory, expected_meta):
    result = namespace.run(["ls", "-1A", run_directory]).stdout
    require(len(result.encode()) <= OUTPUT_LIMIT, "private resource listing exceeds its bound")
    return resource_posture(result.splitlines(), expected_meta)


def _start_backend(namespace, directory, role, processes):
    run_directory = ui.remote_config(namespace, directory, "go-" + role, backend_configuration(role))
    process = tun.spawn(namespace, [directory + "/go", "-d", run_directory],
                        run_directory + "/candidate.log", processes)
    ui.remote_listener_ready(namespace, process, PORTS[role])
    if role == "fallback":
        ui.remote_listener_ready(namespace, process, PORTS["go_api"])
    return process, run_directory


def _check_backends(namespace, backends):
    resources = {}
    for role, (process, run_directory) in backends.items():
        require(process.alive(), "synthetic Go backend exited")
        resources[role] = _resources(namespace, run_directory, False)
    return resources


def _go_baseline(namespace, directory, processes, logs):
    records = {case: probe_dns(namespace, directory, PORTS["fallback"], case,
                               processes, logs, "go-baseline") for case in ["dns-udp", "dns-tcp"]}
    spec = ui.probe_spec(PORTS["go_api"], "HEAD", "/version")
    spec.update(timeout_ms=5000, max_body_bytes=4096, prefix_bytes=0,
                expected_status=405, expected_bytes=0)
    report = ui.remote_request(namespace, directory, spec, processes, logs, "go-head-version")
    require(report["status"] == 405 and report["bytes"] == 0,
            "Go HEAD controller baseline differs")
    records["head-version"] = {"status": 405, "complete": True, "bytes": 0}
    return records


def _upload(target, source, destination):
    # The shared transfer helper has its original sixty-second ceiling. Refuse
    # to start it when that ceiling would eat the reserved cleanup budget.
    require(target.deadline - time.monotonic() >= 60, "insufficient artifact-transfer budget")
    target.upload(source, destination)


def run_device(args):
    args.evidence_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    target = shared.Device(args.host, args.timeout, args.evidence_dir)
    overall_deadline = target.deadline
    # Reserve cleanup time inside, never beyond, the caller's total budget.
    target.deadline -= min(90, args.timeout / 4)
    target.run("""set -eu
test "$(uname -s)" = Linux
test "$(id -u)" = 0
for tool in ip readlink tr sha256sum dd chmod ls cat sleep mv mkdir rm; do
 command -v "$tool" >/dev/null 2>&1 || exit 1
done
""")
    baseline = tun.host_network_snapshot(target)
    namespace, private = None, None
    processes, logs, lifecycle = [], [], []
    go_baseline, rust_lanes, startup = {}, {}, {}
    phase, failure, cleanup = "private-setup", None, {}
    try:
        path = target.run("umask 077\nmktemp -d /tmp/mihomo-rust-tproxy.XXXXXX\n").stdout.strip()
        shared.validate_directory(path)
        private = PrivateDirectory(path, tun.directory_identity(target, path), uuid.uuid4().hex, False)
        target.write(path + "/owner", private.token)
        private = replace(private, owner_written=True)
        for name, source in [("go", args.go), ("rust", args.rust), ("probe", args.http_probe),
                             ("packet-probe", args.dns_probe), ("timer", args.timer)]:
            _upload(target, source, path + "/" + name)
        parent = shared.parse_namespace_identity(target.run(shared.READ_NAMESPACE).stdout)
        namespace = shared.Namespace(target, "mh-tpx-" + uuid.uuid4().hex[:8] + "-r", parent)
        prepare_private_namespace(namespace, path)
        phase = "go-backend-preparation"
        backends = {role: _start_backend(namespace, path, role, processes) for role in ["main", "fallback"]}
        _check_backends(namespace, backends)
        phase = "go-only-wire-baseline"
        go_baseline = _go_baseline(namespace, path, processes, logs)
        go_baseline["resources"] = _check_backends(namespace, backends)
        print(json.dumps({"event": "phase-passed", "scope": "go-baseline"}), flush=True)
        for lane in lanes():
            phase = "rust-lane-" + lane.name
            _check_backends(namespace, backends)
            run_directory = ui.remote_config(namespace, path, "rust-" + lane.name,
                                             candidate_configuration(lane))
            if lane.geoip:
                meta = Path(__file__).resolve().parents[1] / "crates/mihomo-geodata/tests/data/meta.mmdb"
                require(meta.is_file() and 0 < meta.stat().st_size <= OUTPUT_LIMIT,
                        "synthetic GeoIP fixture is unavailable")
                _upload(target, meta, run_directory + "/geoip.metadb")
            _resources(namespace, run_directory, lane.geoip)
            process = tun.spawn(namespace, [path + "/rust", "-d", run_directory],
                                run_directory + "/candidate.log", processes)
            ui.remote_listener_ready(namespace, process, PORTS["rust_api"])
            ui.remote_listener_ready(namespace, process, PORTS["rust_dns"])
            # The exact PID/start/argv owns the literal 127.0.0.1 Go listener.
            ui.remote_listener_ready(namespace, backends["fallback"][0], PORTS["go_api"])
            records = functional_checks(namespace, path, lane.name, processes, logs)
            records["resources"] = _resources(namespace, run_directory, lane.geoip)
            records["backend-resources"] = _check_backends(namespace, backends)
            require(process.alive(), "Rust CLI exited during functional acceptance")
            lifecycle.append({"role": lane.name, **stop_owned(process)})
            processes.remove(process)
            _resources(namespace, run_directory, lane.geoip)
            rust_lanes[lane.name] = records
            print(json.dumps({"event": "lane-passed", "scope": "rust-cli", "lane": lane.name}), flush=True)
        phase = "rust-missing-geoip-policy"
        required = next(lane for lane in lanes() if lane.geoip)
        missing_config = candidate_configuration(required)
        # A currently owned Go controller occupies this exact tuple. Test mode
        # must ignore it; normal startup must report missing GeoIP before bind.
        missing_config["mixed-port"] = PORTS["go_api"]
        ui.remote_listener_ready(namespace, backends["fallback"][0], PORTS["go_api"])
        run_directory = ui.remote_config(namespace, path, "rust-missing-geoip", missing_config)
        for test_mode, name in [(True, "test-mode-missing-geoip"), (False, "runtime-missing-geoip")]:
            command = [path + "/rust", "-d", run_directory] + (["-t"] if test_mode else [])
            result = tun.foreground(namespace, command, path + "/" + name,
                                    processes, logs, timeout=COMMAND_TIMEOUT)
            startup[name] = validate_startup(result, test_mode, run_directory)
            startup[name]["occupied_listener_counterfactual"] = True
            startup[name]["resources"] = _resources(namespace, run_directory, False)
        _check_backends(namespace, backends)
        phase = "owned-backend-shutdown"
        for role, (process, run_directory) in reversed(list(backends.items())):
            lifecycle.append({"role": "go-" + role, **stop_owned(process)})
            processes.remove(process)
            _resources(namespace, run_directory, False)
    except BaseException as error:
        failure = error
    finally:
        target.deadline = overall_deadline
        try:
            cleanup = cleanup_private(target, namespace, processes, logs, private, baseline, failure)
        except Exception as error:
            cleanup = {"private_cleanup_complete": False, "parent_network_unchanged": False,
                       "primary_failure_preserved": failure is not None}
            if failure is None:
                failure = error
    if failure is not None:
        raise DeviceFailure({"status": "failed", "scope": SCOPE, "reference_commit": REFERENCE_COMMIT,
                             "phase": phase, "failure_kind": type(failure).__name__,
                             "go-baseline": go_baseline, "rust-cli": rust_lanes, "rust-policy": startup,
                             "lifecycle": lifecycle, "cleanup": cleanup,
                             "claims": {"full_target_differential": False,
                                        "production_or_lan_validation": False,
                                        "legacy_exact_answer_ip": False}}) from None
    return build_report(go_baseline, rust_lanes, startup, lifecycle, cleanup)


def main(arguments=None):
    args = parse_arguments(arguments)
    try:
        report = run_device(args)
        require(len(json.dumps(report).encode()) <= OUTPUT_LIMIT, "device report exceeds its bound")
        ui.write_report(args.output, report)
    except Exception as error:
        report = error.report if isinstance(error, DeviceFailure) else {
            "status": "failed", "scope": SCOPE, "failure_kind": type(error).__name__,
            "claims": {"full_target_differential": False,
                       "production_or_lan_validation": False,
                       "legacy_exact_answer_ip": False}}
        ui.write_failed_report(args.output, report)
        print(json.dumps({"status": "failed", "scope": SCOPE,
                          "reason": "private device acceptance failed"}), flush=True)
        return 1
    print(json.dumps({"status": "passed", "scope": SCOPE,
                      "rust_lanes": len(report["rust-cli"]),
                      "full_target_differential": False}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
