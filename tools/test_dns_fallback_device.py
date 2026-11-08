import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import dns_fallback_device as device


def completed(code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def http_report(body=b'{"DIRECT":0}', status=200):
    return {
        "event": "result", "mode": "complete", "status": status, "headers": {},
        "bytes": len(body), "fnv1a64": "0000000000000000", "prefix_hex": body.hex(),
        "complete": True, "partial": False, "closed": True, "verified": True,
        "local": "127.0.0.1:30001", "peer": f'127.0.0.1:{device.PORTS["rust_api"]}',
    }


def legacy_result(case="dns-udp", **changes):
    value = {"status": "passed", "case": case, "family": "ipv4", "bytes": 49, "packets": 1}
    value.update(changes)
    return completed(stdout=json.dumps(value) + "\n")


class DeviceFallbackPlanTests(unittest.TestCase):
    def test_cli_requires_all_artifacts_and_bounds_the_whole_device_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = []
            for name in ["rust", "go", "http-probe", "dns-probe", "timer"]:
                artifact = root / name
                artifact.write_bytes(b"synthetic-artifact")
                paths.extend(["--" + name, str(artifact)])
            args = device.parse_arguments([
                "--host", "root@fixture", *paths,
                "--output", str(root / "report.json"),
                "--evidence-dir", str(root / "evidence"),
                "--timeout", "900",
            ])
            self.assertEqual(args.host, "root@fixture")
            self.assertEqual(args.timeout, 900)
            self.assertFalse((root / "evidence").exists(), "parsing must not create resources")
            for timeout in ["0", "901"]:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises((SystemExit, ValueError)):
                    device.parse_arguments(["--host", "root@fixture", *paths, "--output", str(root / "report.json"), "--evidence-dir", str(root / "evidence"), "--timeout", timeout])
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises((SystemExit, ValueError)):
                device.parse_arguments(["--host", "root@fixture", "--rust", str(root / "rust")])

    def test_backend_hosts_are_local_synthetic_distinguishable_and_do_not_need_geoip(self):
        main = device.backend_configuration("main")
        fallback = device.backend_configuration("fallback")
        self.assertEqual(main["hosts"], {"one.tproxy.test": "127.0.0.2", "health.fallback.test": "127.0.0.2"})
        self.assertEqual(fallback["hosts"], {"one.tproxy.test": "198.18.0.4", "health.fallback.test": "127.0.0.1"})
        self.assertNotIn("external-controller", main)
        self.assertEqual(fallback["external-controller"], f'127.0.0.1:{device.PORTS["go_api"]}')
        for config in [main, fallback]:
            self.assertEqual(config["dns"]["enhanced-mode"], "normal")
            self.assertTrue(config["dns"]["use-hosts"])
            self.assertFalse(config["dns"]["use-system-hosts"])
            self.assertFalse(config["dns"]["ipv6"])
            self.assertFalse(config["geo-auto-update"])
            self.assertEqual(config["dns"]["fallback"], [])
            for field in ["nameserver", "default-nameserver"]:
                self.assertEqual(config["dns"][field], [f'127.0.0.1:{device.PORTS["reject"]}'])
            self.assertEqual(config["rules"], ["MATCH,REJECT"])
        with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
            device.backend_configuration("production")

    def test_lane_inventory_has_counterfactual_selection_and_explicit_role_paths(self):
        lanes = {lane.name: lane for lane in device.lanes()}
        self.assertEqual(set(lanes), {"fallback-needed", "main-qualified", "forced-domain", "explicit-direct", "required-geoip"})
        self.assertEqual((lanes["fallback-needed"].main, lanes["fallback-needed"].fallback), ("main", "fallback"))
        self.assertEqual((lanes["main-qualified"].main, lanes["main-qualified"].fallback), ("fallback", "main"))
        self.assertEqual(lanes["forced-domain"].cidrs, ())
        self.assertEqual(lanes["forced-domain"].domains, ("+.test",))
        self.assertEqual(lanes["explicit-direct"].direct, "fallback")
        self.assertEqual(lanes["explicit-direct"].cidrs, ("127.0.0.1/32",))
        self.assertTrue(lanes["required-geoip"].geoip)

    def test_candidate_configs_keep_normal_dns_and_never_treat_legacy_address_as_fakeip(self):
        for lane in device.lanes():
            config = device.candidate_configuration(lane)
            dns = config["dns"]
            self.assertEqual(dns["enhanced-mode"], "normal")
            self.assertFalse(dns["use-hosts"])
            self.assertFalse(dns["use-system-hosts"])
            self.assertFalse(dns["ipv6"])
            self.assertTrue(dns["fallback-lazy-query"])
            self.assertEqual(dns["nameserver"], [f'127.0.0.1:{device.PORTS[lane.main]}'])
            self.assertEqual(dns["fallback"], [f'127.0.0.1:{device.PORTS[lane.fallback]}'])
            self.assertEqual(dns["fallback-filter"]["ipcidr"], list(lane.cidrs))
            self.assertEqual(dns["fallback-filter"]["domain"], list(lane.domains))
            self.assertEqual(dns["fallback-filter"]["geoip"], lane.geoip)
            self.assertNotIn("fake-ip-range", dns)
            self.assertEqual(config["proxy-groups"], [{"name": "fallback-check", "type": "select", "proxies": ["DIRECT"]}])
            self.assertEqual(config["rules"], ["MATCH,REJECT"])
            self.assertEqual(config["profile"], {"store-selected": False, "store-fake-ip": False})
            self.assertEqual(dns.get("direct-nameserver", []), [f'127.0.0.1:{device.PORTS[lane.direct]}'] if lane.direct else [])

    def test_legacy_command_keeps_existing_case_and_mandatory_arguments(self):
        for case in ["ready", "dns-udp", "dns-tcp"]:
            command = device.legacy_arguments("/tmp/fixture/packet-probe", "127.0.0.1:18535", case)
            self.assertEqual(command[:2], ["/tmp/fixture/packet-probe", "client"])
            options = dict(zip(command[2::2], command[3::2]))
            self.assertEqual(options["--case"], case)
            self.assertEqual(options["--family"], "ipv4")
            self.assertEqual(options["--dns-server"], "127.0.0.1:18535")
            self.assertEqual(options["--timeout-ms"], "5000")
            for key in ["--tcp-port", "--udp-port", "--udp-port2"]:
                self.assertGreater(int(options[key]), 0)
        with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
            device.legacy_arguments("/tmp/fixture/packet-probe", "8.8.8.8:53", "dns-udp")

    def test_legacy_evidence_requires_supervisor_success_and_preserves_nonexact_ip_limit(self):
        result = device.validate_legacy(legacy_result(), "dns-udp")
        self.assertFalse(result["exact_answer_ip_observed"])
        self.assertEqual(result["question"], {"name": "one.tproxy.test", "type": "A", "class": "IN"})
        self.assertEqual(result["address_assertion"], "198.18/16 with host offset at least four")
        for wrong in [legacy_result(packets=0), legacy_result(bytes=True), legacy_result(case="dns-tcp")]:
            with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
                device.validate_legacy(wrong, "dns-udp")
        with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
            device.validate_legacy(completed(code=1, stdout=legacy_result().stdout), "dns-udp")

    def test_health_spec_uses_single_member_group_and_an_encoded_synthetic_head_target(self):
        spec = device.health_spec()
        self.assertEqual(spec["address"], f'127.0.0.1:{device.PORTS["rust_api"]}')
        self.assertEqual(spec["method"], "GET")
        self.assertTrue(spec["path"].startswith("/group/fallback-check/delay?"))
        self.assertIn("timeout=5000", spec["path"])
        self.assertIn("expected=405", spec["path"])
        self.assertIn("health.fallback.test", spec["path"])
        self.assertIn("%3A", spec["path"])
        self.assertEqual(spec["expected_status"], 200)
        self.assertEqual(spec["timeout_ms"], 5000)
        self.assertEqual(spec["mode"], "complete")
        self.assertLessEqual(spec["max_body_bytes"], 4096)

    def test_health_result_accepts_zero_ms_but_requires_complete_exact_single_member_json(self):
        peer = f'127.0.0.1:{device.PORTS["rust_api"]}'
        observed = device.validate_health(http_report(), peer)
        self.assertEqual(observed["direct_delay_ms"], 0)
        self.assertFalse(observed["remote_head_status_observed"])
        for body in [b'{"DIRECT":true}', b'{"DIRECT":-1}', b'{"DIRECT":65536}', b'{"DIRECT":0,"other":1}', b'{"DIRECT":0}junk']:
            with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
                device.validate_health(http_report(body), peer)
        for change in [{"verified": False}, {"status": 503}, {"bytes": 4097}, {"peer": "127.0.0.2:18534"}, {"bytes": 99}]:
            report = http_report()
            report.update(change)
            with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
                device.validate_health(report, peer)

    def test_resource_posture_rejects_unexpected_or_duplicate_database_aliases(self):
        self.assertFalse(device.resource_posture(["config.yaml"], False)["database_present"])
        self.assertTrue(device.resource_posture(["config.yaml", "geoip.metadb"], True)["database_present"])
        for entries, required in [(["Country.mmdb"], False), (["GEOIP.DB"], False), ([], True), (["geoip.metadb", "Country.mmdb"], True)]:
            with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
                device.resource_posture(entries, required)

    def test_missing_database_test_mode_and_runtime_failure_require_observed_exit_status(self):
        self.assertEqual(device.validate_startup(completed(stdout="configuration OK\n"), True, "/tmp/owned/run")["exit_code"], 0)
        record = device.validate_startup(completed(code=1, stderr="initializing GEOIP resources: cannot open GeoIP database\n"), False, "/tmp/owned/run")
        self.assertEqual(record["exit_code"], 1)
        self.assertTrue(record["exit_status_observed"])
        for result in [completed(), completed(code=1, stderr="binding required listener"), completed(code=1, stderr="initializing GEOIP resources /tmp/owned/run")]:
            with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
                device.validate_startup(result, False, "/tmp/owned/run")

    def test_term_evidence_never_invents_an_unobserved_exit_code(self):
        process = mock.Mock()
        process.pid = 123
        process.alive.side_effect = [True, False]
        process.namespace.run.return_value = completed()
        record = device.stop_owned(process)
        self.assertTrue(record["identity_verified"])
        self.assertTrue(record["term_sent"])
        self.assertTrue(record["exited"])
        self.assertIsNone(record["exit_code"])
        self.assertFalse(record["exit_status_observed"])
        process.namespace.run.assert_called_once_with(["kill", "-TERM", "123"])

    def test_an_already_dead_or_failed_signal_process_is_not_claimed_as_gracefully_stopped(self):
        for alive, signal in [(False, completed()), (True, completed(code=1))]:
            process = mock.Mock()
            process.pid = 123
            process.alive.return_value = alive
            process.namespace.run.return_value = signal
            with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
                device.stop_owned(process)

    def test_cleanup_checks_parent_and_private_identity_even_after_namespace_cleanup_failure(self):
        target = mock.Mock(cleanup_ok=True)
        namespace = mock.Mock()
        identity = device.PrivateDirectory("/tmp/mihomo-rust-tproxy.abc", "1:2", "synthetic-token")
        with mock.patch.object(device.ui, "cleanup_namespace", side_effect=AssertionError("private failure")), \
             mock.patch.object(device.tun, "host_network_snapshot", return_value="parent") as snapshot, \
             mock.patch.object(device.tun, "cleanup_directory") as directory:
            result = device.cleanup_private(target, namespace, [], [], identity, "parent", RuntimeError("primary-private-message"))
        self.assertFalse(result["private_cleanup_complete"])
        self.assertTrue(result["primary_failure_preserved"])
        snapshot.assert_called_once_with(target)
        directory.assert_called_once_with(target, identity.path, identity.inode, identity.token, owner_written=True)

    def test_failed_namespace_cleanup_with_registered_processes_keeps_executables_for_recovery(self):
        target, namespace = mock.Mock(cleanup_ok=True), mock.Mock()
        identity = device.PrivateDirectory("/tmp/mihomo-rust-tproxy.abc", 123, "token")
        with mock.patch.object(device.ui, "cleanup_namespace", side_effect=AssertionError("private failure")), \
             mock.patch.object(device.tun, "host_network_snapshot", return_value="parent"), \
             mock.patch.object(device.tun, "cleanup_directory") as cleanup:
            result = device.cleanup_private(target, namespace, [mock.Mock()], [], identity, "parent", RuntimeError("primary"))
        self.assertFalse(result["private_cleanup_complete"])
        self.assertTrue(result["primary_failure_preserved"])
        cleanup.assert_not_called()

    def test_cleanup_failure_without_primary_remains_a_failure_and_foreign_parent_is_not_accepted(self):
        target, namespace = mock.Mock(cleanup_ok=True), mock.Mock()
        identity = device.PrivateDirectory("/tmp/mihomo-rust-tproxy.abc", "1:2", "token")
        with mock.patch.object(device.ui, "cleanup_namespace"), \
             mock.patch.object(device.tun, "host_network_snapshot", return_value="changed"), \
             mock.patch.object(device.tun, "cleanup_directory") as cleanup:
            with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
                device.cleanup_private(target, namespace, [], [], identity, "original")
            cleanup.assert_called_once()

    def test_namespace_preparation_changes_only_the_private_loopback_link(self):
        namespace = mock.Mock()
        device.prepare_private_namespace(namespace, "/tmp/mihomo-rust-tproxy.abc")
        namespace.run.assert_called_once_with(["ip", "link", "set", "lo", "up"])
        self.assertEqual(namespace._tun_timer, "/tmp/mihomo-rust-tproxy.abc/timer")

    def test_dns_probe_reuses_existing_codec_and_one_five_second_functional_attempt(self):
        namespace = mock.Mock()
        with mock.patch.object(device.tun, "foreground", return_value=legacy_result()) as foreground:
            result = device.probe_dns(namespace, "/tmp/mihomo-rust-tproxy.abc", device.PORTS["rust_dns"], "dns-udp", [], [], "once")
        self.assertFalse(result["exact_answer_ip_observed"])
        foreground.assert_called_once()
        command = foreground.call_args.args[1]
        self.assertEqual(command[0], "/tmp/mihomo-rust-tproxy.abc/packet-probe")
        self.assertEqual(command[command.index("--case") + 1], "dns-udp")
        self.assertEqual(foreground.call_args.kwargs["timeout"], 5)

    def test_functional_lane_has_one_udp_one_tcp_and_one_http_request_without_retries(self):
        namespace = mock.Mock()
        with mock.patch.object(device, "probe_dns", return_value={"passed": True}) as dns, \
             mock.patch.object(device.ui, "remote_request", return_value=http_report()) as request:
            result = device.functional_checks(namespace, "/tmp/mihomo-rust-tproxy.abc", "lane", [], [])
        self.assertEqual(set(result), {"dns-udp", "dns-tcp", "direct-health"})
        self.assertEqual([call.args[3] for call in dns.call_args_list], ["dns-udp", "dns-tcp"])
        self.assertEqual(request.call_count, 1)
        with mock.patch.object(device, "probe_dns", side_effect=AssertionError("private-primary")) as dns, \
             mock.patch.object(device.ui, "remote_request") as request:
            with self.assertRaises(AssertionError):
                device.functional_checks(namespace, "/tmp/mihomo-rust-tproxy.abc", "lane", [], [])
        self.assertEqual(dns.call_count, 1)
        request.assert_not_called()

    def test_reports_separate_go_baseline_rust_policy_and_legacy_probe_limits(self):
        go = {"dns-udp": {"passed": True}, "dns-tcp": {"passed": True}, "head-version": {"status": 405}}
        lanes = {lane.name: {"dns-udp": {"passed": True}, "dns-tcp": {"passed": True}, "direct-health": {"passed": True}} for lane in device.lanes()}
        startup = {"test-mode-missing-geoip": {"exit_code": 0, "exit_status_observed": True}, "runtime-missing-geoip": {"exit_code": 1, "exit_status_observed": True}}
        lifecycle = [{"identity_verified": True, "term_sent": True, "exited": True, "exit_code": None, "exit_status_observed": False}]
        cleanup = {"private_cleanup_complete": True, "parent_network_unchanged": True}
        report = device.build_report(go, lanes, startup, lifecycle, cleanup)
        self.assertEqual(report["scope"], "dns-fallback-cli-private-loopback-device")
        self.assertEqual(report["reference_commit"], device.REFERENCE_COMMIT)
        self.assertIn("go-baseline", report)
        self.assertIn("rust-cli", report)
        self.assertIn("rust-policy", report)
        self.assertFalse(report["claims"]["full_target_differential"])
        self.assertFalse(report["claims"]["production_or_lan_validation"])
        self.assertFalse(report["claims"]["legacy_exact_answer_ip"])
        missing = copy.deepcopy(lanes)
        missing.pop("forced-domain")
        with self.assertRaises((ValueError, AssertionError, device.shared.InteropError)):
            device.build_report(go, missing, startup, lifecycle, cleanup)


if __name__ == "__main__":
    unittest.main()
