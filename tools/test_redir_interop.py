"""Local redir acceptance contracts; no privileged/kernel interception claims."""
import importlib.util
import hashlib
from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location("redir_under_test", Path(__file__).with_name("redir_interop.py"))
subject = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = subject
SPEC.loader.exec_module(subject)


class ConfigurationTests(unittest.TestCase):
    def test_config_activates_only_redir_pair_and_keeps_strict_source_rules(self):
        for lane in ["direct", "proxy"]:
            config = json.loads(subject.candidate_config(lane))
            self.assertEqual(config["redir-port"], subject.REDIR_PORT)
            self.assertEqual(config["tproxy-port"], 0)
            self.assertNotIn("tun", config)
            self.assertTrue(config["ipv6"])
            self.assertEqual(config["authentication"], ["fixture:synthetic-only"])
            self.assertIn(f"SRC-IP-CIDR,{subject.shared.CLIENT6}/128,TEST", config["rules"])
            self.assertEqual(config["rules"][-1], "MATCH,REJECT")

    def test_nft_separates_tcp_nat_and_udp_tproxy_with_uid_and_family_guards(self):
        rules = subject.nft_rules()
        for family in [4, 6]:
            ip = "ip" if family == 4 else "ip6"
            redirected = next(line for line in rules.splitlines() if f"counter name redirect{family}tcp" in line)
            self.assertIn(f"meta skuid {subject.shared.CLIENT_UID}", redirected)
            self.assertIn(f"{ip} daddr", redirected)
            self.assertIn("meta l4proto tcp", redirected)
            self.assertIn(f"redirect to :{subject.REDIR_PORT}", redirected)
            ingress = next(line for line in rules.splitlines() if f"counter name ingress{family}udp" in line)
            self.assertIn('iifname "lo"', ingress)
            self.assertIn("meta l4proto udp", ingress)
            self.assertIn(f"tproxy {ip} to :{subject.REDIR_PORT}", ingress)
        self.assertNotIn("tproxy ip to :18080", rules)
        self.assertNotIn("flush ruleset", rules)
        self.assertEqual(rules.count("type nat hook output"), 2)
        nat_only = subject.nft_rules(udp_nat=True)
        self.assertNotIn(" tproxy ", nat_only)
        self.assertNotIn("meta mark set", nat_only)
        self.assertIn("redirect4udp", nat_only)
        self.assertIn("redirect6udp", nat_only)

    def test_case_batch_covers_both_families_protocol_prefix_and_existing_wire_cases(self):
        cases = subject.matrix()
        self.assertEqual(len(cases), 22)
        for family in ["ipv4", "ipv6"]:
            names = {case.name for case in cases if case.family == family}
            self.assertTrue({"tcp-bulk", "tcp-server-first", "tcp-half-close", "tcp-protocol-prefix",
                             "udp-empty", "udp-large", "udp-repeat", "udp-two-targets", "udp-two-clients"} <= names)
        self.assertTrue({"fake-tcp", "fake-alias", "unknown-fake-tcp", "unknown-fake-udp"}
                        <= {case.name for case in cases})
        args = subject.shared.client_arguments("/tmp/probe", cases[0])
        self.assertEqual(args[args.index("--timeout-ms") + 1], "5000")


class EvidenceTests(unittest.TestCase):
    def counters(self, *, udp_nat=False):
        return {"nftables": [{"counter": {"family": "inet", "table": subject.TABLE,
                                          "name": name, "packets": 2}}
                             for name in subject.counter_names(udp_nat)]}

    def test_kernel_counter_evidence_requires_every_exact_owned_counter(self):
        document = self.counters()
        expected = dict.fromkeys(subject.counter_names(), 2)
        self.assertEqual(subject.parse_counters(json.dumps(document)), expected)
        for entries in [document["nftables"][:-1], document["nftables"] * 2,
                        [dict(document["nftables"][0], counter={"family": "ip", "table": subject.TABLE,
                                                               "name": subject.counter_names()[0], "packets": 2})]]:
            with self.subTest(entries=entries), self.assertRaises(subject.InteropError):
                subject.parse_counters(json.dumps({"nftables": entries}))
        with self.assertRaises(subject.InteropError):
            subject.check_counters(expected, expected)
        subject.check_counters(expected, {key: value + 1 for key, value in expected.items()})

    def test_prefix_probe_and_origin_require_two_exact_payloads_with_lane_source(self):
        case = subject.shared.Case("ipv6", "tcp-protocol-prefix")
        rows = [{"event": "tcp", "source": subject.shared.ORIGIN6, "source_port": 32123 + index,
                 "bytes": len(payload), "hash": subject.tun.payload_hash(payload), "unknown": False}
                for index, payload in enumerate(subject.PREFIX_PAYLOADS)]
        record = {"status": "passed", "case": case.name, "family": case.family,
                  "bytes": sum(map(len, subject.PREFIX_PAYLOADS)), "packets": 2}
        subject.parse_result(json.dumps(record), 0, case, "rust")
        subject.check_origin(rows, case, "proxy", observed_empty=False)
        for changed in [rows[:1], rows + rows[:1], [dict(rows[0], source=subject.shared.CLIENT6), rows[1]],
                        [dict(rows[0], hash="0" * 16), rows[1]]]:
            with self.subTest(changed=changed), self.assertRaises(subject.InteropError):
                subject.check_origin(changed, case, "proxy", observed_empty=False)
        with self.assertRaises(subject.InteropError):
            subject.parse_result(json.dumps(dict(record, packets=1)), 0, case, "rust")

    def test_udp_nat_timeout_is_only_an_observation_when_fixture_and_kernel_path_are_proved(self):
        result = subprocess.CompletedProcess([], 1, '{"status":"failed","reason":"client UDP reply missing"}', "")
        observation = subject.nat_observation(result, [], identities_verified=True, redirected=1)
        self.assertEqual(observation["status"], "observed")
        self.assertFalse(observation["supported"])
        for changes in [{"identities_verified": False}, {"redirected": 0}]:
            with self.subTest(changes=changes), self.assertRaises(subject.InteropError):
                subject.nat_observation(result, [], **dict({"identities_verified": True, "redirected": 1}, **changes))
        with self.assertRaises(subject.InteropError):
            subject.nat_observation(subprocess.CompletedProcess([], 124, result.stdout, ""), [],
                                    identities_verified=True, redirected=1)

    def test_startup_assertion_needs_exit1_context_and_addrinuse(self):
        case = subject.startup_cases()[0]
        good = subprocess.CompletedProcess([], 1, "", case.context + ": Address already in use (os error 98)")
        subject.check_startup_failure(good, case)
        for code, message in [(0, good.stderr), (124, good.stderr), (1, "other: os error 98"),
                              (1, case.context + ": os error 13")]:
            with self.subTest(code=code, message=message), self.assertRaises(subject.InteropError):
                subject.check_startup_failure(subprocess.CompletedProcess([], code, "", message), case)

    def test_whole_lane_ledger_catches_between_case_traffic_and_only_allows_go_empty_difference(self):
        rows = []
        for case in subject.matrix():
            if case.family != "ipv4":
                continue
            expected = [("tcp", len(payload), subject.tun.payload_hash(payload)) for payload in subject.PREFIX_PAYLOADS] \
                if case.name == "tcp-protocol-prefix" else subject.tun.expected_origin(case)
            rows.extend({"event": event, "bytes": size, "hash": digest, "source": subject.shared.RELAY_ORIGIN4,
                         "source_port": 32000 + len(rows) + index} for index, (event, size, digest) in enumerate(expected))
        subject.check_lane_ledger(rows, "rust", "ipv4", "direct")
        subject.check_lane_ledger(rows, "go", "ipv4", "direct")
        without_empty = [row for row in rows if (row["event"], row["bytes"]) != ("udp", 0)]
        subject.check_lane_ledger(without_empty, "go", "ipv4", "direct")
        for changed in [rows + rows[:1], rows[1:], [dict(rows[0], source_port=0)] + rows[1:]]:
            with self.subTest(changed=changed), self.assertRaises(subject.InteropError):
                subject.check_lane_ledger(changed, "go", "ipv4", "direct")
        with self.assertRaises(subject.InteropError):
            subject.check_lane_ledger(without_empty, "rust", "ipv4", "direct")

    def test_term_ready_then_exact_completion_and_zero_application_bytes(self):
        family = "ipv4"
        ready = {"status": "ready", "case": "tcp-wait-close", "family": family,
                 "source": f"{subject.shared.CLIENT4}:32123", "destination": f"{subject.shared.ORIGIN4}:18080",
                 "sent_bytes": len(subject.DROP_MARKER)}
        complete = {"status": "passed", "case": "tcp-wait-close", "family": family, "bytes": 0, "packets": 1}
        text = json.dumps(ready) + "\n" + json.dumps(complete) + "\n"
        self.assertEqual(subject.parse_term_ready(json.dumps(ready) + "\n", family), (subject.shared.CLIENT4, 32123))
        subject.check_term_result(subprocess.CompletedProcess([], 0, text, ""), family, ready)
        for stdout, code in [(json.dumps(complete), 0), (text + "{}\n", 0),
                             (text.replace('"bytes": 0', '"bytes": 1'), 0),
                             (text.replace('"bytes": 0', '"bytes": false'), 0), (text, 124)]:
            with self.subTest(stdout=stdout, code=code), self.assertRaises(subject.InteropError):
                subject.check_term_result(subprocess.CompletedProcess([], code, stdout, ""), family, ready)


class OwnedLifecycleTests(unittest.TestCase):
    def test_private_fixture_drains_owned_processes_and_preserves_primary_error_on_cleanup_failure(self):
        original = subject.InteropError("original probe failure")
        device = Mock(deadline=100, cleanup_ok=True)
        device.run.return_value = SimpleNamespace(stdout="net:[41]\n")
        namespace = SimpleNamespace(run=Mock(), close=Mock())
        process = SimpleNamespace(stop=Mock(side_effect=OSError("owned cleanup failed")))
        with patch.object(subject.shared, "Namespace", return_value=namespace), \
                patch.object(subject.shared, "loopback_commands", return_value=[]), \
                patch.object(subject.shared, "fib_expectations", return_value=[]), \
                patch.object(subject.tun, "wait_namespace_empty") as empty, patch.object(subject, "emit") as emit:
            with self.assertRaises(subject.InteropError) as result:
                with subject.fixture(device, "/tmp/mihomo-rust-tproxy.Test123", "test") as state:
                    state.processes.append(process)
                    state.logs.append("/tmp/private/test.log")
                    raise original
        self.assertIs(result.exception, original)
        process.stop.assert_called_once()
        empty.assert_called_once_with(namespace)
        namespace.close.assert_called_once()
        device.save_log.assert_called_once_with("/tmp/private/test.log")
        self.assertFalse(device.cleanup_ok)
        self.assertEqual(emit.call_args.kwargs["status"], "failed")

    def test_backend_uses_the_existing_uid_allowlist_without_new_directory_names(self):
        root = "/tmp/mihomo-rust-tproxy.Test123"
        state = SimpleNamespace(directory=root, namespace=object(), device=Mock(), logs=[], processes=[])
        with patch.object(subject.tun, "spawn") as spawn:
            subject.application(state, "rust", "rust-redir-startup-backend", "synthetic", backend=True)
        arguments = spawn.call_args.args[1]
        self.assertEqual(arguments, [root + "/go", "-d", root + "/rust-backend"])
        wrapped = subject.shared.uid_arguments(root + "/probe", "backend", arguments)
        self.assertEqual(wrapped[:5], [root + "/probe", "as-user", "--role", "backend", "--"])
        self.assertEqual(spawn.call_args.kwargs, {"role": "backend"})

    def test_each_lane_origin_keeps_same_ports_600_seconds_and_unique_log(self):
        root = "/tmp/mihomo-rust-tproxy.Test123"
        state = SimpleNamespace(directory=root, namespace=object(), device=Mock(), logs=[], processes=[])
        with patch.object(subject.tun, "spawn", side_effect=lambda *args, **options: object()) as spawn, \
                patch.object(subject.tun, "wait_origin") as ready:
            subject.origins(state, "rust-redir-direct")
            subject.origins(state, "rust-redir-proxy")
        self.assertEqual(len(set(state.logs)), 4)
        self.assertEqual(ready.call_count, 4)
        for call in spawn.call_args_list:
            arguments = call.args[1]
            self.assertEqual(arguments[arguments.index("--duration-seconds") + 1], "600")
            self.assertEqual(arguments[arguments.index("--tcp-port") + 1], str(subject.shared.TCP_PORT))
            self.assertEqual(arguments[arguments.index("--udp-port") + 1], str(subject.shared.ORIGIN_UDP_PORT))

    def test_startup_runner_performs_five_single_attempts_checks_occupants_and_released_connect(self):
        root = "/tmp/mihomo-rust-tproxy.Test123"
        state = SimpleNamespace(directory=root, namespace=SimpleNamespace(run=Mock(return_value=SimpleNamespace(stdout="header\n"))),
                                device=Mock(), processes=[], logs=[])
        @contextmanager
        def fixture(*args, **options):
            self.assertFalse(options["install_rules"])
            yield state
        attempts, releases = [], []
        def foreground(namespace, arguments, stem, owned, logs, **options):
            if arguments[0] == root + "/rust":
                case = next(case for case in subject.startup_cases() if stem.endswith("/" + case.name))
                attempts.append(case.name)
                self.assertEqual(options, {"timeout": 8})
                return subprocess.CompletedProcess(arguments, 1, "", case.context + ": os error 98")
            releases.append(stem)
            self.assertEqual(options, {"timeout": 1})
            return subprocess.CompletedProcess(arguments, 1, '{"status":"failed","reason":"listener is not ready"}', "")
        with patch.object(subject, "fixture", side_effect=fixture), \
                patch.object(subject, "origins", return_value=({}, {})), \
                patch.object(subject, "application", return_value=object()), \
                patch.object(subject.tun, "wait_ready"), \
                patch.object(subject, "listener_snapshot", return_value={}) as occupied, \
                patch.object(subject.tun, "foreground", side_effect=foreground), patch.object(subject, "emit"):
            self.assertEqual(subject.run_startup(state.device, root), 5)
        self.assertEqual(attempts, [case.name for case in subject.startup_cases()])
        self.assertEqual(len(set(releases)), 5)
        self.assertEqual(occupied.call_count, 6)
        configs = [json.loads(call.args[1]) for call in state.device.write.call_args_list]
        self.assertEqual(len(configs), 5)
        self.assertTrue(all(config["mixed-port"] == subject.TEMPORARY_PORT and config["tproxy-port"] == 0 for config in configs))
        self.assertEqual({config["bind-address"] for config in configs}, {subject.shared.ORIGIN4, subject.shared.ORIGIN6})


class TermOwnershipTests(unittest.TestCase):
    def snapshot(self, *, inode=777, state="08", start="100", argv=None, completed=False):
        running = SimpleNamespace(pid=42, binary="/tmp/rust", argv=b"/tmp/rust\0-d\0/tmp/config\0", uid=None, started="100")
        ready = {"status": "ready", "case": "tcp-wait-close", "family": "ipv4",
                 "source": f"{subject.shared.CLIENT4}:32123", "destination": f"{subject.shared.ORIGIN4}:18080",
                 "sent_bytes": len(subject.DROP_MARKER)}
        stat = ("42 (a b) c) S " + " ".join(["0"] * 18 + [start])).encode()
        fd = b"lrwx------ 1 root root 64 x 7 -> socket:[777]\n"
        table = ("header\n0: 0100007F:" + f"{subject.REDIR_PORT:04X}" + " "
                 + subject.kernel_ip(subject.shared.CLIENT4) + f":{32123:04X} {state} 0 0 0 0 0 {inode}\n").encode()
        output = json.dumps(ready).encode() + b"\n"
        result = subprocess.CompletedProcess([], 1 if completed else 0,
                                             stat + b"\0" + (running.argv if argv is None else argv) + b"\0"
                                             + fd + b"\0" + table + b"\0" + output)
        namespace = SimpleNamespace(inode=202, run=Mock(return_value=result))
        fixture = SimpleNamespace(namespace=namespace)
        command = SimpleNamespace(status="/tmp/status", stdout="/tmp/stdout")
        return fixture, running, command, ready

    def test_term_needs_ready_no_status_and_accepted_inode_under_exact_process_identity(self):
        fixture, running, command, ready = self.snapshot()
        self.assertEqual(subject.accepted_ready_snapshot(fixture, running, command, "ipv4"), ready)
        call = fixture.namespace.run.call_args
        self.assertEqual(call.kwargs, {"binary": True, "check": False, "timeout": 5})
        script = call.args[0][2]
        self.assertIn("cd -P /proc/42", script)
        self.assertIn('test "$start" = 100', script)
        self.assertIn("test ! -f /tmp/status", script)
        self.assertLess(script.index("test ! -f /tmp/status"), script.index("dd if=/tmp/stdout"))

    def test_unowned_or_not_half_closed_socket_cannot_trigger_term(self):
        for changes in [{"inode": 999}, {"state": "01"}, {"state": "0A"}]:
            with self.subTest(changes=changes):
                fixture, running, command, _ = self.snapshot(**changes)
                self.assertIsNone(subject.accepted_ready_snapshot(fixture, running, command, "ipv4"))
        for changes in [{"start": "101"}, {"argv": b"foreign\0"}, {"completed": True}]:
            with self.subTest(changes=changes), self.assertRaises(subject.InteropError):
                fixture, running, command, _ = self.snapshot(**changes)
                subject.accepted_ready_snapshot(fixture, running, command, "ipv4")

    def term_fixture(self, *, alive=(True, False), code=0, argv=None):
        state, running, _, _ = self.snapshot()
        running.alive = Mock(side_effect=alive)
        running.stop = Mock()
        state.processes = [running]
        stat = ("42 (probe) S " + " ".join(["0"] * 18 + ["100"])).encode()
        state.namespace.run.return_value = subprocess.CompletedProcess([], code,
                                                                       stat + b"\0" + (running.argv if argv is None else argv))
        return state, running

    def test_snapshot_then_self_exit_cannot_be_reported_as_term_pass(self):
        state, running = self.term_fixture(alive=(False,))
        state.directory, state.logs, state.device = "/tmp/mihomo-rust-tproxy.Test123", [], Mock()
        @contextmanager
        def fixture(*args, **options):
            yield state
        def application(*args, **options):
            if running not in state.processes:
                state.processes.append(running)
            return running
        ready = {"destination": f"{subject.shared.ORIGIN4}:18080"}
        with patch.object(subject, "fixture", side_effect=fixture), \
                patch.object(subject, "origins", return_value=({"ipv4": SimpleNamespace(alive=lambda: True)}, {"ipv4": "/tmp/ledger"})), \
                patch.object(subject, "application", side_effect=application), patch.object(subject.tun, "wait_ready"), \
                patch.object(subject.tun, "read_records", return_value=[]), \
                patch.object(subject, "counters", side_effect=[dict.fromkeys(subject.counter_names(), index) for index in [0, 1, 0, 1]]), \
                patch.object(subject, "start_term_probe", return_value=object()), \
                patch.object(subject, "accepted_ready_snapshot", return_value=ready) as snapshot, \
                patch.object(subject, "finish_term_probe", return_value=object()), patch.object(subject, "check_term_result"), \
                patch.object(subject, "assert_released"), patch.object(subject, "emit") as emit:
            with self.assertRaises(subject.InteropError):
                subject.run_term(state.device, state.directory)
        snapshot.assert_called_once()
        state.namespace.run.assert_not_called()
        running.stop.assert_not_called()
        self.assertFalse(any(call.kwargs.get("case") == "term-inflight-redir-drop" for call in emit.call_args_list))

    def test_dedicated_term_sends_once_and_records_signal_before_waiting_for_identity_disappearance(self):
        state, running = self.term_fixture()
        with patch.object(subject.time, "monotonic", side_effect=[10.0, 10.1, 10.2]), patch.object(subject, "emit") as emit:
            evidence = subject.terminate_owned(state, running)
        self.assertEqual(evidence, {"signal_sent": True, "term_identity_release_seconds": 0.2})
        self.assertEqual(state.processes, [])
        running.stop.assert_not_called()
        running.alive.assert_called()
        state.namespace.run.assert_called_once()
        script = state.namespace.run.call_args.args[0][2]
        self.assertIn("kill -TERM 42", script)
        self.assertNotIn("-KILL", script)
        self.assertLess(script.index('test "$start" = 100'), script.index("kill -TERM 42"))
        self.assertLess(script.index("sha256sum cmdline"), script.index("kill -TERM 42"))
        self.assertEqual(emit.call_args.kwargs["signal_sent"], True)

    def test_no_successful_signal_or_mismatched_identity_never_enters_pass_wait(self):
        for changes in [{"code": 1}, {"argv": b"foreign\0"}]:
            with self.subTest(changes=changes):
                state, running = self.term_fixture(**changes)
                with patch.object(subject.time, "monotonic", return_value=10), patch.object(subject, "emit") as emit:
                    with self.assertRaises(subject.InteropError):
                        subject.terminate_owned(state, running)
                self.assertEqual(running.alive.call_count, 1)
                self.assertEqual(state.processes, [running])
                running.stop.assert_not_called()
                emit.assert_not_called()

    def test_live_identity_timeout_fails_without_kill_upgrade_or_losing_cleanup_ownership(self):
        state, running = self.term_fixture(alive=(True, True, True))
        with patch.object(subject.time, "monotonic", side_effect=[10.0, 10.1, 10.2, 15.1]), \
                patch.object(subject.time, "sleep"), patch.object(subject, "emit"):
            with self.assertRaises(subject.InteropError):
                subject.terminate_owned(state, running)
        self.assertEqual(state.processes, [running])
        state.namespace.run.assert_called_once()
        running.stop.assert_not_called()

    def test_remote_pre_signal_guards_run_before_mocked_kill_with_real_local_shell(self):
        # Execute the actual shell checks against a synthetic proc tree. kill
        # is a local recording function: no signal or namespace operation occurs.
        for mismatch in [None, "argv", "start"]:
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                proc = root / "proc"
                task = proc / "42"
                (task / "ns").mkdir(parents=True)
                (proc / "self/ns").mkdir(parents=True)
                (task / "exe").symlink_to("/tmp/rust")
                (task / "ns/net").symlink_to("net:[202]")
                (proc / "self/ns/net").symlink_to("net:[202]")
                state, running = self.term_fixture()
                argv = b"foreign\0" if mismatch == "argv" else running.argv
                (task / "cmdline").write_bytes(argv)
                (task / "stat").write_text("42 (probe) S " + " ".join(["0"] * 18 + ["101" if mismatch == "start" else "100"]))
                sent = root / "signal-sent"
                def execute(arguments, **options):
                    script = arguments[2].replace("/proc/42", shlex.quote(str(task))).replace(
                        "/proc/self/ns/net", shlex.quote(str(proc / "self/ns/net")))
                    definitions = f'''kill() {{
 test "$1:$2" = '-TERM:42' || return 1
 printf sent > {shlex.quote(str(sent))}
}}
sha256sum() {{
 test "$1" = cmdline || return 1
 printf '%s  cmdline\\n' {hashlib.sha256(argv).hexdigest()}
}}
'''
                    return subprocess.run(["sh", "-s"], input=(definitions + script).encode(), capture_output=True,
                                          check=False, timeout=options["timeout"])
                state.namespace.run.side_effect = execute
                with patch.object(subject.time, "monotonic", return_value=10), patch.object(subject, "emit"):
                    if mismatch is None:
                        self.assertTrue(subject.terminate_owned(state, running)["signal_sent"])
                    else:
                        with self.assertRaises(subject.InteropError):
                            subject.terminate_owned(state, running)
                self.assertEqual(sent.exists(), mismatch is None)
                running.stop.assert_not_called()


class EntryPointTests(unittest.TestCase):
    def arguments(self, root, phase="all"):
        return SimpleNamespace(ssh="synthetic", timeout=900, evidence_dir=Path(root) / "evidence", phase=phase,
                               go_binary=Path("/synthetic/go"), rust_binary=Path("/synthetic/rust"),
                               probe_binary=Path("/synthetic/probe"), timeout_binary=Path("/synthetic/timer"), go_only=False)

    def setup_main(self, patches, args):
        device = Mock(deadline=900, cleanup_ok=True)
        device.run.return_value = SimpleNamespace(stdout="/tmp/mihomo-rust-tproxy.Test123\n")
        patches.enter_context(patch.object(subject, "parse_arguments", return_value=args))
        patches.enter_context(patch.object(subject.shared, "Device", return_value=device))
        patches.enter_context(patch.object(subject.tun, "host_network_snapshot", return_value=["[]"]))
        patches.enter_context(patch.object(subject.tun, "directory_identity", return_value=123))
        cleanup = patches.enter_context(patch.object(subject.tun, "cleanup_directory"))
        emit = patches.enter_context(patch.object(subject, "emit"))
        return device, cleanup, emit

    def test_all_phase_runs_both_candidates_and_real_policy_runners_but_not_udp_nat_diagnostic(self):
        with tempfile.TemporaryDirectory() as root, ExitStack() as patches:
            args = self.arguments(root)
            device, cleanup, emit = self.setup_main(patches, args)
            matrix = patches.enter_context(patch.object(subject, "run_matrix", return_value=44))
            startup = patches.enter_context(patch.object(subject, "run_startup", return_value=5))
            term = patches.enter_context(patch.object(subject, "run_term", return_value=2))
            nat = patches.enter_context(patch.object(subject, "run_udp_nat"))
            subject.main()
        self.assertEqual([call.args[-1] for call in matrix.call_args_list], ["rust", "go"])
        startup.assert_called_once()
        term.assert_called_once()
        nat.assert_not_called()
        cleanup.assert_called_once()
        self.assertEqual(device.upload.call_count, 4)
        summary = next(call.kwargs for call in emit.call_args_list if call.kwargs.get("case") == "available-kernel-redir-acceptance")
        self.assertEqual((summary["functional_attempts"], summary["common_strict"], summary["rust_policy"],
                          summary["go_baseline_observations"], summary["udp_nat_diagnostics"]), (88, 76, 13, 6, 0))
        self.assertFalse(summary["udp_nat_supported"])

    def test_main_preserves_original_error_and_private_directory_when_owned_cleanup_failed(self):
        original = subject.InteropError("original kernel request failed")
        with tempfile.TemporaryDirectory() as root, ExitStack() as patches:
            args = self.arguments(root, "matrix")
            device, cleanup, emit = self.setup_main(patches, args)
            def fail(*args):
                device.cleanup_ok = False
                raise original
            matrix = patches.enter_context(patch.object(subject, "run_matrix", side_effect=fail))
            with self.assertRaises(subject.InteropError) as result:
                subject.main()
        self.assertIs(result.exception, original)
        matrix.assert_called_once()
        cleanup.assert_not_called()
        diagnostic = emit.call_args.kwargs
        self.assertEqual(diagnostic["case"], "redir-cleanup-incomplete-private-directory-preserved")
        self.assertEqual(diagnostic["status"], "failed")
        self.assertEqual(diagnostic["original_failure"], str(original))

    def test_cli_requires_explicit_artifacts_and_does_not_make_udp_nat_a_fallback(self):
        required = ["--ssh", "synthetic", "--go-binary", "/synthetic/go", "--probe-binary", "/synthetic/probe",
                    "--timeout-binary", "/synthetic/timer", "--go-only"]
        args = subject.parse_arguments(required)
        self.assertEqual((args.phase, args.timeout), ("matrix", 900))
        self.assertEqual(subject.parse_arguments(required + ["--phase", "udp-nat"]).phase, "udp-nat")
        with self.assertRaises(subject.InteropError):
            subject.parse_arguments(required + ["--phase", "term"])



class FamilyRegressionTests(unittest.TestCase):
    def test_family_configs_keep_same_ports_and_start_only_one_ipv6_origin(self):
        for protocol in ["tcp", "udp"]:
            config = json.loads(subject.family_config(protocol))
            self.assertEqual(config["redir-port"], subject.REDIR_PORT)
            self.assertEqual(config["tproxy-port"], 0)
            self.assertTrue(config["allow-lan"])
            self.assertEqual(config["bind-address"], "*")
            self.assertEqual(config["authentication"], ["fixture:synthetic-only"])
            self.assertEqual(config["mixed-port"], subject.shared.TCP_PORT if protocol == "tcp" else 0)
            self.assertEqual(config["dns"]["listen"], f"{subject.shared.RELAY4}:53" if protocol == "tcp"
                             else f"0.0.0.0:{subject.shared.UDP_PORT}")
            self.assertIn(f"SRC-IP-CIDR,{subject.shared.CLIENT6}/128,TEST", config["rules"])
        arguments = subject.family_origin_arguments("/tmp/probe")
        for key, value in {"--bind-ip": subject.shared.RELAY_ORIGIN6, "--tcp-port": "18080", "--udp-port": "18081",
                           "--udp-port2": "18082", "--dns-port": "0", "--duration-seconds": "600",
                           "--max-requests": "256", "--max-connections": "8"}.items():
            self.assertEqual(arguments[arguments.index(key) + 1], value)
        with self.assertRaises(subject.InteropError):
            subject.family_config("ipv4")

    def test_family_rules_use_client_uid_interception_and_root_same_port_address_dnat(self):
        rules = subject.family_nft_rules()
        self.assertNotIn("flush ruleset", rules)
        self.assertNotIn(subject.shared.ORIGIN4, rules)
        for name in subject.FAMILY_COUNTERS:
            self.assertIn(f"counter {name} {{}}", rules)
        tcp = next(line for line in rules.splitlines() if "counter name family6tcp_redirect" in line)
        self.assertIn(f"meta skuid {subject.shared.CLIENT_UID}", tcp)
        self.assertIn(f"ip6 daddr {subject.shared.ORIGIN6}", tcp)
        self.assertIn(f"tcp dport {subject.shared.TCP_PORT}", tcp)
        self.assertIn(f"redirect to :{subject.REDIR_PORT}", tcp)
        mark = next(line for line in rules.splitlines() if "counter name family6udp_mark" in line)
        ingress = next(line for line in rules.splitlines() if "counter name family6udp_ingress" in line)
        self.assertIn(f"meta skuid {subject.shared.CLIENT_UID}", mark)
        self.assertIn(f"meta mark set {subject.shared.MARK}", mark)
        self.assertIn(f"ip6 saddr {subject.shared.CLIENT6}", ingress)
        self.assertIn(f"meta mark {subject.shared.MARK}", ingress)
        self.assertIn(f"tproxy ip6 to :{subject.REDIR_PORT}", ingress)
        for protocol, port in [("tcp", subject.shared.TCP_PORT), ("udp", subject.shared.UDP_PORT)]:
            line = next(line for line in rules.splitlines() if f"counter name family6{protocol}_dnat" in line)
            self.assertIn("meta skuid 0", line)
            self.assertIn(f"ip6 daddr {subject.shared.ORIGIN6}", line)
            self.assertIn(f"{protocol} dport {port}", line)
            self.assertIn(f"dnat ip6 to [{subject.shared.RELAY_ORIGIN6}]:{port}", line)
        self.assertEqual(subject.family_route_command(), ["ip", "-6", "route", "add", "local",
                         subject.shared.RELAY_ORIGIN6 + "/128", "dev", "lo", "src", subject.shared.RELAY_ORIGIN6,
                         "table", subject.shared.ROOT_TABLE])

    def test_family_counters_require_exact_protocol_paths_without_unrelated_activity(self):
        before = dict.fromkeys(subject.FAMILY_COUNTERS, 0)
        document = {"nftables": [{"counter": {"family": "inet", "table": subject.TABLE, "name": name, "packets": 0}}
                                 for name in subject.FAMILY_COUNTERS]}
        self.assertEqual(subject.parse_counters(json.dumps(document), family=True), before)
        with self.assertRaises(subject.InteropError):
            subject.parse_counters(json.dumps(document))
        for protocol, active in [("tcp", {"family6tcp_redirect", "family6tcp_dnat"}),
                                 ("udp", {"family6udp_mark", "family6udp_ingress", "family6udp_dnat"})]:
            after = {name: int(name in active) for name in before}
            subject.check_family_counters(before, after, protocol)
            for changed in [before, dict(after, **{next(iter(active)): 0}),
                            dict(after, **{next(name for name in before if name not in active): 1}),
                            dict(after, **{next(iter(active)): -1}), {"foreign": 1}]:
                with self.subTest(protocol=protocol, changed=changed), self.assertRaises(subject.InteropError):
                    subject.check_family_counters(before, changed, protocol)
        for entries in [document["nftables"][:-1], document["nftables"] * 2,
                        [dict(row, counter=dict(row["counter"], table="foreign")) for row in document["nftables"]]]:
            with self.assertRaises(subject.InteropError):
                subject.parse_counters(json.dumps({"nftables": entries}), family=True)

    def test_family_ledger_requires_one_ready_and_exact_single_strict_ipv6_request(self):
        ready = {"event": "ready", "max_requests": 256, "max_tcp_workers": 8}
        for protocol, name in [("tcp", "tcp-server-first"), ("udp", "udp-large")]:
            event, size, digest = subject.tun.expected_origin(subject.shared.Case("ipv6", name))[0]
            record = {"event": event, "source": subject.shared.RELAY_ORIGIN6, "source_port": 32123,
                      "bytes": size, "hash": digest, "unknown": False}
            subject.check_family_origin([ready, record], protocol)
            for changed in [[ready], [ready, record, record], [record], [ready, dict(record, source=subject.shared.CLIENT6)],
                            [ready, dict(record, hash="0" * 16)], [ready, dict(record, bytes=size + 1)],
                            [dict(ready, max_requests=255), record], [ready, dict(record, status="failed")],
                            [ready, record, {"event": "foreign"}]]:
                with self.subTest(protocol=protocol, changed=changed), self.assertRaises(subject.InteropError):
                    subject.check_family_origin(changed, protocol)

    def socket_fixture(self, protocol):
        candidate, origin = object(), object()
        candidate_fds, origin_fds = {11, 12, 13, 14, 15}, {21, 22, 23}
        rows = {kind: [] for kind in ["tcp", "tcp6", "udp", "udp6"]}
        def row(kind, ip, port, inode):
            remote = "0" * (32 if kind.endswith("6") else 8)
            state = "0A" if kind.startswith("tcp") else "07"
            return f"0: {subject.kernel_ip(ip)}:{port:04X} {remote}:0000 {state} 0 0 0 0 0 {inode}\n"
        wildcard = subject.shared.TCP_PORT if protocol == "tcp" else subject.shared.UDP_PORT
        rows["tcp"].append(row("tcp", "0.0.0.0", wildcard, 11))
        if protocol == "udp":
            rows["udp"].append(row("udp", "0.0.0.0", wildcard, 14))
        rows["tcp6"] += [row("tcp6", "::", subject.REDIR_PORT, 12),
                          row("tcp6", subject.shared.RELAY_ORIGIN6, subject.shared.TCP_PORT, 21)]
        rows["udp6"] += [row("udp6", "::", subject.REDIR_PORT, 13),
                          row("udp6", subject.shared.RELAY_ORIGIN6, subject.shared.UDP_PORT, 22),
                          row("udp6", subject.shared.RELAY_ORIGIN6, subject.shared.UDP_PORT2, 23)]
        namespace = SimpleNamespace(run=Mock(side_effect=lambda command: SimpleNamespace(
            stdout="header\n" + "".join(rows[Path(command[-1]).name]))))
        state = SimpleNamespace(namespace=namespace)
        inodes = lambda namespace, process: candidate_fds if process is candidate else origin_fds
        return state, candidate, origin, rows, row, inodes

    def test_family_socket_evidence_proves_ipv4_only_wildcards_and_ipv6_same_port_origin(self):
        for protocol in ["tcp", "udp"]:
            state, candidate, origin, rows, row, inodes = self.socket_fixture(protocol)
            with patch.object(subject.startup, "process_socket_inodes", side_effect=inodes):
                snapshot = subject.family_socket_snapshot(state, candidate, origin, protocol)
            self.assertIn("candidate-wildcard-tcp", snapshot)
            self.assertIn("origin-tcp6", snapshot)
            self.assertIn("origin-udp6", snapshot)
            for change in ["missing-wildcard", "foreign-wildcard", "explicit-v4", "dual-stack", "ipv4-origin"]:
                with self.subTest(protocol=protocol, change=change):
                    state, candidate, origin, rows, row, inodes = self.socket_fixture(protocol)
                    wildcard = subject.shared.TCP_PORT if protocol == "tcp" else subject.shared.UDP_PORT
                    if change == "missing-wildcard": rows["tcp"].clear()
                    elif change == "foreign-wildcard": rows["tcp"] = [row("tcp", "0.0.0.0", wildcard, 99)]
                    elif change == "explicit-v4": rows["tcp"] = [row("tcp", subject.shared.RELAY4, wildcard, 11)]
                    elif change == "dual-stack":
                        kind = "tcp6" if protocol == "tcp" else "udp6"
                        rows[kind].append(row(kind, "::", wildcard, 15))
                    else: rows["tcp"].append(row("tcp", subject.shared.ORIGIN4, subject.shared.TCP_PORT, 21))
                    with patch.object(subject.startup, "process_socket_inodes", side_effect=inodes), self.assertRaises(subject.InteropError):
                        subject.family_socket_snapshot(state, candidate, origin, protocol)

    def test_family_post_snapshot_allows_one_owned_specific_udp_reply_and_keeps_listeners_stable(self):
        state, candidate, origin, rows, row, inodes = self.socket_fixture("udp")
        with patch.object(subject.startup, "process_socket_inodes", side_effect=inodes):
            before = subject.family_socket_snapshot(state, candidate, origin, "udp")
            rows["udp6"].append(row("udp6", subject.shared.ORIGIN6, subject.shared.UDP_PORT, 15))
            with self.assertRaises(subject.InteropError):
                subject.family_socket_snapshot(state, candidate, origin, "udp")
            # Other processes' specific origins on unrelated IPv6 addresses
            # are outside the candidate/original-target identity check.
            rows["udp6"].append(row("udp6", "2001:db8:2::9", subject.shared.UDP_PORT, 99))
            after = subject.family_socket_snapshot(state, candidate, origin, "udp", allow_specific_reply=True)
        self.assertEqual(after, before)
        self.assertNotIn("candidate-specific-reply", after)

    def test_family_specific_udp_reply_exception_rejects_every_other_identity_shape(self):
        for change in ["wildcard", "mapped-wildcard", "other-specific", "origin-specific", "duplicate", "foreign-inode", "connected-state", "connected-peer"]:
            with self.subTest(change=change):
                state, candidate, origin, rows, row, inodes = self.socket_fixture("udp")
                address = {"wildcard": "::", "mapped-wildcard": "::ffff:0.0.0.0",
                           "other-specific": subject.shared.CLIENT6, "origin-specific": subject.shared.RELAY_ORIGIN6}.get(
                               change, subject.shared.ORIGIN6)
                reply = row("udp6", address, subject.shared.UDP_PORT, 99 if change == "foreign-inode" else 15)
                if change == "connected-state":
                    reply = reply.replace(" 07 ", " 01 ")
                elif change == "connected-peer":
                    reply = reply.replace("0" * 32 + ":0000", subject.kernel_ip(subject.shared.CLIENT6) + ":1234")
                rows["udp6"].append(reply)
                if change == "duplicate":
                    inodes(state.namespace, candidate).add(16)
                    rows["udp6"].append(row("udp6", address, subject.shared.UDP_PORT, 16))
                with patch.object(subject.startup, "process_socket_inodes", side_effect=inodes), self.assertRaises(subject.InteropError):
                    subject.family_socket_snapshot(state, candidate, origin, "udp", allow_specific_reply=True)

    def runner(self, selection, failure=None):
        state = SimpleNamespace(device=Mock(), namespace=SimpleNamespace(run=Mock(return_value=SimpleNamespace(
            stdout="local synthetic dev lo src " + subject.shared.RELAY_ORIGIN6))),
            directory="/tmp/mihomo-rust-tproxy.Test123", processes=[], logs=[])
        candidate, origin = Mock(), Mock()
        candidate.alive.return_value = origin.alive.return_value = True
        entered, exited, attempts = [], [], []
        @contextmanager
        def fixture(*args, **options):
            self.assertFalse(options["install_rules"])
            entered.append(args[-1])
            try: yield state
            finally: exited.append(args[-1])
        def foreground(namespace, arguments, stem, processes, logs, **options):
            attempts.append(arguments)
            self.assertEqual(options, {"timeout": 30, "role": "client"})
            self.assertEqual(arguments[arguments.index("--timeout-ms") + 1], "5000")
            self.assertEqual(arguments[arguments.index("--target-ip") + 1], subject.shared.ORIGIN6)
            if failure is not None: raise failure
            return subprocess.CompletedProcess(arguments, 0, "{}", "")
        with ExitStack() as patches:
            patches.enter_context(patch.object(subject, "fixture", side_effect=fixture))
            patches.enter_context(patch.object(subject.tun, "spawn", return_value=origin))
            patches.enter_context(patch.object(subject.tun, "wait_origin"))
            patches.enter_context(patch.object(subject, "origins", side_effect=AssertionError("dual-family origins are forbidden")))
            patches.enter_context(patch.object(subject, "application", return_value=candidate))
            patches.enter_context(patch.object(subject.tun, "wait_ready"))
            patches.enter_context(patch.object(subject, "family_socket_snapshot", return_value={}))
            patches.enter_context(patch.object(subject, "counters", return_value=dict.fromkeys(subject.FAMILY_COUNTERS, 0)))
            patches.enter_context(patch.object(subject, "check_family_counters"))
            patches.enter_context(patch.object(subject, "check_family_origin"))
            patches.enter_context(patch.object(subject.tun, "read_records", return_value=[]))
            patches.enter_context(patch.object(subject, "parse_result", return_value={"status": "passed"}))
            patches.enter_context(patch.object(subject, "emit"))
            patches.enter_context(patch.object(subject, "stop"))
            patches.enter_context(patch.object(subject.tun, "foreground", side_effect=foreground))
            if failure is None:
                self.assertEqual(subject.run_family(state.device, state.directory, selection), 2 if selection == "all" else 1)
            else:
                with self.assertRaises(subject.InteropError) as caught:
                    subject.run_family(state.device, state.directory, selection)
                self.assertIs(caught.exception, failure)
        self.assertEqual(entered, exited)
        self.assertEqual(len(attempts), 2 if selection == "all" else 1)
        return attempts

    def test_family_runner_selects_each_old_case_once_and_keeps_independent_cleanup(self):
        for selection in ["tcp", "udp", "all"]:
            attempts = self.runner(selection)
            self.assertEqual([args[args.index("--case") + 1] for args in attempts],
                             ["tcp-server-first", "udp-large"] if selection == "all" else
                             ["tcp-server-first" if selection == "tcp" else "udp-large"])
        for selection in ["tcp", "udp"]:
            self.runner(selection, subject.InteropError("original functional failure"))

    def test_family_phase_is_rust_only_without_go_binary_and_does_not_claim_common_strict(self):
        command = ["--ssh", "synthetic", "--phase", "family", "--family-case", "tcp", "--rust-binary", "/synthetic/rust",
                   "--probe-binary", "/synthetic/probe", "--timeout-binary", "/synthetic/timer"]
        args = subject.parse_arguments(command)
        self.assertEqual((args.phase, args.family_case, args.go_binary), ("family", "tcp", None))
        for changed in [command + ["--go-only"], [value for value in command if value not in ["--rust-binary", "/synthetic/rust"]]]:
            with self.assertRaises(subject.InteropError): subject.parse_arguments(changed)
        with tempfile.TemporaryDirectory() as root, ExitStack() as patches:
            args = EntryPointTests().arguments(root, "family")
            args.family_case, args.go_binary = "tcp", None
            device, cleanup, emit = EntryPointTests().setup_main(patches, args)
            family = patches.enter_context(patch.object(subject, "run_family", return_value=1))
            for name in ["run_matrix", "run_startup", "run_term", "run_udp_nat"]:
                patches.enter_context(patch.object(subject, name, side_effect=AssertionError("unexpected non-family phase")))
            subject.main()
        family.assert_called_once_with(device, "/tmp/mihomo-rust-tproxy.Test123", "tcp")
        self.assertEqual(device.upload.call_count, 3)
        cleanup.assert_called_once()
        summary = next(call.kwargs for call in emit.call_args_list if call.kwargs.get("case") == "available-kernel-redir-acceptance")
        self.assertEqual(summary["candidates"], ["rust"])
        self.assertEqual((summary["functional_attempts"], summary["family_regressions"], summary["common_strict"],
                          summary["rust_policy"], summary["go_baseline_observations"]), (1, 1, 0, 0, 0))

if __name__ == "__main__":
    unittest.main()
