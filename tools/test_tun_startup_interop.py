"""Facility checks only; actual startup rollback needs the privileged runner."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location("tun_startup_under_test", Path(__file__).with_name("tun_startup_interop.py"))
subject = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = subject
SPEC.loader.exec_module(subject)


class StartupContractTests(unittest.TestCase):
    def test_runner_makes_exactly_three_startup_attempts_and_checks_two_released_ports(self):
        directory = "/tmp/mihomo-rust-tproxy.Test123"
        device = Mock(deadline=time.monotonic() + 60, cleanup_ok=True)
        device.run.return_value = SimpleNamespace(stdout="net:[41]\n")
        device.read_log.return_value = ""
        namespace = SimpleNamespace(name="mh-tpx-12345678-r", parent=41, inode=42, device=device,
                                    run=Mock(return_value=SimpleNamespace(stdout="header\n")), close=Mock())
        owned = []
        def register(namespace, arguments, log, processes, **options):
            process = SimpleNamespace(stop=Mock(), alive=Mock(return_value=True))
            owned.append(process)
            processes.append(process)
            return process
        def monitor(namespace, directory, processes, logs):
            process = register(namespace, [], "", processes)
            return process, directory + "/monitor.log"
        failures = [SimpleNamespace(returncode=1, stderr=case.context + ": os error 98") for case in subject.cases()]
        closed = SimpleNamespace(returncode=1, stdout='{"status":"failed","reason":"listener is not ready"}')
        results = [failures[0], failures[1], closed, failures[2], closed]
        with patch.object(subject.shared, "Namespace", return_value=namespace), \
                patch.object(subject.tun, "spawn", side_effect=register), patch.object(subject.tun, "wait_origin"), \
                patch.object(subject.tun, "wait_ready"), patch.object(subject, "start_monitor", side_effect=monitor), \
                patch.object(subject, "occupant_snapshot", return_value={"same": "owned-tuples"}) as snapshot, \
                patch.object(subject.tun, "resources"), patch.object(subject.tun, "tun_snapshot", return_value=None), \
                patch.object(subject.tun, "wait_tun"), patch.object(subject, "wait_link_rollback", return_value={"ever_up": False}), \
                patch.object(subject.tun, "foreground", side_effect=results) as run, \
                patch.object(subject.tun, "wait_namespace_empty"), patch.object(subject, "emit") as emit:
            subject.run_cases(device, directory)
        self.assertEqual(run.call_count, 5)
        starts = [call for call in run.call_args_list if call.args[1][0] == directory + "/rust"]
        self.assertEqual(len(starts), 3)
        self.assertEqual([Path(call.args[1][-1]).name for call in starts], [case.name for case in subject.cases()])
        self.assertEqual(snapshot.call_count, 4)
        self.assertEqual(emit.call_args.kwargs["unverified"], ["activate-ioctl-failure-rollback"])
        released = [call.args[2] for call in run.call_args_list if call.args[1][0] == directory + "/probe"]
        self.assertEqual(len(released), 2)
        self.assertNotEqual(Path(released[0]).parent, Path(released[1]).parent)
        # Exercise the real exclusive-create evidence writer: distinct remote
        # directories must still yield distinct local basenames and contents.
        with tempfile.TemporaryDirectory() as evidence:
            saver = object.__new__(subject.shared.Device)
            saver.evidence_dir = Path(evidence)
            expected = {}
            for index, stem in enumerate(released):
                for suffix in [".stdout", ".stderr", ".supervisor.log"]:
                    content = f"case={index};stream={suffix}\n"
                    saver.run = Mock(return_value=SimpleNamespace(stdout=content))
                    saver.save_log(stem + suffix)
                    expected[Path(stem + suffix).name] = content
            self.assertEqual(len(expected), 6)
            self.assertEqual({path.name: path.read_text() for path in Path(evidence).iterdir()}, expected)
        for process in owned:
            process.stop.assert_called_once()
        namespace.close.assert_called_once()

    def test_phase_failure_and_cleanup_filename_are_both_preserved(self):
        phase_error = subject.InteropError("original startup phase failure")
        save_error = FileExistsError("evidence collision: specific-startup.stdout")
        device = Mock(deadline=time.monotonic() + 60, cleanup_ok=True)
        device.run.return_value = SimpleNamespace(stdout="net:[41]\n")
        device.save_log.side_effect = save_error
        namespace = SimpleNamespace(device=device, run=Mock(), close=Mock())
        with patch.object(subject.shared, "Namespace", return_value=namespace), \
                patch.object(subject.tun, "spawn", side_effect=phase_error), \
                patch.object(subject.tun, "wait_namespace_empty"), patch.object(subject.tun, "tun_snapshot", return_value=None):
            with self.assertRaises(subject.InteropError) as caught:
                subject.run_cases(device, "/tmp/mihomo-rust-tproxy.Test123")
        self.assertIs(caught.exception.__cause__, phase_error)
        self.assertIn(str(phase_error), str(caught.exception))
        self.assertIn(str(save_error), str(caught.exception))
        self.assertFalse(device.cleanup_ok)
        namespace.close.assert_called_once()

    def test_main_cleanup_does_not_replace_the_original_cleanup_failure_chain(self):
        save_error = FileExistsError("original duplicate-output.stdout")
        phase_error = subject.InteropError("startup identity-checked cleanup failed: " + str(save_error))
        phase_error.__cause__ = save_error
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(evidence_dir=Path(directory) / "evidence", ssh="synthetic", timeout=60,
                                   rust_binary=Path("/tmp/rust"), go_binary=Path("/tmp/go"),
                                   probe_binary=Path("/tmp/probe"), timeout_binary=Path("/tmp/timer"))
            device = Mock(deadline=time.monotonic() + 60, cleanup_ok=False)
            device.run.return_value = SimpleNamespace(stdout="/tmp/mihomo-rust-tproxy.Test123\n")
            with patch.object(subject, "parse_arguments", return_value=args), \
                    patch.object(subject.shared, "Device", return_value=device), \
                    patch.object(subject.tun, "host_network_snapshot", return_value=["unchanged"]), \
                    patch.object(subject.tun, "directory_identity", return_value=77), \
                    patch.object(subject, "run_cases", side_effect=phase_error), \
                    patch.object(subject.tun, "cleanup_directory") as remove, patch.object(subject, "emit") as emit:
                with self.assertRaises(subject.InteropError) as caught:
                    subject.main()
            self.assertIs(caught.exception.__cause__, phase_error)
            self.assertIs(caught.exception.__cause__.__cause__, save_error)
            self.assertIn("original duplicate-output.stdout", str(caught.exception))
            self.assertEqual(emit.call_args.kwargs["stage_reason"], str(phase_error))
            remove.assert_not_called()

    def test_three_cases_fail_after_tun_creation_without_address_or_name_conflicts(self):
        cases = subject.cases()
        self.assertEqual([case.name for case in cases], ["busy-mixed-tcp", "busy-dns-udp", "busy-controller-tcp"])
        for case in cases:
            config = json.loads(subject.candidate_config(case))
            self.assertTrue(config["tun"]["enable"])
            self.assertEqual(config["tun"]["device"], subject.tun.TUN_DEVICE)
            self.assertEqual(config["dns"]["fake-ip-range"], "198.18.0.1/16")
            self.assertEqual(config["bind-address"], subject.shared.ORIGIN4)
            self.assertFalse(config["tun"]["auto-route"])
            self.assertFalse(config["tun"]["auto-redirect"])
            self.assertEqual(config["mixed-port"], subject.shared.TCP_PORT if case.name == "busy-mixed-tcp" else subject.TEMPORARY_PORT)
            self.assertEqual(config["dns"]["listen"], f"{subject.shared.ORIGIN4}:{subject.shared.UDP_PORT}" if case.name == "busy-dns-udp" else "")
            self.assertEqual(config.get("external-controller"), f"{subject.shared.ORIGIN4}:{subject.shared.BACKEND_PORT}" if case.name == "busy-controller-tcp" else None)

    def test_backend_binds_the_exact_ipv4_address_used_by_controller_collision(self):
        config = json.loads(subject.backend_config())
        self.assertEqual(config["bind-address"], subject.shared.ORIGIN4)
        self.assertTrue(config["allow-lan"])
        self.assertEqual(config["socks-port"], subject.shared.BACKEND_PORT)

    def test_expected_listener_context_and_addr_in_use_are_both_required(self):
        for case in subject.cases():
            subject.check_startup_failure(SimpleNamespace(returncode=1, stderr=case.context + ": Address in use (os error 98)"), case)
            for code, message in [(0, case.context), (124, case.context), (125, case.context),
                                  (1, "initializing TUN: Address in use (os error 98)"),
                                  (1, case.context + ": Permission denied (os error 13)")]:
                with self.assertRaises(subject.InteropError):
                    subject.check_startup_failure(SimpleNamespace(returncode=code, stderr=message), case)

    def test_cli_requires_every_uploaded_artifact(self):
        arguments = ["--ssh", "synthetic", "--rust-binary", "/tmp/rust", "--go-binary", "/tmp/go",
                     "--probe-binary", "/tmp/probe", "--timeout-binary", "/tmp/timer"]
        self.assertEqual(subject.parse_arguments(arguments).timeout_binary, Path("/tmp/timer"))
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                subject.parse_arguments(arguments[:-2])


class KernelEvidenceTests(unittest.TestCase):
    def proc_table(self, protocol="tcp", inode=123, port=18080, state="0A", address="020213C6"):
        return ("  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
                f"0: {address}:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 0 0 {inode} 1\n")

    def test_proc_listener_parser_preserves_socket_inode_and_tuple(self):
        rows = subject.listener_records("tcp", self.proc_table(), 18080)
        self.assertEqual(rows, [("tcp", "020213C6:46A0", "00000000:0000", "0A", 123)])
        self.assertEqual(subject.listener_records("tcp", self.proc_table(state="01"), 18080), [])
        self.assertEqual(subject.listener_records("udp", self.proc_table(state="07", port=18081), 18081)[0][-1], 123)
        self.assertNotEqual(rows, subject.listener_records("tcp", self.proc_table(inode=124), 18080))

    def test_listener_evidence_must_belong_to_the_unchanged_occupant_pid(self):
        namespace = SimpleNamespace(run=Mock())
        process = SimpleNamespace(pid=42, alive=Mock(return_value=True))
        namespace.run.side_effect = [SimpleNamespace(stdout="3 -> socket:[123]\n"), SimpleNamespace(stdout=self.proc_table())]
        self.assertEqual(len(subject.owned_listener(namespace, process, "tcp", 18080)), 1)
        namespace.run.side_effect = [SimpleNamespace(stdout="3 -> socket:[999]\n"), SimpleNamespace(stdout=self.proc_table())]
        with self.assertRaises(subject.InteropError):
            subject.owned_listener(namespace, process, "tcp", 18080)

    def test_link_evidence_requires_new_down_device_and_matching_delete(self):
        down = f"7: {subject.tun.TUN_DEVICE}: <POINTOPOINT,NOARP> mtu 9000 state DOWN\n"
        deleted = "Deleted " + down
        evidence = subject.check_link_rollback(down + deleted)
        self.assertEqual(evidence, {"ifindex": 7, "events": 2, "ever_up": False})
        for invalid in ["", down, deleted, down.replace("NOARP", "NOARP,UP") + deleted,
                        down + deleted.replace("Deleted 7:", "Deleted 8:"), down + deleted + down]:
            with self.assertRaises(subject.InteropError):
                subject.check_link_rollback(invalid)

    def test_partial_monitor_line_does_not_pretend_to_be_complete_evidence(self):
        line = f"7: {subject.tun.TUN_DEVICE}: <POINTOPOINT,NOARP> mtu 9000 state DOWN"
        self.assertEqual(subject.complete_lines(line), [])
        self.assertEqual(subject.complete_lines(line + "\n"), [line])

    def test_monitor_readiness_requires_its_own_subscribed_route_socket(self):
        namespace = SimpleNamespace(run=Mock())
        process = SimpleNamespace(pid=42, alive=Mock(return_value=True))
        table = "sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n0000 0 42 00000001 0 0 0 2 0 123\n"
        namespace.run.side_effect = [SimpleNamespace(stdout="3 -> socket:[123]\n"), SimpleNamespace(stdout=table)]
        self.assertTrue(subject.monitor_subscribed(namespace, process))
        namespace.run.side_effect = [SimpleNamespace(stdout="3 -> socket:[999]\n"), SimpleNamespace(stdout=table)]
        self.assertFalse(subject.monitor_subscribed(namespace, process))

    def test_released_mixed_port_requires_both_no_listener_and_failed_single_probe(self):
        namespace, device = SimpleNamespace(run=Mock()), SimpleNamespace()
        namespace.run.return_value = SimpleNamespace(stdout=self.proc_table(port=18291))
        failed = SimpleNamespace(returncode=1, stdout='{"status":"failed","reason":"listener is not ready"}')
        with patch.object(subject.tun, "foreground", return_value=failed) as run:
            subject.check_released_port(namespace, device, "/tmp/probe", "/tmp/result", [], [])
        self.assertEqual(run.call_count, 1)
        with patch.object(subject.tun, "foreground", return_value=SimpleNamespace(returncode=0, stdout="")):
            with self.assertRaises(subject.InteropError):
                subject.check_released_port(namespace, device, "/tmp/probe", "/tmp/result", [], [])


if __name__ == "__main__":
    unittest.main()
