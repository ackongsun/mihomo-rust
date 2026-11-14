"""CONNECT probe contracts and bounded owned-socket fixtures; no core is built."""
from contextlib import redirect_stdout
import errno
import io
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import connect_response_probe as subject


def evidence(scenario, *, success=None):
    if success is None:
        success = scenario.success
    client = {"socks_status": 0, "terminal": "eof", "error": None,
              "received": subject.ledger(scenario.early + subject.SERVER_AFTER + subject.CLIENT_MARKER if success else b"")}
    backend = {"connections": 1, "error": None, "terminal": "eof",
               "before_response": subject.ledger(b""),
               "after_response": subject.ledger(subject.CLIENT_MARKER if success else b"")}
    return client, backend


class ContractTests(unittest.TestCase):
    def test_scenario_contract_and_exact_cumulative_budgets(self):
        cases = {case.name: case for case in subject.scenarios()}
        self.assertEqual(len(cases), len(subject.scenarios()))
        self.assertEqual([case.name for case in cases.values() if case.joint], ["200-baseline"])
        for status in (201, 204, 299):
            self.assertTrue(cases[f"status-{status}"].success)
        for name in ("head-exact-budget", "cumulative-head-exact-budget", "head-budget-excludes-early"):
            self.assertEqual(len(cases[name].head), 8192)
            self.assertTrue(cases[name].success)
        for name in ("head-over-budget", "cumulative-head-over-budget"):
            self.assertEqual(len(cases[name].head), 8193)
            self.assertFalse(cases[name].success)
        self.assertEqual(cases["eight-informational"].head.count(b"HTTP/1.1"), 9)
        self.assertEqual(cases["nine-informational"].head.count(b"HTTP/1.1"), 10)
        self.assertFalse(cases["nine-informational"].success)
        self.assertTrue(cases["invalid-content-length-ignored"].success)

    def test_success_requires_exact_bytes_both_directions(self):
        scenario = subject.scenarios()[0]
        client, backend = evidence(scenario)
        subject.validate(scenario, client, backend, rust=True)
        client["received"] = subject.ledger(subject.SERVER_EARLY)
        with self.assertRaisesRegex(AssertionError, "lost or corrupted"):
            subject.validate(scenario, client, backend, rust=True)
        client, backend = evidence(scenario)
        backend["after_response"] = subject.ledger(subject.CLIENT_MARKER + b"duplicate")
        with self.assertRaisesRegex(AssertionError, "payload differs"):
            subject.validate(scenario, client, backend, rust=True)

    def test_reject_requires_closed_socket_and_no_payload(self):
        scenario = next(case for case in subject.scenarios() if case.name == "407-rejected")
        client, backend = evidence(scenario)
        subject.validate(scenario, client, backend, rust=True)
        for location in (client, backend):
            location["terminal"] = "timeout"
            with self.assertRaisesRegex(AssertionError, "deadline"):
                subject.validate(scenario, client, backend, rust=True)
            location["terminal"] = "eof"
        client["received"] = subject.ledger(b"leak")
        with self.assertRaisesRegex(AssertionError, "leaked"):
            subject.validate(scenario, client, backend, rust=True)
        client, backend = evidence(scenario)
        backend["after_response"] = subject.ledger(b"leak")
        with self.assertRaisesRegex(AssertionError, "forwarded"):
            subject.validate(scenario, client, backend, rust=True)

    def test_go_extension_observation_accepts_actual_success_or_reject(self):
        scenario = next(case for case in subject.scenarios() if case.name == "status-201")
        for success in (True, False):
            client, backend = evidence(scenario, success=success)
            subject.validate(scenario, client, backend, rust=False)
        client["terminal"] = "timeout"
        with self.assertRaises(AssertionError):
            subject.validate(scenario, client, backend, rust=False)
        baseline = subject.scenarios()[0]
        client, backend = evidence(baseline, success=False)
        with self.assertRaises(AssertionError):
            subject.validate(baseline, client, backend, rust=False)

    def test_fixture_errors_and_early_client_bytes_are_not_passes(self):
        scenario = subject.scenarios()[0]
        for field, value in (("connections", 0), ("error", {"type": "OSError"}),
                             ("before_response", subject.ledger(b"too-early"))):
            client, backend = evidence(scenario)
            backend[field] = value
            with self.assertRaises(AssertionError):
                subject.validate(scenario, client, backend, rust=False)

    def test_configuration_has_same_loopback_http_node_without_credentials(self):
        config = subject.synthetic_config(12001, 12002)
        node = json.loads(next(line.removeprefix("proxies: ") for line in config.splitlines()
                               if line.startswith("proxies: ")))[0]
        self.assertEqual(node, {"name": "upstream", "type": "http", "server": "127.0.0.1", "port": 12002})
        self.assertIn('rules: ["MATCH,upstream"]', config)
        self.assertNotIn("password", config)
        self.assertNotIn("username", config)

    def test_collect_distinguishes_timeout_reset_and_eof(self):
        for error, expected in ((socket.timeout(), "timeout"), (ConnectionResetError(), "reset"), (b"", "eof")):
            stream = MagicMock()
            stream.recv.side_effect = [b"payload", error]
            data, terminal = subject.collect(stream)
            self.assertEqual((data, terminal), (b"payload", expected))


class BackendTests(unittest.TestCase):
    def test_real_fragmented_backend_ledger_and_half_close(self):
        scenario = next(case for case in subject.scenarios() if case.name == "fragmented-head-and-early")
        with subject.ConnectBackend(scenario) as backend:
            with socket.create_connection(("127.0.0.1", backend.port), timeout=2) as stream:
                stream.settimeout(2)
                request = f"CONNECT 127.0.0.1:{backend.target_port} HTTP/1.1\r\nHost: synthetic\r\n\r\n".encode()
                stream.sendall(request)
                self.assertEqual(subject.exact(stream, len(scenario.head) + len(scenario.early)), scenario.head + scenario.early)
                stream.sendall(subject.CLIENT_MARKER)
                stream.shutdown(socket.SHUT_WR)
                self.assertEqual(subject.collect(stream), (subject.SERVER_AFTER + subject.CLIENT_MARKER, "eof"))
            self.assertTrue(backend.done.wait(2))
            self.assertEqual(backend.evidence["request_head"], subject.ledger(request))
            self.assertEqual(backend.evidence["response_sent_bytes"], len(scenario.head) + len(scenario.early))
            self.assertEqual(backend.evidence["after_response"], subject.ledger(subject.CLIENT_MARKER))
            self.assertEqual(backend.evidence["before_response"], subject.ledger(b""))
            self.assertIsNone(backend.evidence["error"])
        self.assertFalse(backend.thread.is_alive())

    def test_backend_captures_real_bytes_before_success(self):
        scenario = subject.scenarios()[0]
        with subject.ConnectBackend(scenario) as backend:
            with socket.create_connection(("127.0.0.1", backend.port), timeout=2) as stream:
                stream.settimeout(2)
                stream.sendall(f"CONNECT 127.0.0.1:{backend.target_port} HTTP/1.1\r\n\r\n".encode() + b"too-early")
                subject.exact(stream, len(scenario.head) + len(scenario.early))
                stream.shutdown(socket.SHUT_WR)
                subject.collect(stream)
            self.assertTrue(backend.done.wait(2))
            self.assertEqual(backend.evidence["before_response"], subject.ledger(b"too-early"))

    def test_target_guard_is_bound_without_listening_and_released_on_exit(self):
        with subject.ConnectBackend(subject.scenarios()[0]) as backend:
            address = ("127.0.0.1", backend.target_port)
            backend.target.setblocking(False)
            with self.assertRaises(OSError) as rejected:
                backend.target.accept()
            self.assertEqual(rejected.exception.errno, errno.EINVAL)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as duplicate:
                with self.assertRaises(OSError):
                    duplicate.bind(address)
        self.assertEqual(backend.target.fileno(), -1)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as replacement:
            replacement.bind(address)

    def test_idle_and_active_fixture_shutdown_joins(self):
        with subject.ConnectBackend(subject.scenarios()[0]) as idle:
            pass
        self.assertFalse(idle.thread.is_alive())
        with subject.ConnectBackend(subject.scenarios()[0]) as active:
            stream = socket.create_connection(("127.0.0.1", active.port), timeout=2)
        stream.close()
        self.assertFalse(active.thread.is_alive())


class ReportTests(unittest.TestCase):
    def executable(self, directory, name):
        path = Path(directory) / name
        path.write_bytes(b"synthetic-never-executed")
        path.chmod(0o700)
        return str(path)

    def test_output_create_new_refuses_overwrite_without_starting_process(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = self.executable(directory, "core")
            output = Path(directory) / "existing.json"
            output.write_text("preserved", encoding="utf-8")
            with patch.object(subject, "run_case") as runner:
                with self.assertRaises(FileExistsError):
                    subject.main(["--rust-binary", binary, "--go-binary", binary, "--output", str(output)])
            runner.assert_not_called()
            self.assertEqual(output.read_text(), "preserved")

    def test_binary_mutation_fails_report_even_when_cases_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = self.executable(directory, "core")
            output = Path(directory) / "result.json"

            def run(_binary, name, scenario):
                Path(binary).write_bytes(b"changed")
                return {"case": scenario.name, "candidate": name, "classification": "joint-baseline",
                        "passed": True, "failure": None, "core_returncode": 0}

            with patch.object(subject, "scenarios", return_value=[subject.scenarios()[0]]), \
                    patch.object(subject, "run_case", side_effect=run), redirect_stdout(io.StringIO()):
                code = subject.main(["--rust-binary", binary, "--go-binary", binary, "--output", str(output)])
            report = json.loads(output.read_text())
            self.assertEqual(code, 1)
            self.assertFalse(report["complete_without_failure"])
            self.assertFalse(report["binaries_unchanged"])
            self.assertEqual(len(report["cases"]), 2)


if __name__ == "__main__":
    unittest.main()
