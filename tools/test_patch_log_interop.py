"""PATCH logging fixture contracts; no binary or device is launched."""
import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import patch_log_interop as subject


class RequestTests(unittest.TestCase):
    def candidate(self):
        return SimpleNamespace(api=12001, assert_alive=Mock())

    def test_patch_preserves_null_and_combined_body_and_is_sent_once(self):
        body = {"mode": "DiReCt", "log-level": None}
        candidate = self.candidate()
        with patch.object(subject, "request", return_value=SimpleNamespace(status=204, body=b"")) as send:
            subject.patch_config(candidate, body)
        send.assert_called_once_with(12001, "PATCH", "/configs", body=body)
        candidate.assert_alive.assert_called_once()

    def test_functional_patch_failure_is_never_retried(self):
        with patch.object(subject, "request", side_effect=ConnectionResetError("once")) as send:
            with self.assertRaises(ConnectionResetError):
                subject.patch_config(self.candidate(), {"log-level": "debug"})
        send.assert_called_once()

    def test_patch_rejects_wrong_status_and_success_body(self):
        for response in [SimpleNamespace(status=409, body=b""), SimpleNamespace(status=204, body=b"unexpected")]:
            with self.subTest(response=response), patch.object(subject, "request", return_value=response):
                with self.assertRaises(AssertionError):
                    subject.patch_config(self.candidate(), {"log-level": "debug"})

    def test_rejected_patch_requires_both_effective_fields_to_remain(self):
        current = {"mode": "rule", "log-level": "warning"}
        for bad in [{"mode": "direct", "log-level": "warning"},
                    {"mode": "rule", "log-level": "debug"}]:
            with self.subTest(bad=bad), patch.object(subject, "patch_config") as send, \
                 patch.object(subject, "view", return_value=bad):
                with self.assertRaises(AssertionError):
                    subject.reject_patch(self.candidate(), {"mode": "direct", "log-level": "invalid"}, current)
            send.assert_called_once()

    def test_effective_view_requires_canonical_case_and_checks_mode_and_level(self):
        candidate = self.candidate()
        for actual in [{"mode": "rule", "log-level": "DEBUG"},
                       {"mode": "direct", "log-level": "debug"},
                       {"mode": "rule"}]:
            with self.subTest(actual=actual), patch.object(subject, "view", return_value=actual):
                with self.assertRaises(AssertionError):
                    subject.assert_effective(candidate, "rule", "debug")


class MatrixTests(unittest.TestCase):
    def test_level_matrix_covers_five_canonical_and_mixed_case_values(self):
        self.assertEqual(set(subject.LEVELS), {"debug", "info", "warning", "error", "silent"})
        self.assertEqual([value.lower() for value in subject.MIXED_LEVELS], list(subject.LEVELS))
        self.assertTrue(all(value != value.lower() for value in subject.MIXED_LEVELS))

    def test_invalid_matrix_has_both_orders_and_wrong_types(self):
        bodies = subject.INVALID_PATCHES
        self.assertIn({"mode": "direct", "log-level": "bogus"}, bodies)
        self.assertIn({"mode": "bogus", "log-level": "debug"}, bodies)
        self.assertIn({"mode": "direct", "log-level": 1}, bodies)
        self.assertIn({"mode": "direct", "log-level": True}, bodies)
        self.assertIn({"mode": [], "log-level": "debug"}, bodies)

    def test_fixture_preserves_dedicated_health_and_disables_remote_dependencies(self):
        config = subject.configuration(12001, 12002, 12003, 12004)
        self.assertEqual(config["rules"][0], "DST-PORT,12003,DIRECT")
        self.assertFalse(config["dns"]["enable"])
        self.assertFalse(config["geo-auto-update"])
        self.assertNotIn("proxies", config)
        self.assertNotIn("proxy-providers", config)
        self.assertTrue(all(url.startswith("http://127.0.0.1:12004/") for url in config["geox-url"].values()))
        self.assertLess(len(json.dumps(config).encode()), subject.MAX_CONFIG_BYTES)

    def test_put_replacement_changes_readiness_marker_without_mutating_source(self):
        original = subject.configuration(12001, 12002, 12003, 12004)
        original["log"] = {"log-level": "info", "log-file": "bounded.log", "log-max-size": 65536}
        before = copy.deepcopy(original)
        changed = subject.replacement(original, "warning", "after-patch")
        self.assertEqual(original, before)
        self.assertEqual(changed["log-level"], "warning")
        self.assertEqual(changed["log"]["log-level"], "warning")
        self.assertEqual(changed["log"]["log-file"], "bounded.log")
        self.assertEqual(changed["authentication"], original["authentication"])
        self.assertNotEqual(changed["proxy-groups"][0]["name"], original["proxy-groups"][0]["name"])

    def test_policy_file_check_rejects_undrained_exit_and_missing_debug(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "mihomo.log").write_text("", encoding="utf-8")
            candidate = SimpleNamespace(directory=directory, process=Mock(), file_filter_expected=["debug:direct"])
            candidate.process.poll.return_value = None
            with self.assertRaises(AssertionError):
                subject.assert_file_filter(candidate)
            candidate.process.poll.return_value = 0
            with self.assertRaises(AssertionError):
                subject.assert_file_filter(candidate)

    def test_summary_counts_paired_cases_and_rust_policy_separately(self):
        suite = SimpleNamespace(results={"go": {"x": True, "y": True}, "rust": {"x": True, "y": False}},
                                strict=SimpleNamespace(passed=3, failed=1), policy=SimpleNamespace(passed=1, failed=0))
        summary = subject.summary(suite)
        self.assertEqual(summary["common_strict_groups"], 1)
        self.assertEqual(summary["strict_passed"], 3)
        self.assertEqual(summary["policy_passed"], 1)
        self.assertEqual(summary["functional_request_retries"], 0)
        self.assertFalse(summary["go_file_filter_claim"])


if __name__ == "__main__":
    unittest.main()
