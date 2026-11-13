"""Rust file-log reload fixture contracts; no native candidate is launched."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import reload_log_interop as subject


class ConfigurationTests(unittest.TestCase):
    def test_file_change_preserves_auth_routing_and_uses_valid_nested_log_schema(self):
        current = subject.configuration(12001, 12002, 12003, 12004, "old.log")
        changed = subject.file_configuration(current, "new.log", 65536, 0, "moved")
        self.assertEqual(changed["log"], {"log-file": "new.log", "log-max-size": 65536,
                                           "log-max-backups": 0, "log-level": "debug"})
        self.assertEqual(changed["authentication"], current["authentication"])
        self.assertEqual(changed["rules"], current["rules"])
        self.assertEqual(current["log"]["log-file"], "old.log")

    def test_rotation_prefill_has_a_strict_byte_budget_and_identifiable_sentinel(self):
        data = subject.rotation_prefill()
        self.assertEqual(len(data), subject.ROTATE_BYTES)
        self.assertTrue(data.startswith(subject.ROTATION_SENTINEL))
        self.assertTrue(data.endswith(b"\n"))


class FunctionalActionTests(unittest.TestCase):
    def test_bounded_batch_issues_each_deliberate_action_once(self):
        with patch.object(subject.http, "record_file_triggers") as trigger:
            subject.trigger_batch(SimpleNamespace(), {}, 3)
        self.assertEqual(trigger.call_count, 3)
        for count in [0, subject.TRIGGER_GROUPS + 1]:
            with patch.object(subject.http, "record_file_triggers") as trigger, self.assertRaises(AssertionError):
                subject.trigger_batch(SimpleNamespace(), {}, count)
            trigger.assert_not_called()

    def test_failed_trigger_is_never_retried(self):
        with patch.object(subject.http, "record_file_triggers", side_effect=OSError("once")) as trigger, \
             self.assertRaises(OSError):
            subject.trigger_batch(SimpleNamespace(), {}, 3)
        trigger.assert_called_once()


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        reporter = patch.object(subject, "emit")
        reporter.start()
        self.addCleanup(reporter.stop)

    def test_owned_worker_must_exit_before_any_file_assertion(self):
        candidate = SimpleNamespace(process=SimpleNamespace(poll=lambda: None))
        with self.assertRaises(AssertionError):
            subject.require_drained(candidate)
        subject.require_drained(SimpleNamespace(process=SimpleNamespace(poll=lambda: 0)))

    def test_family_reader_has_file_and_total_byte_limits(self):
        with TemporaryDirectory() as directory:
            base = Path(directory) / "core.log"
            base.write_bytes(b"base")
            (base.parent / "core.log.1").write_bytes(b"backup")
            (base.parent / "core.logger").write_bytes(b"unrelated")
            self.assertEqual(subject.read_family(base), {"core.log": b"base", "core.log.1": b"backup"})
            (base.parent / "core.log.2").write_bytes(b"x" * (subject.MAX_LOG_BYTES + 1))
            with self.assertRaises(AssertionError):
                subject.read_family(base)

    def test_path_ownership_checks_new_file_records_and_no_old_file_trigger_leakage(self):
        debug = b't DEBUG target: controller routing mode updated mode="direct"\n'
        rule = b't DEBUG target: controller routing mode updated mode="rule"\n'
        info = b't INFO target: controller proxy selection accepted\n'
        expected = ["debug:direct", "debug:rule", "info:selection"]
        subject.assert_path_artifacts(subject.OLD_SENTINEL, subject.NEW_SENTINEL + debug + rule + info, expected)
        with self.assertRaises(AssertionError):
            subject.assert_path_artifacts(subject.OLD_SENTINEL + info, subject.NEW_SENTINEL + debug + rule + info, expected)

    def test_retention_one_requires_real_rotation_and_replaced_initial_backup(self):
        files = {"core.log": b"controller proxy selection accepted\n",
                 "core.log.1": b"x" * subject.ROTATE_BYTES}
        subject.assert_rotation_artifacts(files, "core.log", 1)
        with self.assertRaises(AssertionError):
            subject.assert_rotation_artifacts({"core.log": files["core.log"]}, "core.log", 1)
        bad = dict(files, **{"core.log.1": subject.rotation_prefill()})
        with self.assertRaises(AssertionError):
            subject.assert_rotation_artifacts(bad, "core.log", 1)

    def test_zero_retention_requires_no_numeric_backups_and_removed_prefill(self):
        files = {"core.log": b"controller routing mode updated\n"}
        subject.assert_rotation_artifacts(files, "core.log", 0)
        with self.assertRaises(AssertionError):
            subject.assert_rotation_artifacts(dict(files, **{"core.log.1": b"old"}), "core.log", 0)
        with self.assertRaises(AssertionError):
            subject.assert_rotation_artifacts({"core.log": subject.rotation_prefill()}, "core.log", 0)


if __name__ == "__main__":
    unittest.main()
