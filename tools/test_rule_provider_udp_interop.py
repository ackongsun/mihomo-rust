"""UDP harness boundary and workflow tests; never launch a candidate binary."""
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import rule_provider_udp_interop as subject


class ProbeBoundaryTests(unittest.TestCase):
    def probe(self, received, counts, expected):
        association = Mock()
        echo = SimpleNamespace(port=32123, count=Mock(side_effect=counts))
        with patch.object(subject, "response", return_value=received), patch.object(subject, "emit"):
            result = subject.packet(association, echo, "boundary", expected=expected)
        self.assertEqual(association.send.call_count, 1)
        return result

    def test_no_reply_cannot_hide_an_origin_receipt(self):
        for expected in [False, None]:
            with self.subTest(expected=expected), self.assertRaisesRegex(AssertionError, "origin received"):
                self.probe(None, [0, 1], expected)

    def test_reply_requires_exact_origin_payload_and_one_origin_receipt(self):
        payload = b"rule-provider-udp/boundary"
        for received, counts in [
            (("127.0.0.2", 32123, payload), [0, 1]),
            (("127.0.0.1", 32124, payload), [0, 1]),
            (("127.0.0.1", 32123, payload + b"corrupted"), [0, 1]),
            (("127.0.0.1", 32123, payload), [0, 0]),
            (("127.0.0.1", 32123, payload), [0, 2]),
        ]:
            with self.subTest(received=received, counts=counts), self.assertRaises(AssertionError):
                self.probe(received, counts, True)
        self.assertEqual(self.probe(("127.0.0.1", 32123, payload), [4, 5], True),
                         {"delivered": True, "origin_received": 1})
        self.assertEqual(self.probe(None, [4, 4], False),
                         {"delivered": False, "origin_received": 0})

    def test_negative_probe_waits_one_bounded_window_without_resending(self):
        association = Mock()
        with patch.object(subject.select, "select", return_value=([], [], [])) as wait, \
             patch.object(subject.time, "monotonic", return_value=10):
            self.assertIsNone(subject.response(association, expected=False))
        wait.assert_called_once_with([association.socket], [], [], subject.REJECTION_WINDOW)
        association.receive.assert_not_called()
        association.send.assert_not_called()

    def test_unrelated_relay_packet_cannot_shorten_the_rejection_window(self):
        association = Mock()
        association.receive.return_value = None
        with patch.object(subject.select, "select", side_effect=[
                ([association.socket], [], []), ([], [], [])]) as wait, \
             patch.object(subject.time, "monotonic", side_effect=[10, 10, 10.25]):
            self.assertIsNone(subject.response(association, expected=False))
        self.assertEqual([call.args[-1] for call in wait.call_args_list], [1, .75])
        association.send.assert_not_called()


class UpdateWorkflowTests(unittest.TestCase):
    def run_workflow(self, engine, *, old_flow_delivered, fresh_reject_fails=False):
        suite = subject.Suite()
        candidate = SimpleNamespace(tunnel_port=32123)
        association = Mock(name="original-association")
        origin = Mock()
        def probe(_association, _echo, name, **_options):
            delivered = old_flow_delivered if name == "same-association-after-block" else True
            return {"delivered": delivered, "origin_received": int(delivered)}
        def fresh(_candidate, _echo, _name, **options):
            if options["expected"] is False and fresh_reject_fails:
                raise AssertionError("fresh association leaked")
        with patch.object(subject, "RuleOrigin", return_value=nullcontext(origin)), \
             patch.object(subject, "session", return_value=nullcontext(candidate)), \
             patch.object(subject, "Association", return_value=nullcontext(association)) as opened, \
             patch.object(subject, "publish") as publish, \
             patch.object(subject, "packet", side_effect=probe) as packet, \
             patch.object(subject, "fresh_packet", side_effect=fresh) as fresh_packet, \
             patch("tcp_interop.emit"):
            subject.run_updates(suite, engine, Path("/unused"), Path("/unused"),
                                Mock(), 32124, Mock())
        opened.assert_called_once_with(candidate.tunnel_port)
        self.assertEqual(packet.call_count, 3)
        self.assertTrue(all(call.args[0] is association for call in packet.call_args_list))
        self.assertEqual([call.kwargs["expected"] for call in packet.call_args_list],
                         [True, None, None])
        self.assertEqual(publish.call_count, 2)
        self.assertEqual([call.args[-1] for call in publish.call_args_list], [2, 3])
        self.assertEqual(fresh_packet.call_count, 2)
        return suite

    def test_rust_must_block_and_restore_packets_on_the_original_association(self):
        suite = self.run_workflow("rust", old_flow_delivered=False)
        self.assertEqual((suite.strict.passed, suite.strict.failed), (5, 0))
        self.assertEqual((suite.policy.passed, suite.policy.failed), (2, 0))
        failed = self.run_workflow("rust", old_flow_delivered=True)
        self.assertEqual(failed.policy.failed, 1)

    def test_go_flow_cache_observation_cannot_weaken_fresh_association_assertions(self):
        suite = self.run_workflow("go", old_flow_delivered=True, fresh_reject_fails=True)
        self.assertEqual(suite.strict.failed, 1)
        self.assertEqual(suite.policy.passed, 0)
        self.assertTrue(suite.observations["udp-same-association-after-block"]["go"]["delivered"])


if __name__ == "__main__":
    unittest.main()
