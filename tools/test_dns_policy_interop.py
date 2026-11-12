"""Policy fixture contracts; no candidate binary, user config or provider is read."""
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import dns_policy_interop as subject


class ConfigurationTests(unittest.TestCase):
    def test_configuration_disables_all_implicit_external_resolution(self):
        with patch.object(subject.providers, "free_port", side_effect=[12001, 12002, 12003]):
            config = subject.configuration(SimpleNamespace(port=12004), 12005, {},
                                           {"+.test": ["127.0.0.1:12006"]})
        self.assertIs(config["ipv6"], False)
        self.assertIs(config["dns"]["ipv6"], False)
        self.assertIs(config["geo-auto-update"], False)
        self.assertEqual(config["dns"]["fallback-filter"],
                         {"geoip": False, "ipcidr": [], "domain": []})
        self.assertEqual(set(config["geox-url"].values()), {"http://127.0.0.1:12005/unused"})
        self.assertEqual(config["dns"]["nameserver-policy"], {"+.test": ["127.0.0.1:12006"]})


class UpstreamWireTests(unittest.TestCase):
    def test_distinct_udp_groups_return_wire_answers_and_record_exact_requests(self):
        with subject.PolicyUpstream("192.0.2.31") as first, subject.PolicyUpstream("192.0.2.32") as second:
            for upstream in [first, second]:
                response = subject.dns.query(upstream.port, "group.synthetic.test", 1, identifier=231)
                self.assertEqual(response["id"], 231)
                self.assertEqual(response["questions"], [("group.synthetic.test", 1, 1)])
                self.assertEqual(response["answers"][0]["data"], upstream.address)
                self.assertEqual(upstream.records, [("group.synthetic.test", "udp", 1)])
        self.assertFalse(first.worker.is_alive())
        self.assertEqual(first.udp.fileno(), -1)

    def test_txt_and_failure_preserve_question_and_identifier_without_flag_contract(self):
        with subject.PolicyUpstream("192.0.2.31") as txt, subject.PolicyUpstream("192.0.2.40", failure=True) as failed:
            response = subject.dns.query(txt.port, "txt.synthetic.test", 16, identifier=232)
            self.assertEqual(response["answers"][0]["data"], [b"192.0.2.31"])
            response = subject.dns.query(failed.port, "failure.synthetic.test", 16, identifier=233)
            self.assertEqual(response["id"], 233)
            self.assertEqual(response["questions"], [("failure.synthetic.test", 16, 1)])
            self.assertEqual(response["rcode"], 2)
            self.assertEqual(response["answers"], [])
            self.assertEqual(failed.count("failure.synthetic.test"), 1)


def group(address, counts):
    return SimpleGroup(address, counts)


class SimpleGroup:
    def __init__(self, address, counts):
        self.address = address
        self.count = Mock(side_effect=counts)


class SelectionChecksTests(unittest.TestCase):
    def setUp(self):
        self.candidate = SimpleNamespace(dns_port=12001)
        self.answer = {"rcode": 0, "answers": [{"type": 1, "data": "192.0.2.31"}]}

    def test_one_request_checks_answer_and_ledger_without_requiring_aa(self):
        selected, other = group("192.0.2.31", [0, 1]), group("192.0.2.32", [0, 0])
        with patch.object(subject.dns, "query", return_value=self.answer) as query:
            subject.assert_selected(self.candidate, "once.test", selected, (other,))
        query.assert_called_once_with(12001, "once.test", 1)

    def test_wrong_group_repeat_and_leak_are_not_counted_as_success(self):
        for response, counts, other_counts in [
            ({"rcode": 0, "answers": [{"type": 1, "data": "192.0.2.99"}]}, [0, 1], [0, 0]),
            (self.answer, [0, 2], [0, 0]),
            (self.answer, [0, 1], [0, 1]),
        ]:
            with self.subTest(response=response, counts=counts, other_counts=other_counts):
                selected, other = group("192.0.2.31", counts), group("192.0.2.32", other_counts)
                with patch.object(subject.dns, "query", return_value=response) as query:
                    with self.assertRaises(AssertionError):
                        subject.assert_selected(self.candidate, "once.test", selected, (other,))
                self.assertEqual(query.call_count, 1)

    def test_query_error_is_not_retried(self):
        with patch.object(subject.dns, "query", side_effect=OSError("synthetic")) as query:
            with self.assertRaises(OSError):
                subject.assert_selected(self.candidate, "once.test", group("192.0.2.31", [0]))
        self.assertEqual(query.call_count, 1)

    def test_failure_does_not_accept_main_or_fallback_queries_for_a_or_txt(self):
        for qtype in [1, 16]:
            for leaked in [False, True]:
                failed = group("192.0.2.40", [0, 1])
                main = group("127.0.0.2", [0, int(leaked)])
                fallback = group("192.0.2.41", [0, 0])
                observed = {"expected_attempts": 1, "immediate": [1, int(leaked), 0],
                            "settled": [1, int(leaked), 0], "observation_error": None}
                with patch.object(subject.dns, "query", return_value={"rcode": 2, "answers": []}) as query, \
                     patch.object(subject, "observe_failed_queries", return_value=observed):
                    if leaked:
                        with self.assertRaises(AssertionError):
                            subject.assert_failed(self.candidate, "once.test", failed, main, fallback, qtype, engine="rust")
                    else:
                        subject.assert_failed(self.candidate, "once.test", failed, main, fallback, qtype, engine="rust")
                query.assert_called_once_with(12001, "once.test", qtype)

    def test_tunnel_uses_one_loopback_target_and_checks_the_dns_role(self):
        selected, main = group("127.0.0.1", [0, 1]), group("127.0.0.2", [0, 0])
        candidate = SimpleNamespace(tunnel_port=12001)
        with patch.object(subject, "exchange") as exchange:
            subject.assert_tunnel(candidate, "flow.test", SimpleNamespace(port=12002), selected, (main,))
        exchange.assert_called_once_with(12001, "http", 12002, host="flow.test", expected=True)


class FailureOracleTests(unittest.TestCase):
    def probe(self, engine, *, initial=1, changes=(), response=None):
        now = [0.0]
        counts = [0, 0, 0]
        pending = list(changes)
        groups = [SimpleNamespace(count=lambda name, index=index: counts[index]) for index in range(3)]
        def query(*_args):
            counts[0] = initial
            return {"rcode": 2, "answers": []} if response is None else response
        def sleep(duration):
            now[0] += duration
            while pending and pending[0][0] <= now[0]:
                _, index, value = pending.pop(0)
                counts[index] = value
        with patch.object(subject.dns, "query", side_effect=query) as sent, \
             patch.object(subject.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(subject.time, "sleep", side_effect=sleep):
            observation = subject.assert_failed(SimpleNamespace(dns_port=12001), "once.test",
                                               *groups, 16, engine=engine)
        sent.assert_called_once_with(12001, "once.test", 16)
        return observation, now[0]

    def test_go_waits_only_on_ledger_for_one_background_retry(self):
        observation, elapsed = self.probe("go", changes=[(.15, 0, 2)])
        subject.assert_failure_attempts(observation)
        self.assertEqual(observation["client_queries"], 1)
        self.assertEqual(observation["expected_attempts"], 2)
        self.assertEqual(observation["immediate"], [1, 0, 0])
        self.assertEqual(observation["settled"], [2, 0, 0])
        self.assertGreaterEqual(elapsed, .15)
        self.assertLessEqual(elapsed, subject.FAILURE_OBSERVATION_TIMEOUT)

    def test_rust_retains_exactly_one_upstream_attempt(self):
        observation, _ = self.probe("rust")
        subject.assert_failure_attempts(observation)
        self.assertEqual(observation["expected_attempts"], 1)
        self.assertEqual(observation["settled"], [1, 0, 0])

    def test_missing_or_extra_packets_fail_independent_policy_without_weakening_common_behavior(self):
        for engine, initial in [("rust", 0), ("rust", 2), ("go", 1), ("go", 3)]:
            with self.subTest(engine=engine, initial=initial):
                observation, elapsed = self.probe(engine, initial=initial)
                with self.assertRaises(AssertionError):
                    subject.assert_failure_attempts(observation)
                self.assertEqual(observation["settled"][1:], [0, 0])
                if initial > observation["expected_attempts"]:
                    self.assertEqual(elapsed, 0)
                else:
                    self.assertGreaterEqual(elapsed, subject.FAILURE_OBSERVATION_TIMEOUT)

    def test_third_go_packet_during_settling_is_not_accepted(self):
        observation, elapsed = self.probe("go", changes=[(.01, 0, 2), (.02, 0, 3)])
        with self.assertRaises(AssertionError):
            subject.assert_failure_attempts(observation)
        self.assertLess(elapsed, subject.FAILURE_SETTLE_WINDOW)

    def test_background_main_or_fallback_leak_remains_a_common_failure(self):
        for index in [1, 2]:
            with self.subTest(index=index), self.assertRaisesRegex(AssertionError, "main/fallback"):
                self.probe("go", changes=[(.01, 0, 2), (.02, index, 1)])

    def test_wire_failure_contract_still_rejects_wrong_rcode_or_nonempty_answers(self):
        for response in [{"rcode": 0, "answers": []}, {"rcode": 2, "answers": [{}]}]:
            with self.subTest(response=response), self.assertRaisesRegex(AssertionError, "SERVFAIL"):
                self.probe("rust", response=response)

    def test_run_failure_records_two_common_cases_two_independent_policies_and_observations(self):
        from contextlib import nullcontext

        suite = subject.providers.Suite()
        observations = [{"client_queries": 1, "expected_attempts": 2,
                         "immediate": [1, 0, 0], "settled": [2, 0, 0], "observation_error": None}] * 2
        with patch.object(subject, "session", return_value=nullcontext(SimpleNamespace(dns_port=12001))), \
             patch.object(subject, "assert_failed", side_effect=observations) as probe, \
             patch("tcp_interop.emit"):
            subject.run_failure(suite, "go", Path("/unused"), Path("/unused"),
                                Mock(), 12002, SimpleNamespace(endpoint="127.0.0.1:12003"),
                                SimpleNamespace(endpoint="127.0.0.1:12004"))
        self.assertEqual(probe.call_count, 2)
        self.assertEqual([call.kwargs["engine"] for call in probe.call_args_list], ["go", "go"])
        self.assertEqual((suite.strict.passed, suite.strict.failed), (2, 0))
        self.assertEqual((suite.policy.passed, suite.policy.failed), (2, 0))
        self.assertEqual(len(suite.observations), 2)


class DynamicRefreshTests(unittest.TestCase):
    def test_refresh_forces_one_put_then_new_service_and_address_queries(self):
        from contextlib import contextmanager
        import tempfile

        @contextmanager
        def session(*args, **kwargs):
            yield SimpleNamespace(api=12001)

        calls = []
        suite = SimpleNamespace(case=lambda engine, name, check: check())
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(subject, "session", session), \
                    patch.object(subject, "assert_selected", side_effect=lambda *args: calls.append(("dns", args[1]))), \
                    patch.object(subject, "assert_tunnel", side_effect=lambda *args: calls.append(("flow", args[1]))), \
                    patch.object(subject.providers, "api", side_effect=lambda *args: calls.append((args[1], args[2])) or SimpleNamespace(status=204, body=b"")):
                subject.run_dynamic(suite, "rust", Path("/unused"), Path(directory),
                                    SimpleNamespace(endpoint="127.0.0.1:12003"), 12002,
                                    SimpleNamespace(endpoint="127.0.0.1:12004"), SimpleNamespace())
            self.assertEqual((Path(directory) / "dynamic/dynamic.txt").read_bytes(),
                             b"dns-new.dynamic.policy.test\nflow-new.dynamic.policy.test\n")
        self.assertEqual(calls, [("dns", "old.dynamic.policy.test"), ("PUT", "/providers/rules/p"),
                                 ("dns", "dns-new.dynamic.policy.test"), ("flow", "flow-new.dynamic.policy.test")])


if __name__ == "__main__":
    unittest.main()
