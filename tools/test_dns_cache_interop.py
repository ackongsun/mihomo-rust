"""Synthetic DNS cache fixture/oracle tests; no candidate or user config is read."""
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import json
import threading
import unittest
from unittest.mock import Mock, patch

import dns_cache_interop as subject


class ConfigurationTests(unittest.TestCase):
    def test_capacity_sessions_use_the_actual_cache_max_size_option(self):
        suite = SimpleNamespace(case=Mock(), policy=SimpleNamespace(case=Mock()), observe=Mock())
        with patch.object(subject.policy, "session", side_effect=lambda *args, **kwargs: nullcontext(SimpleNamespace())) as session:
            subject.run_capacity(suite, "rust", Path("/unused"), Path("/unused"), SimpleNamespace(), 12001)
        self.assertEqual([call.kwargs["dns_options"] for call in session.call_args_list], [
            {"cache-algorithm": "lru", "cache-max-size": 2},
            {"cache-max-size": 0},
            {"cache-algorithm": "arc", "cache-max-size": 2},
        ])


class DohCandidateBindingTests(unittest.TestCase):
    def test_doh_uses_real_candidate_signature_with_integer_port_and_json_config(self):
        environment = {"SSL_CERT_FILE": "/synthetic/fixture/root.pem"}
        fixture = SimpleNamespace(port=12003, environment=Mock(return_value=environment))
        bootstrap = SimpleNamespace(port=12004)
        entered = []
        def enter(candidate):
            entered.append(candidate)
            return candidate
        suite = SimpleNamespace(case=Mock())
        with patch.object(subject, "free_port", side_effect=[12001, 12002]), \
             patch.object(subject.doh, "DohFixture", return_value=nullcontext(fixture)), \
             patch.object(subject.doh.DohCandidate, "__enter__", autospec=True, side_effect=enter), \
             patch.object(subject.doh.DohCandidate, "__exit__", autospec=True, return_value=False), \
             patch.object(subject.subprocess, "Popen") as popen:
            subject.run_doh(suite, "rust", Path("/synthetic/core"), Path("/synthetic/fixture"), bootstrap)
        popen.assert_not_called()
        self.assertEqual(len(entered), 1)
        candidate = entered[0]
        self.assertEqual(candidate.name, "rust")
        self.assertEqual(candidate.binary, Path("/synthetic/core"))
        self.assertIs(type(candidate.port), int)
        self.assertEqual(candidate.port, 12001)
        self.assertIs(type(candidate.config), str)
        config = json.loads(candidate.config)
        self.assertEqual(config["mixed-port"], candidate.port)
        self.assertEqual(config["dns"]["listen"], "127.0.0.1:12002")
        self.assertEqual(config["dns"]["nameserver"], ["https://127.0.0.1:12003/dns-query"])
        self.assertEqual(candidate.dns_port, 12002)
        self.assertEqual(candidate.environment, environment)
        self.assertEqual(suite.case.call_count, 1)
        self.assertEqual(suite.case.call_args.args[:2], ("rust", "doh-fresh-cache"))
        self.assertTrue(callable(suite.case.call_args.args[2]))


class FixtureTests(unittest.TestCase):
    def test_positive_negative_empty_and_zero_ttl_wire(self):
        with subject.CacheUpstream() as upstream:
            for index, options in enumerate([
                {"ttl": 60}, {"ttl": 0}, {"negative": True, "ttl": 60, "minimum": 0},
                {"empty": True}, {"failure": True},
            ]):
                name = f"wire-{index}.cache.test"
                upstream.set(name, **options)
                result = subject.dns.query(upstream.port, name, 16, identifier=100 + index)
                self.assertEqual(result["id"], 100 + index)
                self.assertEqual(upstream.count(name), 1)
                self.assertEqual(result["rcode"], 2 if options.get("failure") else 3 if options.get("negative") else 0)
                if options.get("negative"):
                    self.assertEqual(result["authority"][0]["ttl"], 60)
                    self.assertEqual(result["authority"][0]["data"]["minimum"], 0)
                elif options.get("empty") or options.get("failure"):
                    self.assertEqual(result["answers"], [])
                else:
                    self.assertEqual(result["answers"][0]["ttl"], options["ttl"])
        self.assertFalse(upstream.worker.is_alive())
        self.assertEqual(upstream.udp.fileno(), -1)

    def test_gate_records_attempt_before_response_and_exit_releases_owned_worker(self):
        upstream = subject.CacheUpstream().__enter__()
        name = "gate.cache.test"
        upstream.block_after(name, 0)
        result = []
        worker = threading.Thread(target=lambda: result.append(subject.dns.query(upstream.port, name, 1)))
        worker.start()
        try:
            subject.wait_count(upstream, name, 1, settle=0)
            self.assertEqual(upstream.completed(name), 0)
            upstream.release(name)
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(result[0]["answers"][0]["data"], "127.0.0.1")
        finally:
            upstream.__exit__(None, None, None)
            worker.join(2)
        self.assertFalse(upstream.worker.is_alive())

    def test_ledger_preserves_query_flag_dimensions(self):
        with subject.CacheUpstream() as upstream:
            subject.dns.query(upstream.port, "flags.cache.test", 1, cd=True, udp_size=1232, do=True)
            record = upstream.snapshot()[0]
            self.assertEqual(record[2:], (1, True, 1232, True))


class OracleTests(unittest.TestCase):
    def test_pair_sends_each_functional_query_once_with_distinct_ids(self):
        upstream = SimpleNamespace(count=lambda name: 1)
        replies = [self.answer(101), self.answer(202)]
        with patch.object(subject.dns, "query", side_effect=replies) as query:
            subject.pair(SimpleNamespace(dns_port=12001), upstream, "pair.cache.test")
        self.assertEqual(query.call_count, 2)
        self.assertEqual([call.kwargs["identifier"] for call in query.call_args_list], [101, 202])

    @staticmethod
    def answer(identifier, *, rcode=0, ttl=60):
        return {"id": identifier, "rcode": rcode, "answers": [{"type": 1, "data": "127.0.0.1", "ttl": ttl}],
                "authority": [], "additional": []}

    def test_pair_rejects_wrong_answer_repeated_upstream_and_missing_response(self):
        for replies, count in [([self.answer(101), self.answer(202, rcode=2)], 1),
                               ([self.answer(101), self.answer(202)], 2)]:
            with self.subTest(count=count), patch.object(subject.dns, "query", side_effect=replies) as query:
                with self.assertRaises(AssertionError):
                    subject.pair(SimpleNamespace(dns_port=12001), SimpleNamespace(count=lambda name: count), "pair.cache.test")
                self.assertEqual(query.call_count, 2)
        with patch.object(subject.dns, "query", side_effect=OSError("synthetic")) as query:
            with self.assertRaises(OSError):
                subject.pair(SimpleNamespace(dns_port=12001), SimpleNamespace(), "pair.cache.test")
        self.assertEqual(query.call_count, 1)

    def test_stale_requires_ttl_one_and_preserves_negative_soa(self):
        before = self.answer(101)
        subject.assert_stale(self.answer(202, ttl=1), before)
        with self.assertRaises(AssertionError):
            subject.assert_stale(self.answer(202, ttl=60), before)
        negative = {"rcode": 3, "answers": [], "authority": [{"type": 6, "data": {"minimum": 60}, "ttl": 1}], "additional": []}
        subject.assert_stale(negative, negative)
        with self.assertRaises(AssertionError):
            subject.assert_stale({**negative, "rcode": 0}, negative)

    def test_ledger_poll_does_not_issue_queries_and_rejects_excess(self):
        for counts in [[0, 1, 1], [2]]:
            now = [0.0]
            source = iter(counts)
            latest = [counts[-1]]
            def count(_):
                latest[0] = next(source, latest[0])
                return latest[0]
            with patch.object(subject.time, "monotonic", side_effect=lambda: now[0]), \
                 patch.object(subject.time, "sleep", side_effect=lambda duration: now.__setitem__(0, now[0] + duration)), \
                 patch.object(subject.dns, "query") as query:
                upstream = SimpleNamespace(count=count, error=None)
                if counts[0] > 1:
                    with self.assertRaises(AssertionError):
                        subject.wait_count(upstream, "once.test", 1)
                else:
                    subject.wait_count(upstream, "once.test", 1)
                query.assert_not_called()

    def test_stale_gate_returns_old_answer_then_checks_refresh_without_resending(self):
        upstream = SimpleNamespace(set=Mock(), block_after=Mock(), release=Mock(),
                                   count=Mock(return_value=2), completed=Mock(return_value=1))
        initial, stale, fresh = self.answer(101, ttl=1), self.answer(202, ttl=1), self.answer(303)
        fresh["answers"][0]["data"] = "127.0.0.2"
        with patch.object(subject.dns, "query", side_effect=[initial, stale, fresh]) as query, \
             patch.object(subject, "wait_count") as observed, patch.object(subject.time, "sleep") as sleep:
            subject.stale_refresh(SimpleNamespace(dns_port=12001), upstream, "stale.test", engine="rust")
        self.assertEqual(query.call_count, 3)
        self.assertEqual([call.kwargs["identifier"] for call in query.call_args_list], [101, 202, 303])
        sleep.assert_called_once_with(1.3)
        upstream.block_after.assert_called_once_with("stale.test", 1)
        upstream.release.assert_called_once_with("stale.test")
        self.assertEqual(observed.call_count, 3)

    def test_stale_failure_records_go_background_attempts_separately_from_client_queries(self):
        for engine, expected in [("rust", 1), ("go", 2)]:
            upstream = SimpleNamespace(set=Mock(), block_after=Mock(), release=Mock(), completed=Mock(return_value=1))
            replies = [self.answer(identifier, ttl=1) for identifier in [101, 202, 303]]
            with patch.object(subject.dns, "query", side_effect=replies) as query, \
                 patch.object(subject, "wait_count") as observed, patch.object(subject.time, "sleep"):
                result = subject.stale_refresh(SimpleNamespace(dns_port=12001), upstream, "failure.test",
                                              engine=engine, failure=True)
            self.assertEqual(query.call_count, 3)
            self.assertEqual(result, {"client_queries": 3, "refresh_attempts": expected * 2,
                                      "background_failure_attempts_per_refresh": expected})
            self.assertEqual(observed.call_args.args[2], 1 + expected * 2)
            upstream.release.assert_called_once()

    def test_stale_client_timeout_releases_gate_without_retry(self):
        upstream = SimpleNamespace(set=Mock(), block_after=Mock(), release=Mock())
        with patch.object(subject.dns, "query", side_effect=[self.answer(101, ttl=1), OSError("synthetic")]) as query, \
             patch.object(subject.time, "sleep"):
            with self.assertRaises(OSError):
                subject.stale_refresh(SimpleNamespace(dns_port=12001), upstream, "timeout.test", engine="rust")
        self.assertEqual(query.call_count, 2)
        upstream.release.assert_called_once_with("timeout.test")

    def test_role_checks_one_tunnel_and_preserves_main_cache(self):
        for explicit, count in [(True, 2), (False, 1)]:
            replies = [self.answer(101), self.answer(202)]
            upstream = SimpleNamespace(count=lambda name: count)
            with patch.object(subject.dns, "query", side_effect=replies) as query, \
                 patch.object(subject, "exchange") as exchange:
                subject.direct_role(SimpleNamespace(dns_port=12001, tunnel_port=12002), upstream,
                                    SimpleNamespace(port=12003), explicit=explicit)
            self.assertEqual(query.call_count, 2)
            exchange.assert_called_once()


if __name__ == "__main__":
    unittest.main()
