"""Offline contracts for the synthetic Fake-IP GeoSite native harness."""
from contextlib import nullcontext
import ipaddress
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import threading
import unittest
from unittest.mock import Mock, patch

import fakeip_geosite_interop as subject


def upstream(address="192.0.2.41"):
    return SimpleNamespace(address=address, endpoint="127.0.0.1:12003", port=12003,
                           lock=threading.Lock(), records=[])


def answer(qtype=1, data="198.18.0.4"):
    return {"rcode": 0, "answers": [{"type": qtype, "data": data}]}


class MatrixTests(unittest.TestCase):
    def test_matrix_covers_or_case_attributes_negation_and_empty(self):
        groups = {label: (filters, cases) for label, filters, cases in subject.filter_groups()}
        self.assertTrue({"full", "domain", "plain", "regex", "ordinary-or", "comma-or",
                         "selector-case", "prefix-case", "attribute-presence", "attribute-and",
                         "attribute-literal-bang", "category-negation", "empty-match"} <= groups.keys())
        self.assertEqual(groups["comma-or"][0], ["geosite:ORLEFT,ORRIGHT"])
        self.assertEqual(groups["prefix-case"][0], ["GEOSITE:FULL"])
        self.assertEqual(groups["empty-match"][0], ["geosite:ATTR@absent"])
        for label, (_, cases) in groups.items():
            with self.subTest(group=label):
                self.assertTrue(any(matched for _, _, matched in cases) or label == "empty-match")
                self.assertTrue(any(not matched for _, _, matched in cases))

    def test_mode_inverts_a_result_without_changing_selector_oracle(self):
        for matched in (False, True):
            self.assertEqual(subject.should_fake("blacklist", matched), not matched)
            self.assertEqual(subject.should_fake("whitelist", matched), matched)
        with self.assertRaises(ValueError):
            subject.should_fake("guess", False)

    def test_planned_labels_are_unique_and_account_for_both_modes(self):
        planned = subject.planned_cases()
        expected = {f"dns/{mode}/{group}/{label}"
                    for group, _, cases in subject.filter_groups()
                    for label, _, _ in cases for mode in ("blacklist", "whitelist")}
        self.assertTrue(expected <= planned)
        self.assertEqual(len(planned), len(expected) + len(subject.type_cases()) * 2 + 2)
        self.assertIn("tcp/fake-restores-geosite-hit", planned)
        self.assertIn("tcp/fake-restores-geosite-miss", planned)


class SafetyTests(unittest.TestCase):
    def test_config_uses_owned_endpoints_identical_fixture_and_disabled_updates(self):
        main, other = upstream(), upstream("192.0.2.42")
        other.endpoint = "127.0.0.1:12004"
        config = subject.configuration(12001, 12002, 12005, main, other,
                                       "blacklist", ["geosite:FULL"])
        self.assertEqual(config["dns"]["enhanced-mode"], "fake-ip")
        self.assertEqual(config["dns"]["fake-ip-filter-mode"], "blacklist")
        self.assertEqual(config["dns"]["fake-ip-filter"], ["geosite:FULL"])
        self.assertEqual(config["dns"]["fake-ip-range"], "198.18.0.1/16")
        self.assertFalse(config["geo-auto-update"])
        self.assertEqual(set(config["geox-url"].values()), {"http://127.0.0.1:12005/disabled"})
        self.assertFalse(config["profile"]["store-fake-ip"])
        self.assertEqual(subject.geosite.fixture_bytes(), subject.fixture_bytes())
        self.assertNotIn("geodata-loader", config)
        self.assertNotIn("rule-providers", config)

    def test_session_passes_same_raw_fixture_to_reused_candidate(self):
        candidate = SimpleNamespace(process=Mock(), tunnel_port=12001)
        candidate.process.poll.return_value = None
        with patch.object(subject.geosite, "SiteCandidate", return_value=nullcontext(candidate)) as factory, \
             patch.object(subject, "free_port", side_effect=[12001, 12002]), \
             patch.object(subject.socket, "create_connection"), \
             patch.object(subject, "GoLoopbackBridge", return_value=nullcontext(SimpleNamespace(port=12006))):
            with subject.session("go", Path("/synthetic/go"), 12005, upstream(), upstream(),
                                 "blacklist", ["geosite:FULL"]) as actual:
                self.assertEqual(actual.dns_port, 12002)
                self.assertEqual(actual.tunnel_port, 12006)
        self.assertEqual(factory.call_args.args[3], subject.geosite.fixture_bytes())

    def test_artifacts_are_new_summary_only(self):
        summary = {"strict_common_passed": 1, "go_only": False}
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "new"
            subject.geosite.write_artifacts(summary, directory, None)
            self.assertEqual([path.name for path in directory.iterdir()], ["summary.json"])
            self.assertEqual(json.loads((directory / "summary.json").read_text()), summary)
            with self.assertRaises(FileExistsError):
                subject.geosite.write_artifacts(summary, directory, None)


class OracleTests(unittest.TestCase):
    def test_fake_a_requires_reserved_range_zero_all_queries_and_one_request(self):
        main, other = upstream(), upstream("192.0.2.42")
        candidate = SimpleNamespace(dns_port=12001)
        with patch.object(subject.dns, "query", return_value=answer()) as query:
            evidence = subject.assert_dns(candidate, "full.synthetic.test", main, other, "fake")
        query.assert_called_once_with(12001, "full.synthetic.test", 1)
        self.assertEqual(evidence["main_queries"], 0)
        self.assertEqual(evidence["other_queries"], 0)
        self.assertIn(ipaddress.ip_address(evidence["fake_address"]), subject.FAKE_RANGE)

    def test_fake_a_rejects_real_marker_wrong_family_wrong_count_and_upstream_leak(self):
        for result in (answer(data="192.0.2.41"), answer(28, "2001:db8::1"),
                       {"rcode": 0, "answers": []}):
            with self.subTest(result=result), patch.object(subject.dns, "query", return_value=result):
                with self.assertRaises(subject.geosite.CaseFailure):
                    subject.assert_dns(SimpleNamespace(dns_port=12001), "full.synthetic.test",
                                       upstream(), upstream(), "fake")
        main, other = upstream(), upstream()
        def leak(*_):
            other.records.append(("unrelated.synthetic.test", "udp", 1))
            return answer()
        with patch.object(subject.dns, "query", side_effect=leak), \
             self.assertRaises(subject.geosite.CaseFailure):
            subject.assert_dns(SimpleNamespace(dns_port=12001), "full.synthetic.test", main, other, "fake")

    def test_real_marker_requires_exact_single_query_to_selected_and_zero_other(self):
        main, other = upstream(), upstream("192.0.2.42")
        def respond(*_):
            main.records.append(("full.synthetic.test", "udp", 1))
            return answer(data=main.address)
        with patch.object(subject.dns, "query", side_effect=respond) as query:
            evidence = subject.assert_dns(SimpleNamespace(dns_port=12001), "full.synthetic.test", main, other, "real")
        self.assertEqual(evidence["main_queries"], 1)
        self.assertEqual(evidence["other_queries"], 0)
        query.assert_called_once()
        main.records.clear()
        def duplicate(*_):
            main.records.extend([("full.synthetic.test", "udp", 1)] * 2)
            return answer(data=main.address)
        with patch.object(subject.dns, "query", side_effect=duplicate), \
             self.assertRaises(subject.geosite.CaseFailure):
            subject.assert_dns(SimpleNamespace(dns_port=12001), "full.synthetic.test", main, other, "real")

    def test_nonfake_types_keep_exact_empty_or_real_contracts(self):
        candidate, main, other = SimpleNamespace(dns_port=12001), upstream(), upstream()
        with patch.object(subject.dns, "query", return_value={"rcode": 0, "answers": []}) as query:
            subject.assert_dns(candidate, "full.synthetic.test", main, other, "empty", qtype=28)
        query.assert_called_once_with(12001, "full.synthetic.test", 28)
        def txt(*_):
            main.records.append(("full.synthetic.test", "udp", 16))
            return answer(16, [main.address.encode("ascii")])
        with patch.object(subject.dns, "query", side_effect=txt):
            subject.assert_dns(candidate, "full.synthetic.test", main, other, "real", qtype=16)

    def test_failed_query_is_once_and_redacted_in_accounting(self):
        suite = subject.Suite()
        operation = Mock(side_effect=OSError("private path and token"))
        with patch.object(subject.geosite, "emit"):
            suite.case("go", "once", operation)
            suite.case("rust", "pair", lambda: {})
            suite.case("go", "pair", lambda: {})
            suite.policy("rust-only", lambda: None)
        operation.assert_called_once()
        summary = suite.summary({"once", "pair"}, go_only=False)
        self.assertEqual(summary["strict_common_passed"], 1)
        self.assertEqual(summary["strict_common_failed"], 1)
        self.assertEqual(summary["rust_policy_passed"], 1)
        self.assertNotIn("private path", json.dumps(summary))
        self.assertEqual(suite.summary({"pair"}, go_only=True)["strict_common_passed"], 0)

    def test_tcp_uses_allocated_ipv4_in_real_socks_handshake_and_checks_zero_dns(self):
        main, other = upstream(), upstream()
        candidate = SimpleNamespace(tunnel_port=12001)
        with patch.object(subject.geosite, "tcp_case", return_value={"actual_marker": "hit"}) as tunnel:
            evidence = subject.assert_fake_tunnel(candidate, "198.18.0.4", b"GEOSITE-HIT", main, other)
        tunnel.assert_called_once_with(12001, "198.18.0.4", b"GEOSITE-HIT")
        self.assertEqual(evidence["main_queries"], 0)
        self.assertEqual(evidence["other_queries"], 0)


if __name__ == "__main__":
    unittest.main()
