"""Synthetic GeoSite harness contracts. Candidate binaries are never required."""
from pathlib import Path
from types import SimpleNamespace
import json
import tempfile
import unittest
from unittest.mock import Mock, patch
import threading

import geosite_interop as subject


def fields(data):
    """Independent bounded decoder for the fixture's varint/bytes wire subset."""
    offset, result = 0, []
    def number():
        nonlocal offset
        value = 0
        for shift in range(0, 70, 7):
            if offset == len(data):
                raise ValueError("truncated varint")
            byte = data[offset]
            offset += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("oversize varint")
    while offset < len(data):
        key = number()
        if key & 7 == 0:
            value = number()
        elif key & 7 == 2:
            length = number()
            if offset + length > len(data):
                raise ValueError("truncated bytes")
            value = data[offset:offset + length]
            offset += length
        else:
            raise ValueError("unexpected wire type")
        result.append((key >> 3, value))
    return result


class FixtureTests(unittest.TestCase):
    def test_same_deterministic_raw_wire_contains_cn_and_four_domain_types(self):
        payload = subject.fixture_bytes()
        self.assertEqual(payload, subject.fixture_bytes())
        categories = {dict(fields(site))[1].decode(): fields(site)
                      for key, site in fields(payload) if key == 1}
        self.assertIn("CN", categories)
        kinds = set()
        for site in categories.values():
            kinds.update(dict(fields(domain)).get(1, 0) for key, domain in site if key == 2)
        self.assertEqual(kinds, {0, 1, 2, 3})
        self.assertIn("xn--", payload.decode("utf-8", errors="ignore"))
        self.assertIn("例子".encode(), payload)

    def test_false_bool_zero_integer_and_multiple_attributes_are_encoded_present(self):
        categories = {dict(fields(site))[1].decode(): fields(site)
                      for _, site in fields(subject.fixture_bytes())}
        entries = [fields(value) for key, value in categories["ATTR"] if key == 2]
        attributes = [dict(fields(value)) for entry in entries for key, value in entry if key == 3]
        self.assertIn({1: b"flag", 2: 0}, attributes)
        self.assertIn({1: b"zero", 3: 0}, attributes)
        self.assertTrue(any(sum(key == 3 for key, _ in entry) >= 2 for entry in entries))

    def test_cases_cover_boundaries_and_attribute_and_negation(self):
        cases = subject.route_groups()
        selectors = {selector for selector, _, _ in cases}
        self.assertTrue({"FULL", "DOMAIN", "PLAIN", "REGEX", "ATTR@flag@zero", "ATTR@!flag"} <= selectors)
        labels = {label for _, _, entries in cases for label, _, _ in entries}
        self.assertTrue({"apex", "subdomain", "case", "trailing-dot", "label-boundary", "idna"} <= labels)
        self.assertTrue(any(not expected for _, _, entries in cases for _, _, expected in entries))


class SafetyTests(unittest.TestCase):
    def test_configuration_has_only_loopback_endpoints_and_no_updates(self):
        config = subject.configuration(12001, 12002, 12003)
        self.assertIs(config["geo-auto-update"], False)
        self.assertEqual(set(config["geox-url"].values()), {"http://127.0.0.1:12002/disabled"})
        self.assertTrue({"geo-ip", "geo-site", "mmdb", "asn"} <= set(config["geox-url"]))
        self.assertEqual(config["dns"]["default-nameserver"], ["127.0.0.1:12003"])
        self.assertFalse(config["dns"]["use-system-hosts"])
        self.assertNotIn("geodata-loader", config)  # Standard Go default succinct.
        self.assertNotIn("rule-providers", config)
        self.assertNotIn("proxy-providers", config)

    def test_fixture_exists_before_spawn_and_is_deleted_after_shutdown(self):
        process = Mock()
        process.poll.return_value = None
        process.wait.return_value = 0
        observed = []
        def spawn(command, **kwargs):
            directory = Path(kwargs["cwd"])
            self.assertEqual((directory / "GeoSite.dat").read_bytes(), subject.fixture_bytes())
            self.assertEqual(json.loads((directory / "config.yaml").read_text())["mixed-port"], 12001)
            (directory / "candidate.ready").write_bytes(b"ready")
            observed.append(directory)
            return process
        with patch.object(subject.subprocess, "Popen", side_effect=spawn), \
             patch.object(subject.socket, "create_connection"):
            with subject.SiteCandidate("go", Path("/synthetic/go"),
                                       {"mixed-port": 12001}, subject.fixture_bytes()):
                self.assertTrue(observed[0].exists())
        self.assertFalse(observed[0].exists())
        process.wait.assert_called_once()

    def test_go_missing_fixture_is_rejected_before_spawn(self):
        with patch.object(subject.subprocess, "Popen") as spawn:
            for payload in (None, b"malformed"):
                with self.subTest(payload=payload), self.assertRaises(ValueError):
                    subject.SiteCandidate("go", Path("/synthetic/go"), {"mixed-port": 12001}, payload)
        spawn.assert_not_called()

    def test_artifact_directory_must_be_new_and_contains_only_redacted_results(self):
        summary = {"strict_common_passed": 1, "rust_policy_passed": 0, "results": {"go": {"tcp/full": True}}}
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "new"
            subject.write_artifacts(summary, target, None)
            self.assertEqual(list(target.iterdir()), [target / "summary.json"])
            self.assertEqual(json.loads((target / "summary.json").read_text()), summary)
            with self.assertRaises(FileExistsError):
                subject.write_artifacts(summary, target, None)

    def test_go_udp_readiness_requires_specific_bounded_startup_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "startup.log"
            self.assertFalse(subject.go_udp_ready(path))
            path.write_bytes(b"DNS server(TCP) listening at: 127.0.0.1:12003\n")
            self.assertFalse(subject.go_udp_ready(path))
            path.write_bytes(b"DNS server(UDP) listening at: 127.0.0.1:12003\n")
            self.assertTrue(subject.go_udp_ready(path))
            path.write_bytes(b"x" * (65536 + 1))
            with self.assertRaises(AssertionError):
                subject.go_udp_ready(path)

    def test_uppercase_geosite_prefix_is_common_and_runs_each_engine(self):
        from contextlib import nullcontext
        suite, candidate = Mock(), SimpleNamespace(dns_port=12003)
        main, selected = SimpleNamespace(endpoint="127.0.0.1:12004"), SimpleNamespace(endpoint="127.0.0.1:12005")
        self.assertIn("dns/geosite-prefix-case", subject.planned_cases())
        for engine in ("go", "rust"):
            with self.subTest(engine=engine), \
                 patch.object(subject, "session", return_value=nullcontext(candidate)) as session, \
                 patch.object(subject.policy, "assert_selected") as oracle:
                suite.case.side_effect = lambda _engine, _label, operation: operation()
                subject.run_prefix_case(suite, engine, Path("/synthetic/binary"), 12001, main, selected)
                self.assertEqual(session.call_args.kwargs["options"]["nameserver-policy"],
                                 {"GEOSITE:DNSMAIN": [selected.endpoint]})
                suite.case.assert_called_with(engine, "dns/geosite-prefix-case", unittest.mock.ANY)
                oracle.assert_called_once_with(candidate, "main.policy.synthetic.test", selected, (main,))


class AccountingTests(unittest.TestCase):
    def test_only_paired_verified_native_cases_count_as_strict_common(self):
        suite = subject.Suite()
        with patch.object(subject, "emit"):
            suite.case("go", "common", lambda: None)
            suite.case("rust", "common", lambda: None)
            suite.case("go", "unpaired", lambda: None)
            suite.case("rust", "failed", lambda: subject.require(False, "secret text"))
            suite.policy("resource-policy", lambda: None)
        result = suite.summary({"common", "unpaired", "failed"}, go_only=False)
        self.assertEqual(result["strict_common_passed"], 1)
        self.assertEqual(result["strict_common_failed"], 2)
        self.assertEqual(result["rust_policy_passed"], 1)
        self.assertNotIn("secret text", json.dumps(result))
        only = suite.summary({"common", "unpaired"}, go_only=True)
        self.assertEqual(only["strict_common_passed"], 0)
        self.assertEqual(only["go_observed_passed"], 2)

    def test_failed_operation_is_not_retried_and_errors_are_redacted(self):
        suite, operation = subject.Suite(), Mock(side_effect=OSError("sensitive-path"))
        with patch.object(subject, "emit") as output:
            suite.case("go", "once", operation)
        operation.assert_called_once()
        self.assertNotIn("sensitive-path", repr(output.call_args_list))

    def test_dns_oracle_rejects_wrong_marker_and_leak(self):
        selected = Mock(address="192.0.2.31", count=Mock(side_effect=[0, 1]))
        other = Mock(address="192.0.2.32", count=Mock(side_effect=[0, 1]))
        candidate = SimpleNamespace(dns_port=12001)
        response = {"rcode": 0, "answers": [{"type": 1, "data": selected.address}]}
        with patch.object(subject.policy.dns, "query", return_value=response) as query:
            with self.assertRaises(AssertionError):
                subject.policy.assert_selected(candidate, "policy.synthetic.test", selected, (other,))
        query.assert_called_once()


class NativeContractTests(unittest.TestCase):
    def test_case_expectations_follow_succinct_original_string_and_literal_attribute_keys(self):
        groups = {selector: {label: expected for label, _, expected in cases}
                  for selector, _, cases in subject.route_groups()}
        self.assertFalse(groups["PLAIN"]["case"])
        self.assertFalse(groups["REGEX"]["case"])
        self.assertTrue(groups["FULL"]["case"])
        self.assertTrue(groups["DOMAIN"]["case"])
        self.assertFalse(groups["DOMAIN"]["leading-dot"])
        self.assertFalse(groups["ATTR@!flag"]["key-absent"])
        self.assertTrue(groups["ATTR@!flag"]["literal-key-present"])
        self.assertTrue(groups["!ATTR@flag"]["key-absent"])
        self.assertFalse(groups["!ATTR@flag"]["false-key-present"])

    def test_leading_dot_is_tcp_only_and_udp_rejection_has_positive_control(self):
        self.assertEqual(subject.route_case_transports(".domain.synthetic.test"), ("tcp", "http"))
        self.assertEqual(subject.route_case_transports("domain.synthetic.test"), ("tcp", "http", "udp"))
        planned = subject.planned_cases()
        self.assertIn("tcp/domain/leading-dot", planned)
        self.assertIn("http/domain/leading-dot", planned)
        self.assertIn("http/full/trailing-dot", planned)
        self.assertNotIn("udp/domain/leading-dot", planned)
        self.assertNotIn("udp/full/leading-dot", planned)
        self.assertIn("udp/geosite-reject-no-dns", planned)
        self.assertIn("udp/geosite-reject-positive-control", planned)


    def test_http_connect_uses_the_real_http_handshake_and_exact_marker_once(self):
        for marker, accepted, expected_code in [
            (b"GEOSITE-HIT", True, None),
            (b"GEOSITE-MISS", True, "http-route-marker"),
            (b"GEOSITE-HIT", False, "http-request-rejected"),
        ]:
            with self.subTest(marker=marker, accepted=accepted), \
                 patch.object(subject, "connect") as connect, \
                 patch.object(subject, "request_tunnel", return_value={"accepted": accepted}) as request, \
                 patch.object(subject, "remaining", return_value=marker) as remaining:
                stream = connect.return_value.__enter__.return_value
                if expected_code is None:
                    evidence = subject.http_case(12001, "full.synthetic.test.", b"GEOSITE-HIT")
                    self.assertEqual(evidence["inbound_protocol"], "http")
                    self.assertEqual(evidence["actual_marker"], "hit")
                else:
                    with self.assertRaises(subject.CaseFailure) as caught:
                        subject.http_case(12001, "full.synthetic.test.", b"GEOSITE-HIT")
                    self.assertEqual(caught.exception.code, expected_code)
                connect.assert_called_once_with(12001)
                request.assert_called_once_with(stream, "http", "full.synthetic.test.", 443, b"", half_close=False)
                if accepted:
                    remaining.assert_called_once_with(stream, allow_reset=True)
                else:
                    remaining.assert_not_called()

    def test_every_route_has_http_coverage_and_uses_zero_dns_accounting(self):
        planned = subject.planned_cases()
        route_cases = {f"{group}/{label}" for _, group, cases in subject.route_groups()
                       for label, _, _ in cases}
        self.assertEqual({name[5:] for name in planned if name.startswith("http/")}, route_cases)
        self.assertEqual({name[4:] for name in planned if name.startswith("tcp/")}, route_cases)
        upstream = SimpleNamespace(lock=threading.Lock(), records=[])
        with patch.object(subject, "http_case", return_value={"actual_marker": "hit"}) as http:
            evidence = subject.route_dns(upstream, "full.synthetic.test.",
                                         lambda: subject.http_case(12001, "full.synthetic.test.", b"GEOSITE-HIT"),
                                         expected_queries=0)
        http.assert_called_once_with(12001, "full.synthetic.test.", b"GEOSITE-HIT")
        self.assertEqual(evidence["actual_target_a_queries"], 0)
        self.assertEqual(evidence["other_queries"], 0)

    def test_private_route_dns_answers_have_ttl_zero_and_a_bounded_ledger(self):
        upstream = subject.RouteUpstream("127.0.0.2")
        upstream.lock, upstream.records = threading.Lock(), []
        dns = subject.policy.dns
        request = dns.make_query("target.synthetic.test", 1, identifier=127)
        response = dns.parse_dns(upstream.answer(request, "udp"))
        self.assertEqual(response["answers"][0]["ttl"], 0)
        self.assertEqual(response["answers"][0]["data"], "127.0.0.2")
        self.assertEqual(upstream.records, [("target.synthetic.test", "udp", 1)])
        upstream.records = [None] * 4096
        with self.assertRaises(AssertionError):
            upstream.answer(request, "udp")

    def test_udp_requires_fixed_ip_source_and_marker_without_retry(self):
        for response, expected_code in [
            (("127.0.0.2", 5353, b"GEOSITE-HIT"), None),
            (("127.0.0.2", 5353, b"GEOSITE-MISS"), "udp-route-marker"),
            (("127.0.0.3", 5353, b"GEOSITE-HIT"), "udp-source-address"),
            (("127.0.0.2", 5354, b"GEOSITE-HIT"), "udp-source-address"),
        ]:
            with self.subTest(response=response), patch.object(subject.udp, "Association") as factory:
                association = factory.return_value.__enter__.return_value
                association.receive.return_value = response
                if expected_code is None:
                    evidence = subject.udp_case(12001, "target.synthetic.test", b"GEOSITE-HIT")
                    self.assertEqual(evidence["actual_source"], ["127.0.0.2", 5353])
                else:
                    with self.assertRaises(subject.CaseFailure) as caught:
                        subject.udp_case(12001, "target.synthetic.test", b"GEOSITE-HIT")
                    self.assertEqual(caught.exception.code, expected_code)
                association.send.assert_called_once()
                association.receive.assert_called_once()

    def test_dns_ledger_rejects_duplicate_other_target_wrong_type_and_wrong_transport(self):
        target = ("target.synthetic.test", "udp", 1)
        for rows, expected_queries, passes in [
            ([target], 1, True), ([], 0, True), ([], 1, False),
            ([target, target], 1, False), ([("other.synthetic.test", "udp", 1)], 1, False),
            ([("target.synthetic.test", "udp", 28)], 1, False),
            ([("target.synthetic.test", "tcp", 1)], 1, False), ([target], 0, False),
        ]:
            upstream = SimpleNamespace(lock=threading.Lock(), records=[])
            def operation():
                upstream.records.extend(rows)
                return {"expected_marker": "hit", "actual_marker": "hit"}
            with self.subTest(rows=rows, expected_queries=expected_queries):
                if passes:
                    evidence = subject.route_dns(upstream, "TARGET.synthetic.test.", operation,
                                                 expected_queries=expected_queries)
                    self.assertEqual(evidence["actual_target_a_queries"], len(rows))
                else:
                    with self.assertRaises(subject.CaseFailure) as caught:
                        subject.route_dns(upstream, "target.synthetic.test", operation,
                                          expected_queries=expected_queries)
                    self.assertEqual(caught.exception.code, "route-dns-query-count")

    def test_fixed_failure_evidence_survives_redacted_summary(self):
        suite = subject.Suite()
        with patch.object(subject, "emit") as output:
            suite.case("go", "marker", lambda: subject.ensure(
                False, "udp-route-marker", expected_marker="hit", actual_marker="miss"))
        event = output.call_args.kwargs
        self.assertEqual(event["error_code"], "udp-route-marker")
        self.assertEqual(event["evidence"], {"expected_marker": "hit", "actual_marker": "miss"})
        report = suite.summary({"marker"}, go_only=True)
        self.assertEqual(report["case_evidence"]["go"]["marker"]["error_code"], "udp-route-marker")


if __name__ == "__main__":
    unittest.main()
