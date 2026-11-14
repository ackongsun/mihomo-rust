"""Unprivileged contracts for automatic selection acceptance fixtures."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import automatic_selection_interop as subject
from controller_interop import Response


class ConfigurationTests(unittest.TestCase):
    def test_synthetic_literal_targets_and_persisted_groups(self):
        config = subject.configuration(12001, 12002, 12003, 12004, 12005)
        self.assertEqual(config["external-controller"], "127.0.0.1:12001")
        self.assertEqual(config["profile"], {"store-selected": True})
        self.assertFalse(config["dns"]["enable"])
        self.assertFalse(config["geo-auto-update"])
        self.assertEqual(config["rules"], ["MATCH,choice"])
        self.assertTrue(all(node["server"] == "127.0.0.1" for node in config["proxies"]))
        self.assertEqual([node["port"] for node in config["proxies"]], [12004, 12005])
        groups = config["proxy-groups"]
        self.assertEqual([group["type"] for group in groups], ["select", "url-test", "fallback", "load-balance"])
        self.assertTrue(all(group["url"] == "http://127.0.0.1:12003/health" for group in groups[1:]))
        self.assertTrue(all(group["interval"] == 1 and "lazy" not in group for group in groups[1:]))
        self.assertTrue(all(url.startswith("http://127.0.0.1:12003/") for url in config["geox-url"].values()))

    def test_only_go_fixture_explicitly_requests_eager_health(self):
        common = subject.configuration(12001, 12002, 12003, 12004, 12005)
        rust = subject.candidate_configuration("rust", 12001, 12002, 12003, 12004, 12005)
        go = subject.candidate_configuration("go", 12001, 12002, 12003, 12004, 12005)
        self.assertEqual(rust, common)
        self.assertNotIn("lazy", go["proxy-groups"][0])
        for group in go["proxy-groups"][1:]:
            self.assertIs(group.pop("lazy"), False)
        self.assertEqual(go, common)
        self.assertTrue(all("lazy" not in group for group in common["proxy-groups"]))

    def test_unicode_automatic_group_is_one_percent_encoded_path_segment(self):
        self.assertEqual(subject.named_path("proxies", subject.AUTO),
                         "/proxies/%E8%87%AA%E5%8A%A8%E9%80%89%E6%8B%A9")


class ArtifactTests(unittest.TestCase):
    def test_digest_changes_when_binary_input_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "synthetic"
            path.write_bytes(b"before")
            before = subject.digest(path)
            self.assertEqual(len(before), 64)
            self.assertEqual(before, subject.digest(path))
            path.write_bytes(b"after")
            self.assertNotEqual(before, subject.digest(path))

    def test_report_preserves_structured_evidence_and_counts_failures(self):
        output = io.StringIO()
        report = subject.Report(output)
        with patch("builtins.print"):
            report.emit("VIEW", fixed="node-b", now="node-a")
            report.case("pass", lambda: None)
            report.case("fail", lambda: subject.require(False, "synthetic failure"))
        records = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([record["kind"] for record in records], ["VIEW", "PASS", "FAIL"])
        self.assertEqual(records[0]["fixed"], "node-b")
        self.assertEqual(records[0]["now"], "node-a")
        self.assertEqual(report.failed, 1)

    def test_put_is_exactly_one_functional_request(self):
        candidate = type("Candidate", (), {"api": 12001, "name": "rust"})()
        report = subject.Report(io.StringIO())
        with patch.object(subject, "request", return_value=Response(204, {}, b"")) as request, \
                patch("builtins.print"):
            subject.put(candidate, subject.AUTO, "node-b", report)
        self.assertEqual(request.call_count, 1)
        self.assertEqual(request.call_args.args, (12001, "PUT", subject.named_path("proxies", subject.AUTO)))
        self.assertEqual(request.call_args.kwargs["body"], {"name": "node-b"})

    def test_automatic_view_schema_failures_are_reported_as_assertions(self):
        candidate = type("Candidate", (), {"api": 12001, "name": "rust"})()
        for value in ({"now": "node-a"}, {"fixed": None, "now": "node-a"},
                      {"fixed": "", "now": None}, {"fixed": "", "now": ""}):
            output = io.StringIO()
            report = subject.Report(output)
            with patch.object(subject, "get", return_value=value), patch("builtins.print"):
                report.case("view-schema", lambda: subject.state(candidate, subject.AUTO, report, "schema"))
            records = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual([record["kind"] for record in records], ["VIEW", "FAIL"])
            self.assertEqual(report.failed, 1)


class ReadinessTests(unittest.TestCase):
    def test_rust_uses_routing_publication_without_api_history(self):
        groups = {"auto": {"health-stale": False, "last-probe-age-ms": 5}}
        self.assertTrue(subject.readiness_predicate("rust", groups, [], [1, 1]))
        for invalid in ({}, {"auto": {}},
                        {"auto": {"health-stale": True, "last-probe-age-ms": 5}},
                        {"auto": {"health-stale": False, "last-probe-age-ms": None}},
                        {"auto": {"health-stale": False, "last-probe-age-ms": True}}):
            self.assertFalse(subject.readiness_predicate("rust", invalid, [[{"delay": 10}]] * 2, [1, 1]))
        self.assertFalse(subject.readiness_predicate("rust", groups, [], [0, 1]))

    def test_go_requires_real_url_history_even_when_rust_fields_exist(self):
        groups = {"auto": {"health-stale": False, "last-probe-age-ms": 5}}
        self.assertFalse(subject.readiness_predicate("go", groups, [], [1, 1]))
        self.assertFalse(subject.readiness_predicate("go", groups, [[], []], [1, 1]))
        self.assertFalse(subject.readiness_predicate("go", groups, [[{"delay": 10}], [{"delay": 0}]], [1, 1]))
        self.assertTrue(subject.readiness_predicate("go", {}, [[{"delay": 10}]] * 2, [1, 1]))
        self.assertTrue(subject.readiness_predicate("go", {}, [[{"delay": 10}], [{"delay": 0}]], [1, 1],
                                                    node_alive=(True, False)))

    def test_phase_requires_new_heads_fresh_publication_and_expected_selection(self):
        groups = {"auto": {"health-stale": False, "last-probe-age-ms": 5, "now": "node-a", "fixed": ""}}
        arguments = {"baseline": [1, 1], "elapsed_ms": 10,
                     "expected": {"auto": {"now": "node-a", "fixed": ""}}}
        self.assertTrue(subject.readiness_predicate("rust", groups, [], [2, 2], **arguments))
        self.assertFalse(subject.readiness_predicate("rust", groups, [], [1, 2], **arguments))
        self.assertFalse(subject.readiness_predicate("rust", groups, [], [2, 2],
                                                     **dict(arguments, elapsed_ms=4)))
        self.assertFalse(subject.readiness_predicate("rust", groups, [], [2, 2],
                                                     **dict(arguments, expected={"auto": {"now": "node-b"}})))


if __name__ == "__main__":
    unittest.main()
