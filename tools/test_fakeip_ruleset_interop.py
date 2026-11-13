"""Offline safety and accounting contracts for the Fake-IP rule-set harness."""
from contextlib import nullcontext
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import fakeip_ruleset_interop as subject


def upstream():
    return SimpleNamespace(port=12004, endpoint="127.0.0.1:12004")


def go_reload_snapshot():
    return {"old_address": "198.18.0.4", "fresh_address": "198.18.0.4", "same_address": True,
            "profile_store_fake_ip": False, "original_noncollision_invariant": False,
            "compared_as_common": False, "old_reverse": {"marker": "MISS", "client_tunnels": 1,
                "main_queries": 0, "other_queries": 0, "unexpected_queries": 0,
                "sink_domain_ledger_available": False}}


class MatrixTests(unittest.TestCase):
    def test_static_oracles_include_classical_metadata_and_literal_selectors(self):
        groups = {group["name"]: group for group in subject.static_groups()}
        self.assertTrue({"domain-text", "domain-mrs", "classical-domain-ip", "classical-tcp",
                         "classical-udp", "classical-dst-zero", "classical-src-zero",
                         "classical-in-zero", "empty-domain", "raw-case-or",
                         "literal-bang-at-colon-cutoff"} <= groups.keys())
        self.assertEqual(groups["raw-case-or"]["filters"], ["RuLe-SeT:Case,case"])
        self.assertEqual(set(groups["raw-case-or"]["providers"]), {"Case", "case"})
        literal = groups["literal-bang-at-colon-cutoff"]
        self.assertEqual(literal["filters"], ["rule-set:!literal@tag,分类:ignored,not-ref"])
        self.assertNotIn("not-ref", literal["providers"])
        self.assertEqual(groups["classical-tcp"]["probes"][0][1], True)
        self.assertEqual(groups["classical-udp"]["probes"][0][1], False)
        self.assertTrue(all(groups[name]["probes"][0][1] for name in
                            ["classical-dst-zero", "classical-src-zero", "classical-in-zero"]))
        self.assertEqual(groups["domain-mrs"]["files"]["domain.mrs"],
                         subject.providers.load_fixture("domain"))

    def test_ipcidr_and_missing_provider_are_negative_configurations(self):
        groups = {group["name"]: group for group in subject.negative_groups()}
        self.assertTrue({"missing-provider", "ipcidr-provider", "raw-case-missing",
                         "literal-at-missing", "literal-bang-missing"} <= groups.keys())
        self.assertEqual(groups["ipcidr-provider"]["providers"]["p"]["behavior"], "ipcidr")
        self.assertNotIn("ipcidr-provider", {x["name"] for x in subject.static_groups()})

    def test_planned_groups_are_complete_unique_and_keep_cache_out_of_common(self):
        planned = subject.planned_groups()
        self.assertEqual(len(planned), len(subject.static_groups()) * 2 + 5)
        self.assertIn("http/blacklist/add-remove", planned)
        self.assertIn("http/whitelist/add-remove", planned)
        self.assertIn(subject.RELOAD_COMMON, planned)
        self.assertFalse(any("same-name" in name for name in planned))


class FixtureTests(unittest.TestCase):
    def test_configuration_only_filters_reference_providers_and_never_real_resources(self):
        catalog = {"p": {"type": "inline", "behavior": "domain", "payload": ["hit.synthetic.test"]}}
        with patch.object(subject.providers, "free_port", side_effect=[12001, 12002, 12003]):
            config = subject.configuration(upstream(), 12005, catalog, "whitelist", ["rule-set:p"])
        self.assertEqual(config["rule-providers"], catalog)
        self.assertEqual(config["rules"], ["MATCH,DIRECT"])
        self.assertFalse(any(rule.startswith("RULE-SET,") for rule in config["rules"]))
        self.assertEqual(config["dns"]["fake-ip-filter"], ["rule-set:p"])
        self.assertEqual(config["dns"]["fake-ip-filter-mode"], "whitelist")
        self.assertEqual(config["dns"]["enhanced-mode"], "fake-ip")
        self.assertFalse(config["profile"]["store-fake-ip"])
        self.assertEqual(set(config["geox-url"].values()), {"http://127.0.0.1:12005/unused"})

    def test_candidate_waits_for_provider_and_dns_readiness_before_bridge(self):
        config = {"mixed-port": 12001}
        candidate = SimpleNamespace(config=config)
        with patch.object(subject.providers, "ProviderCandidate", return_value=nullcontext(candidate)), \
             patch.object(subject.providers, "ready") as ready, \
             patch.object(subject.policy, "wait_dns", return_value=12003) as wait_dns, \
             patch.object(subject, "GoLoopbackBridge", return_value=nullcontext(SimpleNamespace(port=12006))):
            with subject.session("go", Path("/synthetic/go"), Path("/synthetic/owned"), config, {"p": 1}) as actual:
                self.assertEqual(actual.dns_port, 12003)
                self.assertEqual(actual.tunnel_port, 12006)
        ready.assert_called_once_with(candidate, {"p": 1})
        wait_dns.assert_called_once_with(candidate, "go")

    def test_startup_rejection_runs_once_in_owned_directory_and_hides_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            result = SimpleNamespace(returncode=1)
            with patch.object(subject.subprocess, "run", return_value=result) as run:
                evidence = subject.reject_configuration(Path("/synthetic/go"), directory, {"rules": []})
            self.assertEqual(evidence["category"], "negative-configuration")
            self.assertEqual(evidence["exit_code"], 1)
            run.assert_called_once()
            args, options = run.call_args
            self.assertEqual(args[0], ["/synthetic/go", "-d", str(directory)])
            self.assertEqual(options["cwd"], directory)
            self.assertEqual(options["stdout"], subject.subprocess.DEVNULL)
            self.assertEqual(options["stderr"], subject.subprocess.DEVNULL)
            self.assertEqual(options["timeout"], subject.START_TIMEOUT)
            self.assertEqual(json.loads((directory / "config.yaml").read_text()), {"rules": []})

    def test_startup_rejection_requires_normal_exit_one_not_crash_success_or_other_error(self):
        for code in [-9, 0, 2]:
            with self.subTest(returncode=code), tempfile.TemporaryDirectory() as temporary, \
                 patch.object(subject.subprocess, "run", return_value=SimpleNamespace(returncode=code)) as run:
                with self.assertRaises(AssertionError):
                    subject.reject_configuration(Path("/synthetic/go"), Path(temporary), {"rules": []})
                run.assert_called_once()

    def test_reload_diagnostic_records_exact_stage_without_retry_or_private_exception(self):
        trace = []
        operation = Mock(side_effect=OSError("private exception detail"))
        with patch.object(subject, "emit"), self.assertRaises(subject.fake.geosite.CaseFailure) as raised:
            subject.reload_step("put-config", operation, trace)
        operation.assert_called_once()
        self.assertEqual(raised.exception.code, "reload-stage-failed")
        self.assertEqual(raised.exception.evidence["stage"], "put-config")
        self.assertEqual(trace, [{"stage": "put-config", "state": "entered"}])
        self.assertNotIn("private exception detail", json.dumps(raised.exception.evidence))

    def test_failure_capture_is_bounded_redacted_and_kept_in_new_owned_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            capture = directory / "startup.log"
            capture.write_text("old\n" * 20000 + subject.providers.TOKEN + " " + str(directory), encoding="utf-8")
            destination = directory / "diagnostics"
            destination.mkdir()
            with capture.open("ab") as output:
                candidate = SimpleNamespace(output=output, directory=directory)
                evidence = subject.capture_reload_log(candidate, destination, "go")
            saved = destination / evidence["file"]
            self.assertTrue(saved.is_file())
            self.assertLessEqual(saved.stat().st_size, subject.MAX_DIAGNOSTIC_TAIL)
            self.assertNotIn(subject.providers.TOKEN, saved.read_text())
            self.assertNotIn(str(directory), saved.read_text())
            self.assertTrue(evidence["truncated"])

    def test_reverse_observation_accepts_only_the_two_owned_markers(self):
        for marker, expected in [(b"RULESET-HIT", "HIT"), (b"RULESET-MISS", "MISS"),
                                 (b"UNKNOWN", None)]:
            with self.subTest(marker=marker), \
                 patch.object(subject.fake, "snapshot", return_value=[0, 0]), \
                 patch.object(subject.fake, "query_counts", return_value={
                     "main_queries": 0, "other_queries": 0, "unexpected_queries": 0}), \
                 patch.object(subject.fake.geosite, "connect", return_value=nullcontext(object())), \
                 patch.object(subject.fake.geosite, "request_tunnel", return_value={"accepted": True}) as request, \
                 patch.object(subject.fake.geosite, "remaining", return_value=marker):
                operation = lambda: subject.observe_reverse_marker(
                    SimpleNamespace(tunnel_port=12001), "198.18.0.4", object(), object())
                if expected is None:
                    with self.assertRaises(subject.fake.geosite.CaseFailure):
                        operation()
                else:
                    evidence = operation()
                    self.assertEqual(evidence["marker"], expected)
                    self.assertEqual(evidence["client_tunnels"], 1)
                    request.assert_called_once()

    def test_reload_splits_exact_go_observation_from_mandatory_stronger_rust_policy(self):
        cases = [("go", "198.18.0.4", ["MISS"], True),
                 ("go", "198.18.0.5", ["HIT"], False),
                 ("rust", "198.18.0.4", [], False),
                 ("rust", "198.18.0.5", ["MISS"], False),
                 ("rust", "198.18.0.5", ["HIT", "HIT"], False),
                 ("rust", "198.18.0.5", ["HIT", "MISS"], True)]
        for engine, fresh, markers, expected in cases:
            with self.subTest(engine=engine, fresh=fresh, markers=markers), tempfile.TemporaryDirectory() as temporary:
                suite = subject.Suite()
                directory = Path(temporary)
                capture = directory / "startup.log"
                capture.write_text("synthetic startup\n")
                with capture.open("ab") as output:
                    candidate = SimpleNamespace(api=12002, output=output, directory=directory)
                    hit = SimpleNamespace(port=12004, marker=b"RULESET-HIT")
                    miss = SimpleNamespace(port=12005, marker=b"RULESET-MISS")
                    returns = [{"marker": marker, "main_queries": 0, "other_queries": 0,
                                "unexpected_queries": 0, "client_tunnels": 1,
                                "sink_domain_ledger_available": False} for marker in markers]
                    with patch.object(subject.providers, "free_port", side_effect=[12001, 12002, 12003]), \
                         patch.object(subject.fake.geosite.geoip, "RouteSink", side_effect=[nullcontext(hit), nullcontext(miss)]), \
                         patch.object(subject, "session", return_value=nullcontext(candidate)), \
                         patch.object(subject.fake, "assert_dns", side_effect=[{"fake_address": "198.18.0.4"}, {}, {"fake_address": fresh}]), \
                         patch.object(subject.fake, "assert_fake_tunnel", return_value={}), \
                         patch.object(subject, "request", return_value=SimpleNamespace(status=204, body=b"")), \
                         patch.object(subject.providers, "ready"), patch.object(subject.policy, "wait_dns"), \
                         patch.object(subject, "observe_reverse_marker", side_effect=returns), patch.object(subject, "emit"):
                        subject.run_reload(suite, engine, Path("/synthetic/" + engine), directory,
                                           upstream(), upstream(), 12006)
                self.assertTrue(suite.results[engine]["common/" + subject.RELOAD_COMMON])
                key = "go-observation/reload/memory-pool-reuse" if engine == "go" else "rust-policy/reload/noncollision-stable-reverse"
                self.assertEqual(suite.results[engine][key], expected)
                if engine == "go" and expected:
                    observation = suite.observations[subject.RELOAD_OBSERVATION]["go"]
                    self.assertTrue(observation["same_address"])
                    self.assertFalse(observation["original_noncollision_invariant"])
                    self.assertIs(observation["profile_store_fake_ip"], False)
                if engine == "rust" and fresh == "198.18.0.4":
                    self.assertIn("reload-allocation-collision", json.dumps(suite.evidence))


class AccountingTests(unittest.TestCase):
    def test_negative_configuration_and_observations_never_inflate_common_groups(self):
        suite = subject.Suite()
        with patch.object(subject, "emit"):
            for engine in ["go", "rust"]:
                suite.case(engine, "common", lambda: {"ok": True})
                suite.case(engine, "reject", lambda: {}, category="negative-configuration")
                suite.observe(engine, "same-name", {"answer": "fake"})
        result = suite.summary({"common"}, {"reject"}, go_only=False)
        self.assertEqual(result["strict_common_passed"], 1)
        self.assertEqual(result["negative_configuration_common_passed"], 1)
        self.assertEqual(result["per_engine_strict_passed"], 2)
        self.assertEqual(result["negative_configuration_engine_passed"], 2)
        self.assertFalse(result["cache_publication_compared_as_common"])
        baseline = suite.summary({"common"}, {"reject"}, go_only=True)
        self.assertEqual(baseline["strict_common_passed"], 0)
        self.assertEqual(baseline["go_observed_passed"], 1)

    def test_functional_failure_is_not_retried_and_exception_text_is_redacted(self):
        suite = subject.Suite()
        operation = Mock(side_effect=OSError("private-secret-path"))
        with patch.object(subject, "emit"):
            suite.case("go", "once", operation)
        operation.assert_called_once()
        result = suite.summary({"once"}, set(), go_only=True)
        self.assertEqual(result["go_observed_failed"], 1)
        self.assertNotIn("private-secret-path", json.dumps(result))

    def test_cache_classifier_rejects_bad_rcode_and_unknown_real_destinations(self):
        def answer(value):
            return {"rcode": 0, "answers": [{"type": 1, "data": value}]}
        self.assertEqual(subject.classify_answer(answer("198.18.0.4"), "192.0.2.41"), "fake")
        self.assertEqual(subject.classify_answer(answer("192.0.2.41"), "192.0.2.41"), "real")
        for value in [answer("203.0.113.7"), {"rcode": 2, "answers": []},
                      {"rcode": 0, "answers": []}]:
            with self.assertRaises(AssertionError):
                subject.classify_answer(value, "192.0.2.41")

    def test_paired_cache_comparison_requires_successful_independent_same_go_baseline(self):
        observations = {label: {"go": {"phases": [{"answer": "real"}]}}
                        for label in subject.BASELINE_OBSERVATIONS}
        observations[subject.RELOAD_OBSERVATION] = {"go": go_reload_snapshot()}
        baseline = {"go_only": True, "full_matrix_executed": True,
                    "contract_version": subject.CONTRACT_VERSION, "go_reload_observation_failed": 0,
                    "oracle_sha256": subject.oracle_digest(),
                    "planned_common_labels": sorted(subject.planned_groups()),
                    "go_observed_failed": 0, "go_negative_configuration_failed": 0,
                    "lifecycle_failures": {}, "observation_failures": {},
                    "planned_common_groups": 27, "binary_sha256": {"go": "owned-go"},
                    "observations": observations}
        subject.validate_go_baseline(baseline, "owned-go", 27, observations)
        for altered in [dict(baseline, go_only=False), dict(baseline, go_observed_failed=1),
                        dict(baseline, full_matrix_executed=False),
                        dict(baseline, contract_version="original-noncollision-oracle"),
                        dict(baseline, go_reload_observation_failed=1),
                        dict(baseline, oracle_sha256="changed-oracle"),
                        dict(baseline, planned_common_labels=["different-label"] * 27),
                        dict(baseline, binary_sha256={"go": "other"}),
                        dict(baseline, observations={})]:
            with self.assertRaises(AssertionError):
                subject.validate_go_baseline(altered, "owned-go", 27, observations)

    def test_missing_rust_policy_and_go_reload_observation_fail_independently_of_common_counts(self):
        suite = subject.Suite()
        with patch.object(subject, "emit"):
            for engine in ["go", "rust"]:
                suite.case(engine, subject.RELOAD_COMMON, lambda: {})
        summary = suite.summary({subject.RELOAD_COMMON}, set(), go_only=False)
        self.assertEqual(summary["strict_common_passed"], 1)
        self.assertEqual(summary["rust_policy_failed"], 1)
        self.assertEqual(summary["go_reload_observation_failed"], 1)
        self.assertEqual(subject.exit_status({"rust_policy_failed": 1}), 1)
        self.assertEqual(subject.exit_status({"go_reload_observation_failed": 1}), 1)

    def test_fixed_go_memory_observation_rejects_changed_marker_scope_queries_and_missing_data(self):
        valid = go_reload_snapshot()
        subject.validate_go_memory_pool(valid)
        for altered in [{}, dict(valid, fresh_address="198.18.0.5"),
                        dict(valid, profile_store_fake_ip=True),
                        dict(valid, original_noncollision_invariant=True),
                        dict(valid, old_reverse=dict(valid["old_reverse"], marker="HIT")),
                        dict(valid, old_reverse=dict(valid["old_reverse"], main_queries=1)),
                        dict(valid, old_reverse=dict(valid["old_reverse"], unexpected_queries=1))]:
            with self.assertRaises(AssertionError):
                subject.validate_go_memory_pool(altered)


if __name__ == "__main__":
    unittest.main()
