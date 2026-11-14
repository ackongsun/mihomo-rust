"""Offline matrix, raw-wire, accounting and ownership contracts; no core executes."""
import copy
import ipaddress
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import fakeip_rule_interop as subject


class MatrixTests(unittest.TestCase):
    def test_all_eight_types_have_both_terminating_actions(self):
        groups = {group["name"]: group for group in subject.static_groups()}
        for kind in subject.RULE_TYPES:
            for action in ["real-ip", "fake-ip"]:
                group = groups["type/" + kind + "/" + action]
                self.assertTrue(group["probes"])
                self.assertEqual(group["probes"][0]["real"], action == "real-ip")
                self.assertEqual(group["filters"][-1], "MATCH," + ("fake-ip" if action == "real-ip" else "real-ip"))
        self.assertEqual(len(subject.RULE_TYPES), 8)

    def test_case_regex_binary_and_resource_truth_tables_remain_explicit(self):
        groups = {group["name"]: group for group in subject.static_groups()}
        for kind in ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"]:
            self.assertFalse(groups["wire-case/" + kind]["probes"][1]["real"])
        self.assertTrue(groups["wire-case/DOMAIN-REGEX"]["probes"][1]["real"])
        self.assertIn("regex/backref", groups)
        for name in ["lookahead", "negative-lookahead", "lookbehind", "negative-lookbehind", "comma", "disable-i", "local-i"]:
            self.assertIn("regex/" + name, groups)
        self.assertTrue(groups["raw/decimal"]["probes"][0]["real"])
        self.assertFalse(groups["raw/octal-is-not-decimal"]["probes"][0]["expected_type_match"])
        self.assertTrue(groups["raw/octal-is-not-decimal"]["probes"][0]["real"])
        self.assertEqual(groups["raw/octal-is-not-decimal"]["filters"][-1], "MATCH,real-ip")
        self.assertTrue(groups["raw/wildcard-four-presentation-bytes"]["probes"][0]["real"])
        self.assertFalse(groups["raw/wildcard-not-one-unicode-char"]["probes"][0]["expected_type_match"])
        self.assertEqual(groups["provider/mrs/real-ip"]["files"]["domain.mrs"], subject.providers.load_fixture("domain"))
        self.assertIn("raw:Case", groups["provider/raw-colon-name"]["providers"])

    def test_provider_case_profiles_use_independent_cold_queries(self):
        groups = {group["name"]: group for group in subject.static_groups()}
        for behavior in ["classical-domain", "classical-suffix", "classical-keyword",
                         "domain-exact", "domain-suffix", "domain-mrs"]:
            item = groups["provider-case/" + behavior]
            self.assertTrue(item["fresh_candidate_per_probe"])
            expected = behavior.startswith("domain-")
            self.assertEqual(item["probes"][1]["real"], expected)
            self.assertEqual(item["probes"][2]["real"], expected)

    def test_late_invalid_and_missing_resources_are_startup_negatives(self):
        groups = {group["name"]: group for group in subject.negative_groups()}
        for name in ["late-regex", "late-missing-provider", "missing-provider", "ipcidr-provider",
                     "missing-geosite-category", "unsupported-direct-network"]:
            self.assertIn(name, groups)
        self.assertEqual(groups["late-regex"]["filters"][0], "MATCH,fake-ip")
        self.assertEqual(groups["late-missing-provider"]["filters"][0], "MATCH,fake-ip")

    def test_each_go_boundary_discovery_has_the_same_active_rust_rejection_fixture(self):
        names = {group["name"] for group in subject.discovery_groups()}
        self.assertTrue({"unicode-literal", "unicode-escape", "unicode-property",
                         "conditional", "balancing", "forward-reference"} <= names)
        self.assertFalse(any(name in subject.planned_groups() for name in names))
        rejections = {group["name"]: group for group in subject.profile_rejection_groups()}
        self.assertEqual(len(rejections), 7)
        for item in subject.discovery_groups():
            policy = rejections["regex-profile/" + item["name"]]
            self.assertEqual(policy["filters"],
                             ["DOMAIN-REGEX," + item["pattern"] + ",real-ip", "MATCH,fake-ip"])
            self.assertEqual(policy["providers"], {})
            self.assertIn(policy["name"], subject.RUST_POLICIES)
        self.assertEqual(len(subject.RUST_POLICIES), 10)

    def test_admitted_capture_groups_have_discriminating_positive_and_negative_probes(self):
        groups = {group["name"]: group for group in subject.static_groups()}
        for name in ["named-capture", "atomic-capture", "quantified-capture", "assertion-capture"]:
            item = groups["regex/" + name]
            self.assertTrue(item["probes"][0]["real"])
            self.assertFalse(item["probes"][1]["real"])
        self.assertIn(r"\k<unit>", groups["regex/named-capture"]["filters"][0])
        self.assertIn(r"(?>", groups["regex/atomic-capture"]["filters"][0])
        self.assertIn(r"(?:(a)|b)+\1", groups["regex/quantified-capture"]["filters"][0])

    def test_rust_startup_dispatch_includes_every_profile_rejection_and_old_bound(self):
        suite = subject.Suite()
        with tempfile.TemporaryDirectory() as temporary, \
             patch.object(subject.providers, "free_port", side_effect=[12001, 12002, 12003] * 32), \
             patch.object(subject.shared, "emit"), \
             patch.object(subject.shared, "reject_configuration", return_value={"exit_code": 1}) as rejected:
            subject.run_negative(suite, "rust", Path("/not-executed"),
                                 Path(temporary), SimpleNamespace(port=12004), 12005)
        labels = {label.removeprefix("rust-policy/") for label, passed in suite.results["rust"].items()
                  if label.startswith("rust-policy/") and passed}
        self.assertEqual(labels, subject.RUST_POLICIES - {"reload/noncollision-stable-reverse"})
        self.assertEqual(rejected.call_count, len(subject.negative_groups()) + len(labels))
        for call in rejected.call_args_list:
            config = call.args[2]
            self.assertEqual(config["dns"]["enhanced-mode"], "fake-ip")
            self.assertEqual(config["dns"]["fake-ip-filter-mode"], "rule")
            self.assertEqual(config["rules"], ["MATCH,DIRECT"])

    def test_configuration_only_dns_filters_reference_providers(self):
        with patch.object(subject.providers, "free_port", side_effect=[12001, 12002, 12003]):
            config = subject.configuration(SimpleNamespace(port=12004), 12005,
                {"p": {"type": "inline", "behavior": "domain", "payload": ["hit.test"]}},
                ["RULE-SET,p,real-ip", "MATCH,fake-ip"])
        self.assertEqual(config["rules"], ["MATCH,DIRECT"])
        self.assertEqual(config["dns"]["fake-ip-filter-mode"], "rule")
        self.assertFalse(config["dns"]["use-system-hosts"])
        self.assertFalse(config["profile"]["store-fake-ip"])
        self.assertFalse(config["geo-auto-update"])
        self.assertEqual(set(config["geox-url"].values()), {"http://127.0.0.1:12005/unused"})


class RawWireTests(unittest.TestCase):
    def test_raw_labels_preserve_non_ascii_bytes_and_use_decimal_presentation(self):
        labels = [b"\xff", b"raw", b"test"]
        self.assertEqual(subject.presentation(labels), r"\255.raw.test")
        wire = subject.make_raw_query(labels, 0x4411)
        decoded, end = subject.read_labels(wire, 12)
        self.assertEqual(decoded, labels)
        self.assertEqual(struct.unpack_from("!HH", wire, end), (1, 1))
        self.assertEqual(wire[12], 1)
        self.assertEqual(wire[13], 255)

    def test_raw_reader_bounds_labels_and_compression_cycles(self):
        for wire in [b"\xc0\x00", b"\x40", b"\x02x", b"\x01\xff"]:
            with self.subTest(wire=wire), self.assertRaises(AssertionError):
                subject.read_labels(wire, 0)
        for labels in [[b""], [b"x" * 64], [b"x" * 63] * 5]:
            with self.assertRaises(AssertionError):
                subject.make_raw_query(labels, 1)

    def test_raw_response_validates_question_identity_and_exact_a_answer(self):
        labels = [b"\xff", b"raw", b"test"]
        query = subject.make_raw_query(labels, 0x4411)
        wire = subject.raw_a_response(query, ipaddress.IPv4Address("192.0.2.41"))
        self.assertEqual(subject.parse_raw_a(wire, labels, 0x4411), "192.0.2.41")
        for changed in [wire[:1] + bytes([wire[1] ^ 1]) + wire[2:], wire[:-1]]:
            with self.assertRaises(AssertionError):
                subject.parse_raw_a(changed, labels, 0x4411)
        with self.assertRaises(AssertionError):
            subject.parse_raw_a(wire, [b"other", b"raw", b"test"], 0x4411)

    def test_raw_query_is_sent_once_and_timeout_is_not_retried(self):
        stream = Mock()
        stream.__enter__ = Mock(return_value=stream)
        stream.__exit__ = Mock(return_value=False)
        stream.recvfrom.side_effect = TimeoutError("synthetic timeout")
        with patch.object(subject.socket, "socket", return_value=stream):
            with self.assertRaises(TimeoutError):
                subject.raw_query(12001, [b"\xff", b"raw", b"test"], 0x4411)
        stream.sendto.assert_called_once()
        stream.recvfrom.assert_called_once()


class AccountingTests(unittest.TestCase):
    def test_categories_never_inflate_common_passes_and_missing_policies_fail(self):
        suite = subject.Suite()
        with patch.object(subject.shared, "emit"):
            for engine in ["go", "rust"]:
                suite.case(engine, subject.RELOAD_COMMON, lambda: {})
                suite.case(engine, "reject", lambda: {}, category="negative-configuration")
        result = suite.summary({subject.RELOAD_COMMON}, {"reject"}, go_only=False)
        self.assertEqual(result["strict_common_passed"], 1)
        self.assertEqual(result["per_engine_strict_passed"], 2)
        self.assertEqual(result["negative_configuration_engine_passed"], 2)
        self.assertEqual(result["rust_policy_failed"], 10)
        self.assertEqual(result["planned_rust_policy_cases"], 10)
        self.assertEqual(result["rust_policy_labels"], sorted(subject.RUST_POLICIES))
        self.assertEqual(result["go_observation_failed"], 1)
        self.assertEqual(subject.exit_status(result), 1)

    def test_baseline_pins_version_labels_oracles_binary_revision_and_three_observations(self):
        observations = {name: {"go": {"value": name}} for name in subject.BASELINE_OBSERVATIONS}
        baseline = {"contract_version": subject.CONTRACT_VERSION, "go_only": True,
                    "full_matrix_executed": True, "go_observed_failed": 0,
                    "go_negative_configuration_failed": 0, "go_observation_failed": 0,
                    "discovery_failures": {}, "lifecycle_failures": {},
                    "binary_sha256": {"go": "owned-go"}, "fixed_go_revision": subject.GO_REVISION,
                    "planned_common_labels": sorted(subject.planned_groups()),
                    "oracle_sha256": subject.oracle_digest(), "observations": observations,
                    "rust_policy_labels": sorted(subject.RUST_POLICIES),
                    "go_discoveries": {item["name"]: {"accepted": True} for item in subject.discovery_groups()}}
        subject.validate_baseline(baseline, "owned-go", observations, baseline["go_discoveries"])
        for changed in [dict(baseline, full_matrix_executed=False),
                        dict(baseline, contract_version="old"),
                        dict(baseline, fixed_go_revision="wrong"),
                        dict(baseline, binary_sha256={"go": "wrong"}),
                        dict(baseline, planned_common_labels=["wrong"]),
                        dict(baseline, oracle_sha256="wrong"),
                        dict(baseline, rust_policy_labels=["old-three-only"]),
                        dict(baseline, observations={}),
                        dict(baseline, go_discoveries={})]:
            with self.assertRaises(AssertionError):
                subject.validate_baseline(changed, "owned-go", observations, baseline["go_discoveries"])
        changed_observations = copy.deepcopy(observations)
        changed_observations[subject.BASELINE_OBSERVATIONS[0]]["go"]["value"] = "changed"
        with self.assertRaises(AssertionError):
            subject.validate_baseline(baseline, "owned-go", changed_observations, baseline["go_discoveries"])

    def test_failure_is_once_and_private_exception_text_is_not_reported(self):
        suite = subject.Suite()
        call = Mock(side_effect=OSError("private path token"))
        with patch.object(subject.shared, "emit"):
            suite.case("go", "one", call)
        call.assert_called_once()
        self.assertNotIn("private path token", json.dumps(suite.evidence))

    def test_fixed_go_memory_observation_and_rust_failures_remain_terminal(self):
        self.assertEqual(subject.exit_status({"rust_policy_failed": 1}), 1)
        self.assertEqual(subject.exit_status({"go_observation_failed": 1}), 1)
        self.assertEqual(subject.exit_status({"discovery_failures": {"go": "invalid"}}), 1)


if __name__ == "__main__":
    unittest.main()
