"""Pure helper and owned-resource contracts; no candidate binary is executed."""
import hashlib
import http.client
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import rule_provider_interop as subject


class FixtureConfigurationTests(unittest.TestCase):
    def test_single_query_fixture_disables_ipv6_for_both_dns_and_outbound_resolution(self):
        with patch.object(subject, "free_port", side_effect=[12001, 12002, 12003]):
            config = subject.configuration(SimpleNamespace(port=12004), 12005, {}, [])
        self.assertIs(config["ipv6"], False)
        self.assertIs(config["dns"]["ipv6"], False)
        self.assertEqual(config["dns"]["nameserver"], ["127.0.0.1:12004"])


class MetadataBoundaryTests(unittest.TestCase):
    def test_public_metadata_ignores_only_noncontract_fields_and_checks_scalar_types(self):
        entry = {"name": "p", "type": "Rule", "behavior": "Domain", "vehicleType": "File",
                 "format": "MrsRule", "ruleCount": 8, "updatedAt": "2026-11-13T00:00:00.123456789Z"}
        value = subject.public_metadata(dict(entry, payload=["unused"], private="not reported"), "p")
        self.assertEqual(value, entry)
        offset = dict(entry, updatedAt="2026-11-13T08:00:00.123456789+08:00")
        self.assertEqual(subject.public_metadata(offset, "p"), offset)
        for changed in [{"ruleCount": True}, {"ruleCount": -1}, {"name": "other"},
                        {"type": "Proxy"}, {"updatedAt": "not-a-time"},
                        {"updatedAt": "2026-11-13T00:00:00"},
                        {"updatedAt": "2026-11-13T00:00:00+99:99"}, {"format": "unknown"}]:
            with self.assertRaises(AssertionError):
                subject.public_metadata(dict(entry, **changed), "p")
        inline = dict(entry, vehicleType="Inline")
        inline.pop("format")
        self.assertEqual(subject.public_metadata(inline, "p")["vehicleType"], "Inline")

    def test_pinned_fixture_decoder_enforces_size_hex_and_digest_before_use(self):
        raw = b"synthetic"
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual(subject.decode_fixture_hex(raw.hex() + "\n", digest), raw)
        for text, expected in [("0", digest), ("zz", digest), (raw.hex(), "0" * 64),
                               ("00" * (subject.MAX_FIXTURE_HEX + 1), digest)]:
            with self.assertRaises(AssertionError):
                subject.decode_fixture_hex(text, expected)
        with self.assertRaises(AssertionError):
            subject.load_fixture("../private")


class SourceOwnershipTests(unittest.TestCase):
    def test_atomic_fixture_write_preserves_source_on_failure_and_cleans_its_temporary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = subject.write_source(root, "rules.txt", b"original\n")
            with patch.object(subject.os, "replace", side_effect=OSError("synthetic failure")):
                with self.assertRaises(OSError):
                    subject.write_source(root, "rules.txt", b"replacement\n")
            self.assertEqual(source.read_bytes(), b"original\n")
            self.assertEqual([path.name for path in root.iterdir()], ["rules.txt"])
            for name in ["", "../escape", "/absolute", "nested/rules", ".", ".."]:
                with self.assertRaises(AssertionError):
                    subject.write_source(root, name, b"synthetic")
            if os.name == "posix":
                self.assertEqual(source.stat().st_mode & 0o777, 0o444)

    def test_failed_process_creation_closes_the_startup_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            candidate = subject.ProviderCandidate("synthetic", Path("/unused"),
                {"external-controller": "127.0.0.1:1", "mixed-port": 2, "secret": ""}, Path(directory))
            with patch("controller_interop.subprocess.Popen", side_effect=OSError("synthetic creation failure")):
                with self.assertRaises(OSError):
                    candidate.__enter__()
            self.assertTrue(candidate.output.closed)


class OriginOwnershipTests(unittest.TestCase):
    def test_origin_context_exception_closes_listener_and_joins_the_owned_worker(self):
        origin = subject.RuleOrigin(b"payload: []\n")
        with self.assertRaisesRegex(RuntimeError, "synthetic body failure"):
            with origin:
                connection = http.client.HTTPConnection("127.0.0.1", origin.port, timeout=2)
                try:
                    connection.request("GET", "/rules")
                    with connection.getresponse() as response:
                        self.assertEqual(response.status, 200)
                        self.assertEqual(response.read(1024), b"payload: []\n")
                finally:
                    connection.close()
                self.assertEqual(origin.count(), 1)
                raise RuntimeError("synthetic body failure")
        self.assertFalse(origin.thread.is_alive())
        self.assertEqual(origin.listener.fileno(), -1)


if __name__ == "__main__":
    unittest.main()
