"""DoT acceptance ledger, identity, trust and failure contracts."""
import json
import io
from pathlib import Path
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import dot_interop as subject


class ContractTests(unittest.TestCase):
    def request(self):
        return {"kind": "request", "protocol": "dot", "name": "case.synthetic.test",
                "id": 0x4261, "qtype": 1, "qclass": 1, "wire_bytes": 37,
                "sni": subject.HOST, "tls_version": 0x304, "alpn": ""}

    def test_exact_single_framed_question_tls_identity_and_no_http_alpn(self):
        record = self.request()
        subject.assert_identity([record], "case.synthetic.test", 1)
        for changed in [{"name": "other.synthetic.test"}, {"qtype": 16}, {"qclass": 3},
                        {"sni": "127.0.0.1"}, {"alpn": "h2"}, {"tls_version": 0x301},
                        {"protocol": "h2"}, {"wire_bytes": 0}]:
            with self.assertRaises(AssertionError):
                subject.assert_identity([dict(record, **changed)], "case.synthetic.test", 1)
        for records in [[], [record, record]]:
            with self.assertRaises(AssertionError):
                subject.assert_identity(records, "case.synthetic.test", 1)

    def test_literal_ip_requires_empty_sni(self):
        record = dict(self.request(), sni="")
        subject.assert_identity([record], "case.synthetic.test", 1, host=subject.IP_HOST)
        with self.assertRaises(AssertionError):
            subject.assert_identity([self.request()], "case.synthetic.test", 1, host=subject.IP_HOST)

    def test_ledger_bounds_and_scalar_types(self):
        self.assertEqual(subject.checked_event(json.dumps(self.request()).encode()), self.request())
        for changed in [{"id": True}, {"wire_bytes": 65536}, {"alpn": "h2"}, {"qtype": 255},
                        {"tls_version": 0x302}, {"name": "x" * 254}]:
            with self.assertRaises(AssertionError):
                subject.checked_event(json.dumps(dict(self.request(), **changed)).encode())
        with self.assertRaises(AssertionError):
            subject.checked_event(b"x" * (subject.MAX_EVENT_BYTES + 1))

    def test_policy_configuration_replaces_plain_main_with_tls(self):
        config = subject.configuration(12004, 12005, SimpleNamespace(port=12001),
                                       SimpleNamespace(port=12002), SimpleNamespace(port=12003),
                                       policy_name="case.synthetic.test")
        dns = config["dns"]
        self.assertEqual(dns["nameserver"], ["127.0.0.1:12003"])
        self.assertEqual(dns["default-nameserver"], ["127.0.0.1:12002"])
        self.assertEqual(dns["nameserver-policy"], {"case.synthetic.test": [f"tls://{subject.HOST}:12001"]})
        self.assertEqual(len(subject.CASES), 9)

    def test_failure_oracle_demands_servfail_without_application_dns(self):
        with patch.object(subject, "query", return_value={"rcode": 2}):
            subject.servfail(12001, "case.synthetic.test")
        for outcome in [{"rcode": 0}, {"rcode": 3}]:
            with patch.object(subject, "query", return_value=outcome), self.assertRaises(AssertionError):
                subject.servfail(12001, "case.synthetic.test")
        with patch.object(subject, "query", side_effect=socket.timeout), self.assertRaises(socket.timeout):
            subject.servfail(12001, "case.synthetic.test")
        subject.assert_rejected([{"kind": "hello", "sni": subject.HOST}], subject.HOST)
        with self.assertRaises(AssertionError):
            subject.assert_rejected([{"kind": "hello", "sni": subject.HOST}, self.request()], subject.HOST)

    def test_child_trust_is_private_and_platform_override_is_explicit(self):
        fixture = subject.DotFixture(Path("/unused"))
        fixture.root = Path("/synthetic-owned")
        self.assertEqual(fixture.environment()["GODEBUG"], "x509sslcertoverrideplatform=1")
        self.assertEqual(fixture.environment(trusted=False)["SSL_CERT_FILE"], "/synthetic-owned/wrong-root.pem")

    def test_ledger_reader_records_ready_and_fails_closed_on_malformed_event(self):
        ready = {"kind": "ready", "port": 12001, "root": "root.pem", "wrong_root": "wrong-root.pem"}
        fixture = subject.DotFixture(Path("/unused"))
        fixture.process = SimpleNamespace(stdout=io.BytesIO(json.dumps(ready).encode() + b"\n"))
        fixture.read_events()
        self.assertEqual(fixture.events(), [ready])
        self.assertTrue(fixture.readiness.is_set())
        fixture = subject.DotFixture(Path("/unused"))
        fixture.process = SimpleNamespace(stdout=io.BytesIO(b'{"kind":"request","alpn":"h2"}\n'))
        fixture.read_events()
        with self.assertRaises(AssertionError):
            fixture.events()

    def test_fixture_creation_failure_releases_owned_capture(self):
        fixture = subject.DotFixture(Path("/unused"))
        with patch("doh_interop.subprocess.Popen", side_effect=OSError("synthetic failure")):
            with self.assertRaises(OSError):
                fixture.__enter__()
        self.assertTrue(fixture.capture.closed)
        self.assertIsNone(fixture.thread)


if __name__ == "__main__":
    unittest.main()
