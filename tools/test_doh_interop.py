"""Pure DoH fixture, wire identity and resource ownership contracts."""
import json
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import doh_interop as subject


class FixtureBoundaryTests(unittest.TestCase):
    def test_ready_record_has_one_owned_port_and_fixed_certificate_names(self):
        ready = {"kind": "ready", "port": 12000, "root": "root.pem", "wrong_root": "wrong-root.pem"}
        self.assertEqual(subject.checked_event(json.dumps(ready).encode()), ready)
        for changed in [{"port": True}, {"port": 0}, {"root": "../root.pem"}, {"kind": "unknown"}]:
            with self.assertRaises(AssertionError):
                subject.checked_event(json.dumps(dict(ready, **changed)).encode())
        with self.assertRaises(AssertionError):
            subject.checked_event(b"x" * (subject.MAX_EVENT_BYTES + 1))

    def test_configuration_uses_independent_loopback_bootstrap_and_explicit_ipv4(self):
        fixture = SimpleNamespace(port=12001)
        bootstrap = SimpleNamespace(port=12002)
        main = SimpleNamespace(port=12003)
        config = subject.configuration(12004, 12005, fixture, bootstrap, main, policy_name="policy.synthetic.test")
        self.assertIs(config["ipv6"], False)
        self.assertIs(config["dns"]["ipv6"], False)
        self.assertEqual(config["dns"]["default-nameserver"], ["127.0.0.1:12002"])
        self.assertEqual(config["dns"]["nameserver"], ["127.0.0.1:12003"])
        self.assertEqual(config["dns"]["nameserver-policy"], {"policy.synthetic.test": ["https://doh.synthetic.test:12001/dns-query"]})

    def test_literal_ip_cases_use_the_fixed_loopback_authority(self):
        self.assertIn("h1-literal-ip-service-a", subject.CASES)
        self.assertIn("h2-literal-ip-service-a", subject.CASES)
        self.assertEqual(len(subject.CASES), 10)
        config = subject.configuration(12004, 12005, SimpleNamespace(port=12001),
                                       SimpleNamespace(port=12002), SimpleNamespace(port=12003),
                                       host="127.0.0.1")
        self.assertEqual(config["dns"]["nameserver"], ["https://127.0.0.1:12001/dns-query"])

    def test_process_creation_failure_closes_owned_capture(self):
        fixture = subject.DohFixture(Path("/unused"), "h1")
        with patch.object(subject.subprocess, "Popen", side_effect=OSError("synthetic creation failure")):
            with self.assertRaises(OSError):
                fixture.__enter__()
        self.assertTrue(fixture.capture.closed)
        self.assertIsNone(fixture.thread)

    def test_private_ca_environment_overrides_pinned_go_platform_trust_compatibility(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = subject.DohFixture(Path("/unused"), "h1")
            fixture.root = Path(directory)
            environment = fixture.environment()
            self.assertEqual(environment["SSL_CERT_FILE"], str(Path(directory) / "root.pem"))
            self.assertEqual(environment["GODEBUG"], "x509sslcertoverrideplatform=1")
            self.assertEqual(fixture.environment(trusted=False)["SSL_CERT_FILE"], str(Path(directory) / "wrong-root.pem"))


class IdentityTests(unittest.TestCase):
    def record(self):
        return {"kind": "request", "method": "GET", "path": "/dns-query", "authority": "doh.synthetic.test:12001",
                "sni": "doh.synthetic.test", "protocol": 2, "id": 0, "name": "case.synthetic.test", "qtype": 1,
                "qclass": 1, "accept": "application/dns-message", "body_bytes": 0, "status": 200}

    def test_identity_requires_get_zero_id_hostname_sni_exact_question_and_alpn(self):
        record = self.record()
        subject.assert_identity([record], "case.synthetic.test", 1, 12001, "h2")
        for changed in [{"method": "POST"}, {"id": 1}, {"sni": "wrong.synthetic.test"},
                        {"authority": "127.0.0.1:12001"}, {"protocol": 1}, {"qtype": 28}, {"qclass": 3}, {"body_bytes": 1}]:
            with self.assertRaises(AssertionError):
                subject.assert_identity([dict(record, **changed)], "case.synthetic.test", 1, 12001, "h2")
        with self.assertRaises(AssertionError):
            subject.assert_identity([], "case.synthetic.test", 1, 12001, "h2")

    def test_bootstrap_ledger_rejects_target_name_leak_and_plain_main_queries(self):
        subject.assert_bootstrap([("doh.synthetic.test", "udp")], [], "doh.synthetic.test")
        for bootstrap, main in [([], []), ([("case.synthetic.test", "udp")], []),
                                ([("doh.synthetic.test", "udp")], [("case.synthetic.test", "udp")])]:
            with self.assertRaises(AssertionError):
                subject.assert_bootstrap(bootstrap, main, "doh.synthetic.test")

    def test_literal_ip_identity_requires_exact_ip_authority_and_empty_sni(self):
        for protocol, version in [("h1", 1), ("h2", 2)]:
            record = dict(self.record(), authority="127.0.0.1:12001", sni="", protocol=version)
            subject.assert_identity([record], "case.synthetic.test", 1, 12001, protocol, host="127.0.0.1")
            for changed in [{"authority": "doh.synthetic.test:12001"}, {"authority": "127.0.0.2:12001"},
                            {"sni": "127.0.0.1"}, {"sni": "doh.synthetic.test"}]:
                with self.assertRaises(AssertionError):
                    subject.assert_identity([dict(record, **changed)], "case.synthetic.test", 1,
                                            12001, protocol, host="127.0.0.1")

    def test_literal_ip_bootstrap_requires_zero_queries_and_no_plain_main_fallback(self):
        subject.assert_bootstrap([], [], "127.0.0.1")
        for bootstrap, main in [([("127.0.0.1", "udp")], []),
                                ([("doh.synthetic.test", "udp")], []),
                                ([], [("case.synthetic.test", "udp")])]:
            with self.assertRaises(AssertionError):
                subject.assert_bootstrap(bootstrap, main, "127.0.0.1")

    def test_dns_failure_requires_servfail_and_does_not_accept_observation_timeout(self):
        with patch.object(subject, "query", return_value={"rcode": 2}):
            subject.servfail(12001, "failure.synthetic.test")
        with patch.object(subject, "query", side_effect=socket.timeout):
            with self.assertRaises(socket.timeout):
                subject.servfail(12001, "failure.synthetic.test")
        with patch.object(subject, "query", return_value={"rcode": 0}):
            with self.assertRaises(AssertionError):
                subject.servfail(12001, "failure.synthetic.test")


if __name__ == "__main__":
    unittest.main()
