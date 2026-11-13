"""Contracts for the SIGHUP fixture; no candidate binary is launched."""
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import reload_signal_interop as subject


class ConfigurationTests(unittest.TestCase):
    def test_health_origin_bypasses_reject_and_bindings_stay_fixed(self):
        configurations = [subject.configuration(12001, 12002, 12003, 12004, stage)
                          for stage in subject.STAGES]
        for config in configurations:
            self.assertEqual(config["rules"][0], "DST-PORT,12003,DIRECT")
            self.assertFalse(config["dns"]["enable"])
            self.assertFalse(config["geo-auto-update"])
            self.assertEqual(config["external-controller"], "127.0.0.1:12002")
            self.assertEqual(config["log-level"], "info")
            self.assertEqual(config["mixed-port"], 12001)
            self.assertTrue(all(url.startswith("http://127.0.0.1:12004/")
                                for url in config["geox-url"].values()))
            self.assertLess(len(json.dumps(config).encode()), subject.MAX_CONFIG_BYTES)
        self.assertEqual(configurations[1]["rules"][-1], "MATCH,REJECT")
        self.assertEqual(configurations[2]["rules"][-1], "MATCH,DIRECT")
        self.assertEqual(len({tuple(config["authentication"]) for config in configurations}), 3)
        mutable = {"authentication", "proxy-groups", "rules"}
        self.assertTrue(all({key: value for key, value in config.items() if key not in mutable}
                            == {key: value for key, value in configurations[0].items() if key not in mutable}
                            for config in configurations))

    def test_fixture_rejects_invalid_or_aliasing_ports_before_network_work(self):
        for ports in [(0, 2, 3, 4), (1, 2, 2, 4), (1, 2, True, 4), (1, 2, 65536, 4)]:
            with self.subTest(ports=ports), self.assertRaises(AssertionError):
                subject.configuration(*ports, "initial")


class ProtocolTests(unittest.TestCase):
    def test_new_credentials_and_single_payload_are_encoded_once(self):
        stream = Mock()
        with patch.object(subject.socket, "create_connection", return_value=stream), \
             patch.object(subject, "exact", side_effect=[b"\x05\x02", b"\x01\x00"]), \
             patch.object(subject, "socks5_reply", return_value={"accepted": True}) as reply:
            returned, status = subject.connect_socks(12001, ("new", "pass"), 12003, b"one-attempt")
        self.assertIs(returned, stream)
        self.assertTrue(status["accepted"])
        self.assertEqual([call.args[0] for call in stream.sendall.call_args_list], [
            b"\x05\x01\x02", b"\x01\x03new\x04pass",
            b"\x05\x01\x00\x01\x7f\x00\x00\x01" + (12003).to_bytes(2, "big") + b"one-attempt",
        ])
        reply.assert_called_once_with(stream)

    def test_invalid_credentials_and_payload_budget_fail_before_connect(self):
        for credentials, payload in [(("", "x"), b""), (("x" * 256, "p"), b""),
                                     (("u", "p"), b"x" * (subject.MAX_PAYLOAD + 1))]:
            with patch.object(subject.socket, "create_connection") as connect, \
                 self.subTest(credentials_length=len(credentials[0])), self.assertRaises(AssertionError):
                subject.connect_socks(12001, credentials, 12002, payload)
            connect.assert_not_called()

    def test_protocol_failure_closes_the_socket_without_reconnecting(self):
        stream = Mock()
        with patch.object(subject.socket, "create_connection", return_value=stream) as connect, \
             patch.object(subject, "exact", return_value=b"\x05\xff"), self.assertRaises(AssertionError):
            subject.connect_socks(12001, ("user", "password"), 12003)
        connect.assert_called_once()
        stream.close.assert_called_once()


class ReadinessTests(unittest.TestCase):
    def test_api_marker_alone_never_finishes_readiness(self):
        candidate = SimpleNamespace(api=12001, health_port=12002, assert_alive=Mock())
        marker = subject.STAGES["blocked"][0]
        with patch.object(subject, "request", side_effect=[
                SimpleNamespace(status=200, json=lambda: {"proxies": {}}),
                SimpleNamespace(status=200, json=lambda: {"proxies": {marker: {}}}),
                SimpleNamespace(status=200, json=lambda: {"proxies": {marker: {}}})]), \
             patch.object(subject, "probe_readiness", side_effect=[False, True]) as probe, \
             patch.object(subject.time, "sleep"), patch.object(subject, "emit") as emit:
            subject.ready(candidate, "blocked")
        self.assertEqual(probe.call_count, 2)
        self.assertTrue(all(call.args[1] == "blocked" for call in probe.call_args_list))
        self.assertTrue(all(call.args[0] is candidate for call in probe.call_args_list))
        self.assertEqual(emit.call_args.kwargs["counted_as_strict_pass"], False)

    def test_readiness_has_an_explicit_attempt_budget(self):
        candidate = SimpleNamespace(api=12001, health_port=12002, assert_alive=Mock())
        marker = subject.STAGES["initial"][0]
        response = SimpleNamespace(status=200, json=lambda: {"proxies": {marker: {}}})
        with patch.object(subject, "request", return_value=response), \
             patch.object(subject, "probe_readiness", return_value=False) as probe, \
             patch.object(subject, "MAX_READY_ATTEMPTS", 2), patch.object(subject.time, "sleep"), \
             self.assertRaisesRegex(AssertionError, "readiness"):
            subject.ready(candidate, "initial")
        self.assertEqual(probe.call_count, 2)

    def test_readiness_nonce_uses_only_the_dedicated_health_port(self):
        stream = Mock()
        stream.__enter__ = Mock(return_value=stream)
        stream.__exit__ = Mock(return_value=False)
        candidate = SimpleNamespace(tunnel_port=12001, health_port=12002)
        with patch.object(subject, "connect_socks", return_value=(stream, {"accepted": True})) as connect, \
             patch.object(subject, "remaining", return_value=b"echo:readiness:blocked:3"):
            self.assertTrue(subject.probe_readiness(candidate, "blocked", 3))
        self.assertEqual(connect.call_args.args[2:4], (12002, b"readiness:blocked:3"))

    def test_rejection_waits_for_new_native_log_evidence_not_an_old_marker(self):
        candidate = SimpleNamespace(name="go", assert_alive=Mock(), logs=Mock(side_effect=[
            "Parse config error", "Parse config error\nParse config error"]))
        with patch.object(subject.time, "sleep"):
            subject.wait_rejection(candidate, previous=1)
        self.assertEqual(candidate.logs.call_count, 2)
        self.assertEqual(subject.rejection_marker("rust"), "runtime configuration reload rejected")


class WorkflowBoundaryTests(unittest.TestCase):
    def test_bad_yaml_is_bounded_and_atomic_update_targets_only_private_config(self):
        with patch.object(subject.os, "replace") as replace, \
             patch.object(subject.Path, "open") as opened:
            output = opened.return_value.__enter__.return_value
            output.fileno.return_value = 99
            with patch.object(subject.os, "fsync"):
                subject.write_config(Path("/synthetic/private"), b"rules: [\n")
        replace.assert_called_once_with(Path("/synthetic/private/config.next"), Path("/synthetic/private/config.yaml"))
        with self.assertRaises(AssertionError):
            subject.write_config(Path("/synthetic/private"), b"x" * (subject.MAX_CONFIG_BYTES + 1))

    def test_failure_output_redacts_every_synthetic_credential(self):
        secrets = [subject.TOKEN] + [value for _, credentials, _ in subject.STAGES.values() for value in credentials]
        text = " ".join(secrets)
        redacted = subject.redact(text)
        self.assertTrue(all(value not in redacted for value in secrets))


if __name__ == "__main__":
    unittest.main()
