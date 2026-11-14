"""HTTP reload fixture contracts; these tests never launch a core."""
import io
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import reload_http_interop as subject


class RequestTests(unittest.TestCase):
    def test_force_values_are_passed_exactly_and_payload_wins_without_file_write(self):
        candidate = SimpleNamespace(api=12001, assert_alive=Mock())
        response = SimpleNamespace(status=204, body=b"")
        with patch.object(subject, "request", return_value=response) as send:
            for force in [None, "False", "1", "true"]:
                subject.put(candidate, payload={"mode": "direct"}, path="../invalid", force=force)
            self.assertEqual([call.args[2] for call in send.call_args_list], [
                "/configs", "/configs?force=False", "/configs?force=1", "/configs?force=true"])
            body = send.call_args.kwargs["body"]
            self.assertEqual(body["path"], "../invalid")
            self.assertEqual(json.loads(body["payload"]), {"mode": "direct"})

    def test_empty_reload_body_does_not_reuse_the_last_alternate_path(self):
        candidate = SimpleNamespace(api=12001, assert_alive=Mock())
        with patch.object(subject, "request", return_value=SimpleNamespace(status=204, body=b"")) as send:
            subject.put(candidate, path="/private/alternate.yaml")
            subject.put(candidate)
        self.assertEqual(send.call_args_list[0].kwargs["body"], {"path": "/private/alternate.yaml"})
        self.assertEqual(send.call_args_list[1].kwargs["body"], {})


class ConfigurationTests(unittest.TestCase):
    def test_log_level_config_preserves_file_settings_and_source_config(self):
        current = subject.configuration(12001, 12002, 12003, 12004, "controller")
        current["log"] = {"log-level": "info", "log-file": "fixed.log", "log-max-size": 65536}
        changed = subject.level_configuration(current, "silent", 2)
        self.assertEqual(changed["log-level"], "silent")
        self.assertEqual(changed["log"]["log-level"], "silent")
        self.assertEqual(changed["log"]["log-file"], "fixed.log")
        self.assertEqual(changed["log"]["log-max-size"], 65536)
        self.assertEqual(changed["authentication"], current["authentication"])
        self.assertNotEqual(changed["proxy-groups"][0]["name"], current["proxy-groups"][0]["name"])
        self.assertEqual(current["log"]["log-level"], "info")

    def test_common_same_port_direction_is_socks_to_mixed_with_fresh_identity(self):
        moved = subject.configuration(12001, 12002, 12003, 12004, "moved")
        moved.update({"port": 12005, "socks-port": 12006})
        identity = subject.configuration(12001, 12002, 12003, 12004, "swapped")
        converted = subject.same_port_configuration(moved, identity)
        self.assertEqual(converted["mixed-port"], 12006)
        self.assertEqual(converted["port"], 0)
        self.assertEqual(converted["socks-port"], 0)
        self.assertEqual(converted["authentication"], identity["authentication"])
        self.assertEqual(converted["proxy-groups"], identity["proxy-groups"])
        self.assertEqual(converted["rules"], moved["rules"])
        self.assertEqual(moved["mixed-port"], 12001)
        self.assertEqual(moved["socks-port"], 12006)
        converted["authentication"].clear()
        self.assertTrue(identity["authentication"])

    def test_config_keeps_health_rule_and_unique_reload_identity(self):
        configs = [subject.configuration(12001, 12002, 12003, 12004, stage)
                   for stage in ["initial", "payload", "absent", "False", "1", "moved", "swapped"]]
        self.assertEqual(len({config["proxy-groups"][0]["name"] for config in configs}), len(configs))
        self.assertEqual(len({config["authentication"][0] for config in configs}), len(configs))
        for config in configs:
            self.assertEqual(config["rules"][0], "DST-PORT,12003,DIRECT")
            self.assertFalse(config["dns"]["enable"])
            self.assertFalse(config["geo-auto-update"])
            self.assertLess(len(json.dumps(config).encode()), subject.MAX_CONFIG_BYTES)

    def test_effective_view_checks_all_listener_fields_and_mode(self):
        config = subject.configuration(12001, 12002, 12003, 12004, "payload")
        view = {key: config[key] for key in subject.VIEW_KEYS}
        subject.assert_view(view, config)
        for key in subject.VIEW_KEYS:
            bad = dict(view)
            bad[key] = object()
            with self.subTest(key=key), self.assertRaises(AssertionError):
                subject.assert_view(bad, config)


class ReadinessTests(unittest.TestCase):
    def test_marker_visibility_requires_new_auth_health_nonce(self):
        config = subject.configuration(12001, 12002, 12003, 12004, "payload")
        candidate = SimpleNamespace(api=12002, assert_alive=Mock())
        marker = config["proxy-groups"][0]["name"]
        with patch.object(subject, "request", return_value=SimpleNamespace(
                status=200, json=lambda: {"proxies": {marker: {}}})), \
             patch.object(subject, "probe_readiness", side_effect=[False, True]) as probe, \
             patch.object(subject.time, "sleep"), patch.object(subject, "emit") as emit:
            subject.ready(candidate, config)
        self.assertEqual(probe.call_count, 2)
        self.assertFalse(emit.call_args.kwargs["counted_as_strict_pass"])

    def test_health_probe_never_uses_the_functional_origin(self):
        config = subject.configuration(12001, 12002, 12003, 12004, "payload")
        candidate = SimpleNamespace(tunnel_port=12005, health_port=12003)
        stream = Mock(__enter__=Mock(), __exit__=Mock(return_value=False))
        stream.__enter__.return_value = stream
        nonce = b"readiness:http-payload:4"
        with patch.object(subject, "connect_socks", return_value=(stream, {"accepted": True})) as connect, \
             patch.object(subject, "remaining", return_value=b"echo:" + nonce):
            self.assertTrue(subject.probe_readiness(candidate, config, 4))
        self.assertEqual(connect.call_args.args, (12005, subject.credentials(config), 12003, nonce))

    def test_probe_attempts_are_bounded(self):
        config = subject.configuration(12001, 12002, 12003, 12004, "payload")
        candidate = SimpleNamespace(api=12002, assert_alive=Mock())
        marker = config["proxy-groups"][0]["name"]
        with patch.object(subject, "request", return_value=SimpleNamespace(
                status=200, json=lambda: {"proxies": {marker: {}}})), \
             patch.object(subject, "probe_readiness", return_value=False) as probe, \
             patch.object(subject, "MAX_READY_ATTEMPTS", 2), patch.object(subject.time, "sleep"), \
             self.assertRaisesRegex(AssertionError, "readiness"):
            subject.ready(candidate, config)
        self.assertEqual(probe.call_count, 2)


class BoundaryTests(unittest.TestCase):
    def test_file_and_runtime_settings_have_dedicated_behavioral_tools_not_restart_expectations(self):
        changes = subject.fixed_resource_changes()
        self.assertFalse(any("log" in change or "runtime" in change for change, _ in changes))
        self.assertEqual(subject.COMMON_GROUPS, 11)

    def test_scope_metadata_only_lists_tun_as_unsupported_not_dynamic_capacity(self):
        class StopAfterScope(Exception):
            pass
        def capture(kind, **fields):
            self.assertEqual(kind, "SCOPE")
            self.assertEqual(fields["unsupported_reload_resources"], ["TUN"])
            self.assertNotIn("budgets 409", fields["rust_policies"])
            raise StopAfterScope()
        with patch.object(subject.sys, "argv", ["reload", "--rust-binary", "synthetic-rust",
                                                "--go-binary", "synthetic-go"]), \
             patch.object(subject, "binary_path", side_effect=Path), \
             patch.object(subject, "emit", side_effect=capture), \
             self.assertRaises(StopAfterScope):
            subject.main()

    def test_invalid_log_candidates_retain_exact_resource_and_provider_collision_intent(self):
        current = subject.configuration(12001, 12002, 12003, 12004, "controller")
        candidates = dict(subject.invalid_log_candidates(current))
        self.assertEqual(set(candidates), {"config", "selection", "provider-family", "fifo", "directory"})
        self.assertEqual(candidates["config"]["log"]["log-file"], "config.yaml")
        self.assertEqual(candidates["selection"]["log"]["log-file"], "selected-cache")
        provider = candidates["provider-family"]["rule-providers"]["invalid-log-provider"]
        self.assertEqual(provider["path"], "provider-family.log.9999.gz")
        self.assertEqual(provider["type"], "file")
        self.assertTrue(all(config["log"]["log-level"] == "debug" for config in candidates.values()))
        self.assertNotIn("log", current)

    def test_remaining_fixed_resource_changes_have_valid_tun_shape(self):
        changes = subject.fixed_resource_changes()
        self.assertFalse(any("dns" in change for change, _ in changes))
        tun, = [change["tun"] for change, _ in changes if "tun" in change]
        self.assertTrue(tun["enable"])
        self.assertLessEqual(len(tun["device"]), 15)
        self.assertRegex(tun["device"], r"^[A-Za-z0-9_.-]+$")
        self.assertFalse(tun["auto-route"])

    def test_enabled_tun_rejection_is_exactly_platform_specific(self):
        for platform in ["linux", "darwin", "win32"]:
            with self.subTest(platform=platform), patch.object(subject.sys, "platform", platform):
                changes = subject.fixed_resource_changes()
            tun = [(change, status) for change, status in changes if "tun" in change]
            self.assertEqual(len(tun), 1)
            self.assertEqual(tun[0][1], 409 if platform == "linux" else 400)
            self.assertEqual(changes, tun)

    def test_http_connect_sends_once_and_owns_both_sockets(self):
        stream, upstream = Mock(), Mock()
        origin = SimpleNamespace(port=12003, listener=Mock())
        origin.listener.accept.return_value = (upstream, ("127.0.0.1", 12006))
        candidate = SimpleNamespace(tunnel_port=12002, health_port=12004)
        config = subject.configuration(12002, 12001, 12004, 12005, "initial")
        with patch.object(subject.socket, "create_connection", return_value=stream) as connect, \
             patch.object(subject, "http_head", return_value=(200, b"")):
            with subject.direct(origin, candidate, config, protocol="http"):
                pass
        connect.assert_called_once()
        stream.sendall.assert_called_once()
        sent = stream.sendall.call_args.args[0]
        self.assertTrue(sent.startswith(b"CONNECT 127.0.0.1:12003 HTTP/1.1\r\n"))
        self.assertIn(b"Proxy-Authorization: Basic ", sent)
        stream.close.assert_called_once()
        upstream.close.assert_called_once()

    def test_failed_http_connect_closes_without_retry_or_origin_admission(self):
        stream = Mock()
        origin = SimpleNamespace(port=12003, listener=Mock())
        candidate = SimpleNamespace(tunnel_port=12002, health_port=12004)
        config = subject.configuration(12002, 12001, 12004, 12005, "initial")
        with patch.object(subject.socket, "create_connection", return_value=stream) as connect, \
             patch.object(subject, "http_head", return_value=(407, b"")), self.assertRaises(AssertionError):
            subject.direct(origin, candidate, config, protocol="http")
        connect.assert_called_once()
        stream.close.assert_called_once()
        origin.listener.accept.assert_not_called()

    def test_functional_failure_is_not_retried(self):
        origin = SimpleNamespace(port=12003, listener=Mock())
        candidate = SimpleNamespace(tunnel_port=12002, health_port=12004)
        config = subject.configuration(12002, 12001, 12004, 12005, "initial")
        with patch.object(subject, "connect_socks", side_effect=ConnectionResetError("once")) as connect, \
             self.assertRaises(ConnectionResetError):
            subject.direct(origin, candidate, config)
        connect.assert_called_once()

    def test_alternate_file_fixture_is_bounded_and_leaves_default_intact(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.yaml").write_bytes(b"default")
            subject.write_alternate(root / "alternate.yaml", {"mode": "direct"})
            self.assertEqual((root / "config.yaml").read_bytes(), b"default")
            self.assertEqual(json.loads((root / "alternate.yaml").read_bytes()), {"mode": "direct"})
            with self.assertRaises(AssertionError):
                subject.write_alternate(root / "oversized.yaml", {"data": "x" * subject.MAX_CONFIG_BYTES})
            self.assertFalse((root / "oversized.yaml").exists())

    def test_busy_failure_requires_503_and_unchanged_effective_view(self):
        config = subject.configuration(12001, 12002, 12003, 12004, "initial")
        view = {key: config[key] for key in subject.VIEW_KEYS}
        subject.assert_transaction_failure(SimpleNamespace(status=503), view, config)
        with self.assertRaises(AssertionError):
            subject.assert_transaction_failure(SimpleNamespace(status=204), view, config)
        bad = dict(view, mode="global")
        with self.assertRaises(AssertionError):
            subject.assert_transaction_failure(SimpleNamespace(status=503), bad, config)

    def test_diagnostics_redact_all_synthetic_credentials(self):
        configs = [subject.configuration(12001, 12002, 12003, 12004, stage)
                   for stage in subject.STAGE_NAMES]
        secrets = [subject.TOKEN, subject.REPLACEMENT_SECRET]
        secrets += [value for config in configs for value in subject.credentials(config)]
        redacted = subject.redact(" ".join(secrets))
        self.assertTrue(all(secret not in redacted for secret in secrets))


class LogLevelTests(unittest.TestCase):
    def test_file_triggers_use_existing_mode_patch_and_one_selector_action(self):
        config = subject.configuration(12001, 12002, 12003, 12004, "controller")
        config["log-level"] = "debug"
        candidate = SimpleNamespace(api=12002, file_filter_expected=[])
        with patch.object(subject, "request", return_value=SimpleNamespace(status=204)) as send:
            subject.record_file_triggers(candidate, config)
        self.assertEqual([(call.args[1:3], call.kwargs["body"]) for call in send.call_args_list], [
            (("PATCH", "/configs"), {"mode": "direct"}),
            (("PATCH", "/configs"), {"mode": "rule"}),
            (("PUT", "/proxies/http-controller"), {"name": "DIRECT"})])
        self.assertEqual(candidate.file_filter_expected, ["debug:direct", "debug:rule", "info:selection"])

    def test_cycle_checks_every_effective_level_and_sends_functional_requests_once(self):
        current = subject.configuration(12001, 12002, 12003, 12004, "controller")
        candidate = SimpleNamespace(name="go")
        with patch.object(subject, "put") as put, patch.object(subject, "ready") as ready, \
             patch.object(subject, "view", side_effect=[{"log-level": level} for level in subject.LOG_LEVEL_CYCLE]), \
             patch.object(subject, "functional") as functional:
            final = subject.reload_log_levels(candidate, current, SimpleNamespace())
        self.assertEqual([call.kwargs["payload"]["log-level"] for call in put.call_args_list], list(subject.LOG_LEVEL_CYCLE))
        self.assertEqual(ready.call_count, len(subject.LOG_LEVEL_CYCLE))
        self.assertEqual(functional.call_count, len(subject.LOG_LEVEL_CYCLE))
        self.assertEqual(final["log-level"], "info")

    def test_wrong_effective_level_is_not_retried(self):
        current = subject.configuration(12001, 12002, 12003, 12004, "controller")
        with patch.object(subject, "put") as put, patch.object(subject, "ready"), \
             patch.object(subject, "view", return_value={"log-level": "silent"}), \
             patch.object(subject, "functional") as functional, self.assertRaises(AssertionError):
            subject.reload_log_levels(SimpleNamespace(name="go"), current, SimpleNamespace())
        put.assert_called_once()
        functional.assert_not_called()

    def test_expected_file_events_cover_debug_info_and_suppression_at_other_levels(self):
        self.assertEqual(subject.expected_file_events("debug"), ["debug:direct", "debug:rule", "info:selection"])
        self.assertEqual(subject.expected_file_events("info"), ["info:selection"])
        for level in ["silent", "warning", "error"]:
            self.assertEqual(subject.expected_file_events(level), [])

    def test_final_file_check_requires_exact_record_sequence_not_just_one_matching_line(self):
        text = '\n'.join([
            'timestamp DEBUG mihomo_api::router: controller routing mode updated mode="direct"',
            'timestamp DEBUG mihomo_api::router: controller routing mode updated mode="rule"',
            'timestamp INFO mihomo_api::router: controller proxy selection accepted'])
        expected = ["debug:direct", "debug:rule", "info:selection"]
        subject.assert_file_filter_text(text, expected)
        with self.assertRaises(AssertionError):
            subject.assert_file_filter_text(text, expected[:-1])
        with self.assertRaises(AssertionError):
            subject.assert_file_filter_text(text, expected + ["info:selection"])

    def test_async_writer_completion_is_process_exit_not_an_arbitrary_sleep(self):
        candidate = SimpleNamespace(process=SimpleNamespace(poll=lambda: None), directory=Path("/private"))
        with patch.object(subject.Path, "open") as opened, self.assertRaises(AssertionError):
            subject.assert_file_filter(candidate)
        opened.assert_not_called()


class OrdinaryKeepaliveTests(unittest.TestCase):
    def test_reload_identity_changes_auth_and_route_without_changing_health_or_listeners(self):
        current = subject.configuration(12001, 12002, 12003, 12004, "controller")
        changed = subject.keepalive_configuration(current, "payload", "REJECT")
        self.assertNotEqual(changed["authentication"], current["authentication"])
        self.assertNotEqual(changed["proxy-groups"][0]["name"], current["proxy-groups"][0]["name"])
        self.assertEqual(changed["rules"], ["DST-PORT,12003,DIRECT", "MATCH,REJECT"])
        self.assertEqual(current["rules"][-1], "MATCH,DIRECT")
        self.assertEqual([changed[key] for key in subject.VIEW_KEYS],
                         [current[key] for key in subject.VIEW_KEYS])

    def test_same_socket_second_request_omits_auth_and_never_half_closes(self):
        stream = Mock()
        origin = SimpleNamespace(port=12005)
        config = subject.configuration(12001, 12002, 12003, 12004, "controller")
        subject.ordinary_request(stream, origin, "/slow-before-reload", config, keep_alive=True)
        subject.ordinary_request(stream, origin, "/after-reload")
        first, second = [call.args[0] for call in stream.sendall.call_args_list]
        self.assertIn(b"Proxy-Authorization: Basic ", first)
        self.assertIn(b"Proxy-Connection: keep-alive\r\n", first)
        self.assertEqual(second, b"GET http://127.0.0.1:12005/after-reload HTTP/1.1\r\nHost: 127.0.0.1:12005\r\n\r\n")
        stream.shutdown.assert_not_called()
        self.assertEqual(stream.sendall.call_count, 2)

    def test_fixed_body_parser_stops_at_length_without_waiting_for_client_eof(self):
        reader = io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nProxy-Connection: keep-alive\r\n\r\nbodyNEXT")
        headers, length = subject.fixed_http_head(reader)
        self.assertEqual(headers["proxy-connection"], "keep-alive")
        self.assertEqual(subject.read_http_body(reader, length), b"body")
        self.assertEqual(reader.read(), b"NEXT")
        for head in [b"Content-Length: -1", b"Content-Length: 4097",
                     b"Content-Length: 2\r\nContent-Length: 2",
                     b"Content-Length: 2\r\nTransfer-Encoding: chunked", b"X-No-Length: yes"]:
            with self.subTest(head=head), self.assertRaises(AssertionError):
                subject.fixed_http_head(io.BytesIO(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\n"))

    def test_error_parser_accepts_bounded_nonempty_and_chunked_go_bodies(self):
        for wire, length in [
            (b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror", 5),
            (b"HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nerror\r\n0\r\n\r\n", 5),
            (b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nerror", 5),
        ]:
            with self.subTest(wire=wire):
                self.assertEqual(subject.ordinary_error(io.BytesIO(wire), 502), length)
        for wire in [
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 1\r\n\r\nxy",
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 4097\r\n\r\n" + b"x" * 4097,
        ]:
            with self.subTest(wire=wire[:80]), self.assertRaises(AssertionError):
                subject.ordinary_error(io.BytesIO(wire), 502)

    def test_origin_response_declares_and_performs_close_without_closing_client_early(self):
        with subject.Origin() as origin:
            with socket.create_connection(("127.0.0.1", origin.port), timeout=2) as client:
                client.settimeout(2)
                client.sendall(f"GET /before-failed-reload HTTP/1.1\r\nHost: 127.0.0.1:{origin.port}\r\n\r\n".encode())
                with subject.ordinary_origin(origin, "/before-failed-reload") as upstream:
                    subject.origin_response_head(upstream, b"body")
                    upstream.sendall(b"body")
                    upstream.shutdown(socket.SHUT_WR)
                with client.makefile("rb") as reader:
                    headers, length = subject.fixed_http_head(reader)
                    self.assertEqual(headers["connection"], "close")
                    self.assertEqual(subject.read_http_body(reader, length), b"body")
                    self.assertEqual(reader.read(1), b"")

    def test_response_parse_timeout_fails_once_instead_of_becoming_a_rejection_pass(self):
        with patch.object(subject, "read_http_response", side_effect=socket.timeout("once")) as read, \
             self.assertRaises(socket.timeout):
            subject.ordinary_error(io.BytesIO(), 502)
        read.assert_called_once()


if __name__ == "__main__":
    unittest.main()
