"""Rust capacity fixture contracts; no candidate, socket, or real node is used."""
import copy
from contextlib import contextmanager
from types import SimpleNamespace
import socket
import unittest
from unittest.mock import Mock, patch

import reload_capacity_interop as subject


class ConfigurationTests(unittest.TestCase):
    def test_limits_are_nested_bounded_and_preserve_other_config_and_input(self):
        current = subject.configuration(12001, 12002, 12003, 12004)
        before = copy.deepcopy(current)
        updated = subject.capacity_configuration(current, 2, 3, 4, "new")
        self.assertEqual(updated["runtime"], {"tcp-max-connections": 2,
                         "udp-max-connections": 3, "health-check-concurrency": 4})
        self.assertEqual(updated["authentication"], current["authentication"])
        self.assertEqual(updated["rules"], current["rules"])
        self.assertEqual(current, before)
        for limits in [(0, 1, 1), (257, 1, 1), (1, 65, 1), (1, 1, 9), (True, 1, 1)]:
            with self.subTest(limits=limits), self.assertRaises(AssertionError):
                subject.capacity_configuration(current, *limits, "bad")

    def test_runtime_view_requires_exact_typed_effective_limits(self):
        config = subject.configuration(12001, 12002, 12003, 12004)
        view = {"runtime": dict(config["runtime"])}
        subject.assert_runtime(view, config)
        for key in subject.LIMIT_KEYS:
            changed = copy.deepcopy(view)
            changed["runtime"][key] = True
            with self.subTest(key=key), self.assertRaises(AssertionError):
                subject.assert_runtime(changed, config)
        with self.assertRaises(AssertionError):
            subject.assert_runtime({}, config)

    def test_udp_fixture_auth_matches_existing_association_helper(self):
        config = subject.configuration(12001, 12002, 12003, 12004)
        self.assertEqual(config["authentication"], [subject.AUTH_USER + ":" + subject.AUTH_PASS])
        self.assertEqual(config["rules"][0], "DST-PORT,12003,DIRECT")


class AdmissionTests(unittest.TestCase):
    def test_tcp_rejection_is_one_attempt_and_requires_eof_or_reset(self):
        for outcome in [b"", ConnectionResetError("closed")]:
            stream = Mock()
            if isinstance(outcome, BaseException):
                stream.recv.side_effect = outcome
            else:
                stream.recv.return_value = outcome
            with patch.object(subject.socket, "create_connection", return_value=stream) as connect:
                subject.reject_tcp(SimpleNamespace(tunnel_port=12001, assert_alive=Mock()))
            connect.assert_called_once()
            stream.sendall.assert_called_once_with(b"\x05\x01\x02")
            stream.close.assert_called_once()

    def test_tcp_timeout_and_any_handshake_response_fail_without_retry(self):
        for outcome in [b"\x05", socket.timeout("still open")]:
            stream = Mock()
            if isinstance(outcome, BaseException):
                stream.recv.side_effect = outcome
            else:
                stream.recv.return_value = outcome
            with patch.object(subject.socket, "create_connection", return_value=stream) as connect:
                with self.assertRaises((AssertionError, socket.timeout)):
                    subject.reject_tcp(SimpleNamespace(tunnel_port=12001, assert_alive=Mock()))
            connect.assert_called_once()
            stream.close.assert_called_once()

    def test_udp_rejection_uses_one_real_protocol_action_not_a_silence_retry(self):
        association = Mock()
        association.__enter__ = Mock(return_value=SimpleNamespace(accepted=False))
        association.__exit__ = Mock(return_value=False)
        with patch.object(subject, "Association", return_value=association) as factory:
            subject.reject_udp(SimpleNamespace(tunnel_port=12001, assert_alive=Mock()))
        factory.assert_called_once_with(12001, authenticated=True, allow_reject=True)

    def test_connection_release_poll_only_observes_matching_network_and_target(self):
        candidate = SimpleNamespace(api=12001, assert_alive=Mock())
        records = [{"metadata": {"network": "tcp", "destinationPort": "12002"}},
                   {"metadata": {"network": "udp", "destinationPort": "12002"}},
                   {"metadata": {"network": "tcp", "destinationPort": "12003"}}]
        reply = SimpleNamespace(status=200, json=lambda: {"connections": records})
        with patch.object(subject.http, "request", return_value=reply) as request:
            subject.wait_connections(candidate, "tcp", 12002, 1)
        request.assert_called_once_with(12001, "GET", "/connections")

    def test_release_poll_is_bounded_without_replaying_functional_traffic(self):
        candidate = SimpleNamespace(api=12001, assert_alive=Mock())
        reply = SimpleNamespace(status=200, json=lambda: {"connections": []})
        with patch.object(subject.http, "request", return_value=reply), \
             patch.object(subject.time, "monotonic", side_effect=[0, 0, 10]), \
             patch.object(subject.time, "sleep"), self.assertRaises(AssertionError):
            subject.wait_connections(candidate, "udp", 12002, 2)

    def test_failed_put_is_not_retried_or_replaced_by_metadata_only_success(self):
        candidate = SimpleNamespace()
        config = subject.configuration(12001, 12002, 12003, 12004)
        with patch.object(subject.http, "put", side_effect=OSError("once")) as put, \
             self.assertRaises(OSError):
            subject.commit(candidate, config)
        put.assert_called_once()


class HealthTests(unittest.TestCase):
    def test_fast_probe_waits_for_five_ms_origin_dwell_before_its_only_send(self):
        stream, future, events = Mock(), Mock(), []
        future.result.return_value = subject.Response(200, {}, b'{"delay": 5}')
        future.result.side_effect = lambda **kwargs: (events.append("result") or
                                                       subject.Response(200, {}, b'{"delay": 5}'))
        with patch.object(subject.time, "monotonic", side_effect=[10.001, 10.005]), \
             patch.object(subject.time, "sleep", side_effect=lambda delay: events.append("sleep")) as sleep, \
             patch.object(subject, "release_head", side_effect=lambda peer: events.append("send")) as send, \
             patch.object(subject, "emit") as emit:
            subject.release_probe("/new-d", stream, 10, future)
        sleep.assert_called_once()
        self.assertAlmostEqual(sleep.call_args.args[0], .004)
        self.assertEqual(events, ["sleep", "send", "result"])
        send.assert_called_once_with(stream)
        future.result.assert_called_once_with(timeout=6)
        self.assertGreaterEqual(emit.call_args.kwargs["origin_dwell_seconds"], .005)

    def test_already_held_probe_does_not_sleep_and_group_response_is_consumed_once(self):
        stream, future = Mock(), Mock()
        future.result.return_value = subject.Response(200, {}, b'{"DIRECT": 20}')
        with patch.object(subject.time, "monotonic", return_value=10.02), \
             patch.object(subject.time, "sleep") as sleep, \
             patch.object(subject, "release_head") as send, \
             patch.object(subject, "emit"):
            subject.release_probe("/queued-c", stream, 10, future, group=True)
        sleep.assert_not_called()
        send.assert_called_once_with(stream)
        future.result.assert_called_once_with(timeout=6)

    def test_admitted_503_stays_failed_with_bounded_redacted_escaped_response_diagnostic(self):
        stream, future = Mock(), Mock()
        body = (subject.AUTH_USER + " " + subject.AUTH_PASS + " " + subject.TOKEN
                + "\n\x1b" + "x" * 400).encode()
        future.result.return_value = subject.Response(503, {}, body)
        with patch.object(subject.time, "monotonic", return_value=10.02), \
             patch.object(subject, "release_head") as send, \
             patch.object(subject, "emit") as emit, self.assertRaises(AssertionError) as raised:
            subject.release_probe("/new-d", stream, 10, future)
        message = str(raised.exception)
        self.assertIn("'/new-d'", message)
        self.assertIn("status=503", message)
        self.assertIn("origin_dwell_seconds=", message)
        self.assertIn("\\n\\x1b", message)
        self.assertNotIn("\n", message)
        self.assertNotIn("\x1b", message)
        self.assertIsInstance(raised.exception.__cause__, AssertionError)
        diagnostic = emit.call_args.kwargs
        self.assertEqual(diagnostic["label"], "/new-d")
        self.assertEqual(diagnostic["status"], 503)
        self.assertLessEqual(len(diagnostic["body"]), 256)
        self.assertFalse(diagnostic["success"])
        for secret in [subject.AUTH_USER, subject.AUTH_PASS, subject.TOKEN]:
            self.assertNotIn(secret, message)
            self.assertNotIn(secret, str(diagnostic))
        send.assert_called_once_with(stream)
        future.result.assert_called_once_with(timeout=6)

    def test_result_exception_retains_cause_and_label_without_reconsuming_future(self):
        stream, future = Mock(), Mock()
        failure = OSError("synthetic " + subject.AUTH_PASS)
        future.result.side_effect = failure
        with patch.object(subject.time, "monotonic", return_value=10.02), \
             patch.object(subject, "release_head") as send, \
             patch.object(subject, "emit") as emit, self.assertRaises(AssertionError) as raised:
            subject.release_probe("/old-a", stream, 10, future)
        self.assertIs(raised.exception.__cause__, failure)
        self.assertIn("'/old-a'", str(raised.exception))
        self.assertNotIn(subject.AUTH_PASS, str(raised.exception))
        self.assertIsNone(emit.call_args.kwargs["status"])
        self.assertEqual(emit.call_args.kwargs["body"], "")
        send.assert_called_once_with(stream)
        future.result.assert_called_once_with(timeout=6)

    def test_failed_response_send_is_not_retried_or_reported_as_an_api_result(self):
        stream, future = Mock(), Mock()
        failure = BrokenPipeError("synthetic close")
        with patch.object(subject.time, "monotonic", return_value=10.02), \
             patch.object(subject, "release_head", side_effect=failure) as send, \
             patch.object(subject, "emit"), self.assertRaises(AssertionError) as raised:
            subject.release_probe("/old-b", stream, 10, future)
        self.assertIs(raised.exception.__cause__, failure)
        send.assert_called_once_with(stream)
        future.result.assert_not_called()

    def test_health_request_is_one_bounded_head_probe_and_signals_after_send(self):
        events = []
        connection = Mock()
        connection.request.side_effect = lambda *a, **kw: events.append("request")
        response = Mock(status=200)
        response.read.return_value = b'{"delay": 2}'
        response.getheaders.return_value = []
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        connection.getresponse.return_value = response
        sent = SimpleNamespace(set=lambda: events.append("sent"))
        with patch.object(subject.clientlib, "HTTPConnection", return_value=connection):
            result = subject.delay_request(SimpleNamespace(api=12001), 12002, "/probe", sent)
        self.assertEqual(events, ["request", "sent"])
        self.assertEqual(result.status, 200)
        self.assertIn("/proxies/DIRECT/delay?", connection.request.call_args.args[1])
        self.assertIn("timeout=5000", connection.request.call_args.args[1])
        connection.request.assert_called_once()
        connection.close.assert_called_once()

    def test_group_request_uses_the_exact_named_group_route_not_single_probe_route(self):
        connection, response, sent = Mock(), Mock(status=200), Mock()
        response.read.return_value = b'{"DIRECT": 2}'
        response.getheaders.return_value = []
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        connection.getresponse.return_value = response
        with patch.object(subject.clientlib, "HTTPConnection", return_value=connection):
            subject.delay_request(SimpleNamespace(api=12001), 12002, "/queued", sent,
                                  group="capacity /group")
        route = connection.request.call_args.args[1]
        self.assertTrue(route.startswith("/group/capacity%20%2Fgroup/delay?"))
        self.assertNotIn("/proxies/", route)
        connection.request.assert_called_once()
        sent.set.assert_called_once()

    def test_single_probe_at_capacity_requires_fail_fast_503(self):
        subject.require_single_rejected(SimpleNamespace(status=503))
        for status in [200, 400, 504]:
            with self.subTest(status=status), self.assertRaises(AssertionError):
                subject.require_single_rejected(SimpleNamespace(status=status))

    def test_group_and_single_success_schemas_are_separate_and_exact(self):
        single = SimpleNamespace(status=200, json=lambda: {"delay": 2})
        group = SimpleNamespace(status=200, json=lambda: {"DIRECT": 2})
        subject.require_delay(single)
        subject.require_group_delay(group)
        with self.assertRaises(AssertionError):
            subject.require_delay(group)
        for response in [single, SimpleNamespace(status=503),
                         SimpleNamespace(status=200, json=lambda: {"DIRECT": True}),
                         SimpleNamespace(status=200, json=lambda: {"DIRECT": 2, "REJECT": 0})]:
            with self.assertRaises(AssertionError):
                subject.require_group_delay(response)

    def test_negative_probe_observation_is_bounded_and_detects_early_origin_activity(self):
        origin = SimpleNamespace(listener=Mock())
        with patch.object(subject.select, "select", return_value=([], [], [])) as observe:
            subject.require_no_head(origin)
        observe.assert_called_once_with([origin.listener], [], [], subject.NO_ADMISSION_WINDOW)
        with patch.object(subject.select, "select", return_value=([origin.listener], [], [])), \
             self.assertRaises(AssertionError):
            subject.require_no_head(origin)

    def test_probe_response_must_report_a_real_successful_result(self):
        subject.require_delay(SimpleNamespace(status=200, json=lambda: {"delay": 1}))
        for response in [SimpleNamespace(status=503),
                         SimpleNamespace(status=200, json=lambda: {"delay": True}),
                         SimpleNamespace(status=200, json=lambda: {})]:
            with self.assertRaises(AssertionError):
                subject.require_delay(response)


class NativeWorkflowContracts(unittest.TestCase):
    def test_tcp_workflow_tests_two_rejections_below_old_count_and_expansion_overflow(self):
        config = subject.configuration(12001, 12002, 12003, 12004)
        candidate = SimpleNamespace(tunnel_port=12001)
        origin = SimpleNamespace(port=12005)
        tunnels = [Mock() for _ in range(5)]
        for tunnel in tunnels:
            tunnel.__enter__ = Mock(return_value=tunnel)
            tunnel.__exit__ = Mock(return_value=False)
        @contextmanager
        def fixture(*args, **kwargs):
            yield candidate, config, origin
        with patch.object(subject, "fixture", fixture), \
             patch.object(subject.http, "direct", side_effect=tunnels) as direct, \
             patch.object(subject, "commit") as commit, \
             patch.object(subject, "wait_connections") as observe, \
             patch.object(subject, "reject_tcp") as reject:
            subject.tcp_limits(None, None)
        self.assertEqual(direct.call_count, 5)
        self.assertEqual(reject.call_count, 3)
        self.assertEqual([call.args[1]["runtime"]["tcp-max-connections"]
                          for call in commit.call_args_list], [1, 3])
        self.assertEqual([call.args[-1] for call in observe.call_args_list], [2, 1, 0, 3])
        self.assertTrue(all(tunnel.transfer.call_count == 1 for tunnel in tunnels))
        self.assertEqual([tunnel.half_close.call_count for tunnel in tunnels], [1, 1, 0, 0, 0])

    def test_udp_workflow_uses_separate_tcp_headroom_and_preserves_old_duplex(self):
        config = subject.configuration(12001, 12002, 12003, 12004)
        candidate = SimpleNamespace(tunnel_port=12001)
        associations = [Mock() for _ in range(5)]
        for association in associations:
            association.__enter__ = Mock(return_value=association)
            association.__exit__ = Mock(return_value=False)
        @contextmanager
        def fixture(*args, **kwargs):
            self.assertEqual(kwargs["limits"], (32, 2, 2))
            yield candidate, config, None
        origin = Mock()
        origin.__enter__ = Mock(return_value=origin)
        origin.__exit__ = Mock(return_value=False)
        with patch.object(subject, "fixture", fixture), \
             patch.object(subject, "UdpEcho", return_value=origin), \
             patch.object(subject, "Association", side_effect=associations) as associate, \
             patch.object(subject, "commit") as commit, \
             patch.object(subject, "wait_connections"), \
             patch.object(subject, "reject_udp") as reject:
            subject.udp_limits(None, None)
        self.assertEqual(associate.call_count, 5)
        self.assertEqual(reject.call_count, 3)
        self.assertEqual([call.args[1]["runtime"]["udp-max-connections"]
                          for call in commit.call_args_list], [1, 3])
        self.assertEqual([item.exchange.call_count for item in associations], [2, 2, 1, 1, 1])

    def test_health_workflow_observes_queued_request_before_and_after_one_old_release(self):
        config = subject.configuration(12001, 12002, 12003, 12004)
        candidate, origin = SimpleNamespace(api=12002), SimpleNamespace(port=12005)
        @contextmanager
        def fixture(*args, **kwargs):
            yield candidate, config, origin
        pool = Mock()
        pool.__enter__ = Mock(return_value=pool)
        pool.__exit__ = Mock(return_value=False)
        def submit(function, *args, **kwargs):
            args[-1].set()
            if args[-2] == "/over-limit-single":
                response = SimpleNamespace(status=503)
            elif kwargs.get("group") is not None:
                response = SimpleNamespace(status=200, json=lambda: {"DIRECT": 1})
            else:
                response = SimpleNamespace(status=200, json=lambda: {"delay": 1})
            return SimpleNamespace(result=lambda **kwargs: response)
        pool.submit.side_effect = submit
        heads = [(label, Mock()) for label in ["/old-b", "/old-a", "/queued-c", "/new-d"]]
        with patch.object(subject, "fixture", fixture), \
             patch.object(subject, "ThreadPoolExecutor", return_value=pool), \
             patch.object(subject, "commit") as commit, \
             patch.object(subject, "accept_head", side_effect=heads), \
             patch.object(subject, "release_head") as release, \
             patch.object(subject, "require_no_head") as observe, \
             patch.object(subject, "emit"):
            subject.health_limits(None, None)
        self.assertEqual(pool.submit.call_count, 5)
        self.assertEqual(observe.call_count, 3)
        self.assertEqual(release.call_count, 4)
        self.assertEqual([call.args[1]["runtime"]["health-check-concurrency"]
                          for call in commit.call_args_list], [2, 1, 3])
        self.assertTrue(all(call.args[1]["proxy-groups"][0]["proxies"] == ["DIRECT"]
                            for call in commit.call_args_list))
        queued, = [call for call in pool.submit.call_args_list if call.args[-2] == "/queued-c"]
        self.assertEqual(queued.kwargs["group"], "capacity-health-shrink")
        self.assertTrue(all(call.kwargs.get("group") is None for call in pool.submit.call_args_list
                            if call.args[-2] != "/queued-c"))


class ScopeTests(unittest.TestCase):
    def test_summary_never_claims_go_equivalence_or_request_retries(self):
        summary = subject.summary(SimpleNamespace(passed=4, failed=0))
        self.assertEqual(summary["planned_cases"], 4)
        self.assertFalse(summary["go_equivalence"])
        self.assertEqual(summary["functional_action_retries"], 0)
        self.assertEqual(summary["udp_scope"], "SOCKS5 associations")
        self.assertEqual(summary["strict_passed"], 4)
        self.assertEqual(summary["strict_failed"], 0)
        self.assertEqual(subject.summary(SimpleNamespace(passed=3, failed=0))["strict_failed"], 1)


if __name__ == "__main__":
    unittest.main()
