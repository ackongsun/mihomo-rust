"""Bounded DNS reload fixture contracts; no core binary is launched."""
from contextlib import ExitStack
import errno
import ipaddress
import socket
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import reload_dns_interop as subject


class ConfigurationTests(unittest.TestCase):
    def test_config_has_only_literal_local_dns_and_fixed_process_resources(self):
        initial = subject.configuration(12001, 12002, 12003, 12004, 12005, "initial")
        changed = subject.changed(initial, "same-bind", dns_port=12006, upstream_port=12007)
        for key in ["mixed-port", "external-controller", "log-level", "profile", "geo-auto-update"]:
            self.assertEqual(initial[key], changed[key])
        self.assertEqual(changed["dns"]["nameserver"], ["127.0.0.1:12007"])
        self.assertEqual(changed["dns"]["listen"], "127.0.0.1:12006")
        self.assertNotIn("enhanced-mode", changed["dns"])
        self.assertFalse(changed["dns"]["use-hosts"])
        self.assertFalse(changed["dns"]["use-system-hosts"])
        self.assertFalse(changed["ipv6"])
        self.assertEqual(initial["dns"]["listen"], "127.0.0.1:12003")
        self.assertNotEqual(subject.marker(initial), subject.marker(changed))


class QueryTests(unittest.TestCase):
    def packet(self, name="functional-once.synthetic.test", identifier=7, address="192.0.2.7"):
        query = subject.dns.make_query(name, 1, identifier=identifier)
        return subject.dns.reply(query, answers=[subject.dns.resource(name, 1, 0, ipaddress.ip_address(address).packed)])

    def test_response_requires_exact_id_name_and_expected_answer(self):
        packet = self.packet()
        self.assertEqual(subject.validate_answer(packet, "functional-once.synthetic.test", 7, "192.0.2.7"), "192.0.2.7")
        for name, identifier, address in [("other.test", 7, "192.0.2.7"),
                                           ("functional-once.synthetic.test", 8, "192.0.2.7"),
                                           ("functional-once.synthetic.test", 7, "192.0.2.8")]:
            with self.subTest(name=name, identifier=identifier, address=address), self.assertRaises(AssertionError):
                subject.validate_answer(packet, name, identifier, address)

    def test_tcp_query_has_one_write_and_does_not_own_existing_session(self):
        stream = Mock()
        with subject.start_query(12001, "functional-once.synthetic.test", 7, tcp=True, stream=stream):
            pass
        stream.sendall.assert_called_once()
        wire = stream.sendall.call_args.args[0]
        self.assertEqual(int.from_bytes(wire[:2], "big"), len(wire) - 2)
        self.assertEqual(subject.dns.parse_dns(wire[2:])["id"], 7)
        stream.close.assert_not_called()

    def test_udp_query_failure_closes_once_without_retry(self):
        stream = Mock()
        stream.send.side_effect = OSError("one-shot send failure")
        with patch.object(subject.socket, "socket", return_value=stream) as create, self.assertRaises(OSError):
            subject.start_query(12001, "functional-once.synthetic.test", 7)
        create.assert_called_once()
        stream.send.assert_called_once()
        stream.close.assert_called_once()

    def test_response_source_must_be_the_original_dns_port(self):
        stream = Mock()
        stream.recvfrom.return_value = (self.packet(), ("127.0.0.1", 12002))
        query = subject.PendingQuery(stream, False, False, 12001, "functional-once.synthetic.test", 7)
        with self.assertRaises(AssertionError):
            query.read("192.0.2.7")


class ReloadThreadTests(unittest.TestCase):
    def test_migration_receipt_cannot_complete_while_old_answers_are_held(self):
        for acknowledged in [False, True]:
            transaction = SimpleNamespace(done=Mock())
            transaction.done.wait.return_value = acknowledged
            with patch.object(subject, "emit"):
                if acknowledged:
                    with self.assertRaises(AssertionError):
                        subject.assert_pending_receipt(transaction, "rust")
                else:
                    subject.assert_pending_receipt(transaction, "go")
            transaction.done.wait.assert_called_once_with(.05)

    def test_submission_is_one_owned_thread_and_result_is_not_retried(self):
        release = threading.Event()
        action = Mock(side_effect=lambda: (release.wait(1), "result")[1])
        with subject.AsyncPut(action) as pending:
            self.assertFalse(pending.done.is_set())
            release.set()
            self.assertEqual(pending.result(), "result")
        action.assert_called_once()
        self.assertFalse(pending.thread.is_alive())
        self.assertFalse(pending.thread.daemon)

    def test_submission_error_is_preserved_after_thread_join(self):
        action = Mock(side_effect=OSError("original failure"))
        with self.assertRaisesRegex(OSError, "original failure"):
            with subject.AsyncPut(action) as pending:
                pending.result()
        action.assert_called_once()
        self.assertFalse(pending.thread.is_alive())

    def test_old_answers_are_released_after_marker_without_waiting_for_204(self):
        sequence = []
        upstream = SimpleNamespace(reply=Mock(side_effect=lambda item: sequence.append(("reply", item))))
        with patch.object(subject, "wait_marker", side_effect=lambda *_: sequence.append(("marker", None))):
            subject.release_after_marker(SimpleNamespace(), {"unused": True}, upstream, ["udp", "tcp"])
        self.assertEqual(sequence, [("marker", None), ("reply", "udp"), ("reply", "tcp")])


class ReadinessTests(unittest.TestCase):
    def test_readiness_nonce_is_separate_from_functional_upstream_counts(self):
        with subject.LocalUpstream("192.0.2.7") as upstream:
            self.assertTrue(subject.probe_dns(upstream.port, upstream, "new-bind", 1))
            self.assertEqual(upstream.functional_count, 0)
            self.assertEqual(upstream.probe_count, 1)
        self.assertEqual(upstream.socket.fileno(), -1)

    def test_api_marker_alone_never_proves_dns_activation(self):
        candidate = SimpleNamespace(assert_alive=Mock())
        config = subject.configuration(12001, 12002, 12003, 12004, 12005, "initial")
        with patch.object(subject, "wait_marker") as marker, \
             patch.object(subject, "probe_dns", side_effect=[False, True]) as probe, \
             patch.object(subject.socket, "create_connection", return_value=MagicMock()), \
             patch.object(subject.time, "sleep"), patch.object(subject, "emit") as emit:
            subject.ready_dns(candidate, config, SimpleNamespace())
        marker.assert_called_once()
        self.assertEqual(probe.call_count, 2)
        self.assertFalse(emit.call_args.kwargs["counted_as_strict_pass"])

    def test_readiness_attempts_are_bounded(self):
        candidate = SimpleNamespace(assert_alive=Mock())
        config = subject.configuration(12001, 12002, 12003, 12004, 12005, "initial")
        with patch.object(subject, "wait_marker"), patch.object(subject, "probe_dns", return_value=False) as probe, \
             patch.object(subject, "MAX_READY_ATTEMPTS", 2), patch.object(subject.time, "sleep"), \
             self.assertRaisesRegex(AssertionError, "readiness"):
            subject.ready_dns(candidate, config, SimpleNamespace())
        self.assertEqual(probe.call_count, 2)


class ResourceTests(unittest.TestCase):
    def test_old_port_bind_failure_after_ack_is_not_hidden_by_polling(self):
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen(1)
            with patch.object(subject.time, "sleep") as sleep, self.assertRaises(OSError):
                subject.inactive_dns(occupied.getsockname()[1])
            sleep.assert_not_called()

    def test_setup_reservations_cover_both_protocols_and_close_on_exit(self):
        with ExitStack() as stack:
            port = subject.reserve_dns_port(stack)
            for kind in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
                with socket.socket(socket.AF_INET, kind) as contender, self.assertRaises(OSError):
                    contender.bind(("127.0.0.1", port))
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", port))
            udp.bind(("127.0.0.1", port))

    def test_occupied_bind_failure_requires_503_and_unchanged_core_view(self):
        config = subject.configuration(12001, 12002, 12003, 12004, 12005, "initial")
        view = {key: config[key] for key in subject.http.VIEW_KEYS}
        subject.assert_bind_failure(SimpleNamespace(status=503), view, config)
        with self.assertRaises(AssertionError):
            subject.assert_bind_failure(SimpleNamespace(status=204), view, config)


class BindRollbackTests(unittest.TestCase):
    def policy(self, kind, put, view, auth, core, dns):
        current = subject.configuration(12001, 12002, 12003, 12004, 12005, "initial")
        candidate = SimpleNamespace(api=12002, disabled_port=12005)
        suite = SimpleNamespace(policy=SimpleNamespace(case=lambda name, action:
            action() if name.startswith("rust/" + kind + "-bind-") else None))
        with ExitStack() as stack, patch.object(subject, "Origin", return_value=MagicMock()), \
             patch.object(subject, "reserve_dns_sockets", wraps=subject.reserve_dns_sockets) as reserve, \
             patch.object(subject.http, "put", side_effect=put), \
             patch.object(subject.http, "view", side_effect=view), \
             patch.object(subject, "authenticate_denied", side_effect=auth), \
             patch.object(subject.http, "functional", side_effect=core), \
             patch.object(subject, "functional", side_effect=dns):
            try:
                subject.rust_policies(suite, candidate, current, SimpleNamespace(), stack)
            finally:
                reserve.assert_called_once()

    def test_released_protocol_is_captured_before_view_and_kept_through_all_old_service_checks(self):
        for kind in ("tcp", "udp"):
            with self.subTest(kind=kind):
                events, attempted = [], []
                other = socket.SOCK_DGRAM if kind == "tcp" else socket.SOCK_STREAM

                def submit(_candidate, **kwargs):
                    events.append("put")
                    self.assertEqual(kwargs["force"], "true")
                    self.assertEqual(kwargs["expected"], 503)
                    attempted.append(("127.0.0.1", subject.dns_port(kwargs["payload"])))
                    return SimpleNamespace(status=503)

                def check(phase):
                    events.append(phase)
                    with socket.socket(socket.AF_INET, other) as contender, self.assertRaises(OSError) as raised:
                        contender.bind(attempted[0])
                    self.assertEqual(raised.exception.errno, errno.EADDRINUSE)

                def view(_candidate):
                    check("view")
                    return subject.configuration(12001, 12002, 12003, 12004, 12005, "initial")

                self.policy(kind, submit, view, lambda *_: check("auth"),
                            lambda *_: check("core"),
                            lambda *_, **kw: check("dns-tcp" if kw.get("tcp") else "dns-udp"))
                self.assertEqual(events, ["put", "view", "auth", "core", "dns-udp", "dns-tcp"])
                for family in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    with socket.socket(socket.AF_INET, family) as reclaimed:
                        reclaimed.bind(attempted[0])

    def test_leaked_partial_tcp_listener_fails_before_view_or_functional_requests(self):
        view = Mock(return_value=subject.configuration(12001, 12002, 12003, 12004, 12005, "initial"))
        auth, core, dns = Mock(), Mock(), Mock()
        with ExitStack() as owned:
            def submit(_candidate, **kwargs):
                leaked = owned.enter_context(socket.socket())
                leaked.bind(("127.0.0.1", subject.dns_port(kwargs["payload"])))
                leaked.listen(1)
                return SimpleNamespace(status=503)

            with self.assertRaisesRegex(OSError, "udp:partial-rebind") as raised:
                self.policy("udp", submit, view, auth, core, dns)
            self.assertEqual(raised.exception.errno, errno.EADDRINUSE)
            self.assertIsInstance(raised.exception.__cause__, OSError)
        for check in (view, auth, core, dns):
            check.assert_not_called()

    def test_submit_socket_error_keeps_errno_and_cause_but_reports_fixed_stage(self):
        source = OSError(errno.ECONNREFUSED, "untrusted socket detail")
        submit = Mock(side_effect=source)
        view, auth, core, dns = Mock(), Mock(), Mock(), Mock()
        with self.assertRaisesRegex(OSError, "udp:submit") as raised:
            self.policy("udp", submit, view, auth, core, dns)
        self.assertEqual(raised.exception.errno, errno.ECONNREFUSED)
        self.assertIs(raised.exception.__cause__, source)
        self.assertNotIn("untrusted socket detail", str(raised.exception))
        submit.assert_called_once()
        for check in (view, auth, core, dns):
            check.assert_not_called()

    def test_owned_setup_pair_reserves_both_protocols_and_releases_each_exact_socket(self):
        with ExitStack() as owned:
            tcp, udp = subject.reserve_dns_sockets(owned)
            address = tcp.getsockname()
            self.assertEqual(udp.getsockname(), address)
            for family in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with socket.socket(socket.AF_INET, family) as contender, self.assertRaises(OSError) as raised:
                    contender.bind(address)
                self.assertEqual(raised.exception.errno, errno.EADDRINUSE)
            tcp.close()
            with socket.socket() as released:
                released.bind(address)
                released.listen(1)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as contender, self.assertRaises(OSError):
                    contender.bind(address)
        self.assertEqual(tcp.fileno(), -1)
        self.assertEqual(udp.fileno(), -1)
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind(address)
            udp.bind(address)


if __name__ == "__main__":
    unittest.main()
