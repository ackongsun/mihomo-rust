"""Sniffer harness contracts using synthetic bytes and mocks, without sockets."""
import base64
import copy
from contextlib import contextmanager
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import sniff_interop as subject


class ConfigurationTests(unittest.TestCase):
    def test_sniff_is_absent_by_default_and_empty_protocol_map_is_preserved(self):
        config = subject.configuration(12001, 12002, 12003, 12004, 12005, 12006)
        self.assertNotIn("sniffer", config)
        empty = subject.changed(config, {"enable": True, "sniff": {}}, "empty")
        self.assertEqual(empty["sniffer"], {"enable": True, "sniff": {}})
        self.assertNotIn("sniffing", empty["sniffer"])
        self.assertEqual(empty["authentication"], config["authentication"])
        self.assertEqual(config["rules"][0], "DST-PORT,12003,DIRECT")

    def test_protocol_override_remains_independent_of_top_level_default(self):
        options = subject.sniffer(override=False)
        options["sniff"]["HTTP"]["override-destination"] = True
        self.assertFalse(options["override-destination"])
        self.assertTrue(options["sniff"]["HTTP"]["override-destination"])
        self.assertNotIn("override-destination", options["sniff"]["TLS"])
        config = subject.configuration(12001, 12002, 12003, 12004, 12005, 12006)
        before = copy.deepcopy(config)
        updated = subject.changed(config, options, "policy")
        options["sniff"]["HTTP"]["ports"].clear()
        self.assertEqual(updated["sniffer"]["sniff"]["HTTP"]["ports"], [80])
        self.assertEqual(config, before)
        self.assertTrue(all(node["server"] == "127.0.0.1" for node in config["proxies"]))


class WireTests(unittest.TestCase):
    def test_http_payload_contains_one_complete_header_and_opaque_body(self):
        wire = subject.http_payload(subject.SNI)
        head, body = wire.split(b"\r\n\r\n", 1)
        self.assertIn(b"Host: " + subject.SNI.encode() + b":80\r\n", head + b"\r\n")
        self.assertIn(b"Content-Length: " + str(len(body)).encode(), head)
        self.assertTrue(body.endswith(b"\x00\xff"))
        self.assertLess(len(head), 8192)
        for host in ["bad\r\nHost: injected", "bad\x00host"]:
            with self.assertRaises(AssertionError):
                subject.http_payload(host)

    def test_tls_bytes_are_a_real_memory_bio_clienthello_with_sni(self):
        wire = subject.tls_payload(subject.SNI)
        self.assertEqual(wire[0], 22)
        self.assertIn(subject.SNI.encode(), wire)
        self.assertLessEqual(len(wire), subject.MAX_PREREAD)
        self.assertEqual(wire[5], 1)

    def test_fragmentation_preserves_every_byte_and_has_a_fixed_write_bound(self):
        wire = subject.http_payload(subject.SNI)
        for fragmented in [False, True]:
            parts = subject.parts(wire, fragmented)
            self.assertEqual(b"".join(parts), wire)
            self.assertTrue(all(parts))
            self.assertLessEqual(len(parts), 4)
        with self.assertRaises(AssertionError):
            subject.parts(b"x" * (subject.MAX_PREREAD + 1), True)

    def test_authenticated_socks5_negotiation_and_early_bytes_are_sent_once(self):
        stream = Mock()
        with patch.object(subject, "exact", side_effect=[b"\x05\x02", b"\x01\x00"]):
            subject.send_frontend(stream, "socks5", subject.IP, 80, [b"first", b"last"])
        writes = [call.args[0] for call in stream.sendall.call_args_list]
        self.assertEqual(writes[0], b"\x05\x01\x02")
        self.assertIn(subject.AUTH_USER.encode(), writes[1])
        self.assertTrue(writes[2].endswith(b"first"))
        self.assertEqual(writes[3], b"last")

    def test_connect_and_socks4_preserve_their_authenticated_identity(self):
        for protocol, expected in [
            ("http", b"Proxy-Authorization: Basic " + base64.b64encode(
                (subject.AUTH_USER + ":" + subject.AUTH_PASS).encode())),
            ("socks4", subject.SOCKS4_USER.encode() + b"\x00"),
        ]:
            stream = Mock()
            subject.send_frontend(stream, protocol, subject.IP, 80, [b"data"])
            stream.sendall.assert_called_once()
            wire = stream.sendall.call_args.args[0]
            self.assertIn(expected, wire)
            self.assertTrue(wire.endswith(b"data"))

    def test_a_failed_functional_write_is_never_retried(self):
        stream = Mock()
        stream.sendall.side_effect = OSError("once")
        with self.assertRaises(OSError):
            subject.send_frontend(stream, "http", subject.IP, 80, [b"data"])
        stream.sendall.assert_called_once()


class SinkTests(unittest.TestCase):
    def test_sink_observes_destination_without_resolving_or_dialing_it(self):
        stream = Mock()
        sink = SimpleNamespace(listener=Mock(), port=12020)
        sink.listener.accept.return_value = (stream, ("127.0.0.1", 12010))
        with patch.object(subject, "exact", side_effect=[b"\x05\x01", b"\x00", b"\x05\x01\x00\x03"]), \
             patch.object(subject, "read_address", return_value=(subject.SNI, 80)) as address:
            target, accepted = subject.accept_target(sink)
        self.assertEqual(target, (subject.SNI, 80))
        self.assertIs(accepted, stream)
        address.assert_called_once_with(stream, 3)
        self.assertEqual(stream.sendall.call_count, 2)

    def test_route_oracle_requires_the_requested_sink_before_accepting(self):
        hit, miss = SimpleNamespace(listener=object()), SimpleNamespace(listener=object())
        with patch.object(subject.select, "select", return_value=([hit.listener], [], [])):
            self.assertIs(subject.selected_sink(hit, miss, "HIT"), hit)
        with patch.object(subject.select, "select", return_value=([miss.listener], [], [])), \
             self.assertRaises(AssertionError):
            subject.selected_sink(hit, miss, "HIT")

    def test_replay_and_half_close_require_exact_bytes_in_both_directions(self):
        stream, upstream = Mock(), Mock()
        upstream.recv.return_value = b""
        with patch.object(subject, "exact", side_effect=[b"payload", subject.REPLAY]), \
             patch.object(subject, "remaining", return_value=subject.TAIL):
            tunnel = subject.Tunnel(stream, upstream)
            tunnel.replay(b"payload")
            tunnel.finish()
        stream.shutdown.assert_called_once_with(subject.socket.SHUT_WR)
        upstream.sendall.assert_any_call(subject.TAIL)
        with patch.object(subject, "exact", return_value=b"bad"), self.assertRaises(AssertionError):
            subject.Tunnel(Mock(), Mock()).replay(b"payload")


class RejectedReloadTests(unittest.TestCase):
    def test_bad_payload_is_sent_while_enabled_and_fresh_connection_still_sniffs(self):
        current = subject.configuration(12001, 12002, 12003, 12004, 12005, 12006)
        candidate = SimpleNamespace(api=12002)
        tunnels = [Mock() for _ in range(4)]
        for tunnel in tunnels:
            tunnel.__enter__ = Mock(return_value=tunnel)
            tunnel.__exit__ = Mock(return_value=False)
        @contextmanager
        def fixture(*args, **kwargs):
            yield candidate, current, Mock(), Mock()
        stages = []
        def apply(candidate, previous, options, stage, **kwargs):
            result = subject.changed(previous, options, stage)
            stages.append(result)
            return result
        with patch.object(subject, "fixture", fixture), \
             patch.object(subject, "apply", side_effect=apply), \
             patch.object(subject, "open_case", side_effect=tunnels) as opened, \
             patch.object(subject, "require_marker") as marker, \
             patch.object(subject.http, "put") as put:
            subject.reload_lifecycle("rust", None, None)
        self.assertEqual([item.get("sniffer", {}).get("enable", False) for item in stages],
                         [True, False, True])
        self.assertTrue(stages[-1]["sniffer"]["override-destination"])
        put.assert_called_once_with(candidate, payload="sniffer: [unterminated", expected=400)
        marker.assert_called_once_with(candidate, stages[-1])
        self.assertEqual(opened.call_count, 4)
        self.assertEqual(opened.call_args.kwargs.get("route", "HIT"), "HIT")
        self.assertEqual(opened.call_args.kwargs.get("dial_host", subject.SNI), subject.SNI)
        self.assertEqual(opened.call_args.args[1], stages[-1])

    def test_marker_check_is_one_read_and_rejects_startup_or_unavailable_views(self):
        candidate = SimpleNamespace(api=12001)
        current = subject.configuration(12001, 12002, 12003, 12004, 12005, 12006)
        current = subject.changed(current, subject.sniffer(), "retained-enabled")
        expected = current["proxy-groups"][0]["name"]
        for status, groups, accepted in [(200, {expected: {}}, True),
                                         (200, {"sniff-initial": {}}, False), (503, {}, False)]:
            response = SimpleNamespace(status=status, json=lambda: {"proxies": groups})
            with patch.object(subject.http, "request", return_value=response) as request:
                if accepted:
                    subject.require_marker(candidate, current)
                else:
                    with self.assertRaises(AssertionError):
                        subject.require_marker(candidate, current)
            request.assert_called_once_with(12001, "GET", "/proxies")


class FakeRejectionTests(unittest.TestCase):
    def test_rejected_frontend_handshake_cannot_pass_as_a_fake_ip_policy_rejection(self):
        stream = Mock()
        stream.__enter__ = Mock(return_value=stream)
        stream.__exit__ = Mock(return_value=False)
        with patch.object(subject.socket, "create_connection", return_value=stream), \
             patch.object(subject, "send_frontend") as send, \
             patch.object(subject, "frontend_reply", return_value=False) as handshake, \
             patch.object(subject, "remaining", return_value=b"") as remaining, \
             patch.object(subject.select, "select") as origin, self.assertRaises(AssertionError):
            subject.blocked_fake(SimpleNamespace(tunnel_port=12001), Mock(), Mock(), b"data")
        send.assert_called_once()
        handshake.assert_called_once_with(stream, "socks5")
        remaining.assert_not_called()
        origin.assert_not_called()

    def test_accepted_handshake_requires_closed_payload_and_no_outbound(self):
        stream = Mock()
        stream.__enter__ = Mock(return_value=stream)
        stream.__exit__ = Mock(return_value=False)
        with patch.object(subject.socket, "create_connection", return_value=stream), \
             patch.object(subject, "send_frontend"), \
             patch.object(subject, "frontend_reply", return_value=True) as handshake, \
             patch.object(subject, "remaining", return_value=b"") as remaining, \
             patch.object(subject.select, "select", return_value=([], [], [])) as origin:
            subject.blocked_fake(SimpleNamespace(tunnel_port=12001), Mock(), Mock(), b"data")
        handshake.assert_called_once()
        remaining.assert_called_once_with(stream, allow_reset=True)
        origin.assert_called_once()


class MetadataTests(unittest.TestCase):
    def test_rust_metadata_has_separate_sniff_and_dial_identities_and_auth(self):
        entry = {"metadata": {"sniffHost": subject.SNI, "host": "", "destinationIP": subject.IP,
                              "inboundUser": subject.AUTH_USER}, "chains": ["HIT", "hit-group"]}
        subject.assert_metadata(entry, "socks5", "HIT", subject.SNI, "", subject.IP)
        for field in ["sniffHost", "host", "destinationIP", "inboundUser"]:
            bad = copy.deepcopy(entry)
            bad["metadata"][field] = "wrong"
            with self.subTest(field=field), self.assertRaises(AssertionError):
                subject.assert_metadata(bad, "socks5", "HIT", subject.SNI, "", subject.IP)

    def test_connection_poll_only_matches_source_port_and_does_not_emit_functional_data(self):
        candidate = SimpleNamespace(api=12001, assert_alive=Mock())
        stream = Mock()
        stream.getsockname.return_value = ("127.0.0.1", 12010)
        wanted = {"metadata": {"sourcePort": "12010"}}
        response = SimpleNamespace(status=200, json=lambda: {"connections": [
            {"metadata": {"sourcePort": "12011"}}, wanted]})
        with patch.object(subject.http, "request", return_value=response) as request:
            self.assertIs(subject.metadata(candidate, stream), wanted)
        request.assert_called_once_with(12001, "GET", "/connections")
        stream.sendall.assert_not_called()

    def test_scope_does_not_claim_http2_coverage_quic_or_fake_go_equivalence(self):
        report = subject.summary(SimpleNamespace(passed=6, failed=0),
                                 SimpleNamespace(passed=1, failed=0), ["rust"])
        self.assertEqual(report["functional_request_retries"], 0)
        self.assertFalse(report["http2_tested"])
        self.assertFalse(report["quic_supported"])
        self.assertFalse(report["metadata_go_equivalence"])
        self.assertEqual(report["common_groups_per_engine"], 6)
        self.assertEqual(report["rust_policy_passed"], 1)


if __name__ == "__main__":
    unittest.main()
