"""HTTP/2 sniff harness contracts; synthetic wire bytes and mocks only.

Written before the native tool implementation. Parser policy limits are supplied
by the production contract, rather than inferred from Go's unbounded behavior.
"""
from contextlib import contextmanager
from types import SimpleNamespace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import sniff_h2_interop as subject


class FrameFixtureTests(unittest.TestCase):
    def test_frame_header_has_24_bit_length_and_one_stream_identifier(self):
        payload = b"synthetic"
        frame = subject.frame(1, 4, 3, payload)
        self.assertEqual(frame[:3], len(payload).to_bytes(3, "big"))
        self.assertEqual(frame[3:5], b"\x01\x04")
        self.assertEqual(frame[5:9], b"\x00\x00\x00\x03")
        self.assertEqual(frame[9:], payload)
        for kind, flags, stream in [(256, 0, 0), (1, 256, 1), (1, 0, 1 << 31)]:
            with self.subTest(values=(kind, flags, stream)), self.assertRaises(AssertionError):
                subject.frame(kind, flags, stream, b"")

    def test_default_preface_and_first_frame_are_non_ack_stream_zero_settings(self):
        wire = subject.h2_wire(subject.header_block())
        self.assertTrue(wire.startswith(subject.PREFACE))
        settings = wire[len(subject.PREFACE):len(subject.PREFACE) + 9]
        self.assertEqual(settings, b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        self.assertLessEqual(len(wire), subject.base.MAX_PREREAD)

    def test_continuation_is_contiguous_same_stream_and_reassembles_exact_block(self):
        block = subject.header_block()
        wire = subject.h2_wire(block, continuation_at=5)
        offset = len(subject.PREFACE) + 9
        first_size = int.from_bytes(wire[offset:offset + 3], "big")
        first, offset = wire[offset:offset + 9 + first_size], offset + 9 + first_size
        second_size = int.from_bytes(wire[offset:offset + 3], "big")
        second = wire[offset:offset + 9 + second_size]
        self.assertEqual((first[3], second[3]), (1, 9))
        self.assertEqual(first[4] & 4, 0)
        self.assertEqual(second[4] & 4, 4)
        self.assertEqual(first[5:9], second[5:9])
        self.assertEqual(first[9:] + second[9:], block)

    def test_padding_and_priority_are_outside_the_hpack_fragment(self):
        block = subject.header_block()
        wire = subject.h2_wire(block, padding=3, priority=True)
        offset = len(subject.PREFACE) + 9
        headers = wire[offset:]
        self.assertEqual(headers[4] & (8 | 32), 8 | 32)
        payload = headers[9:]
        self.assertEqual(payload[0], 3)
        self.assertEqual(payload[1:6], b"\0\0\0\0\x10")
        self.assertEqual(payload[6:-3], block)
        self.assertEqual(payload[-3:], b"\0\0\0")

    def test_submitted_writes_split_preface_frame_header_and_authority_without_losing_bytes(self):
        wire = subject.h2_wire(subject.header_block())
        cuts = (1, len(subject.PREFACE) + 13, len(wire) - 2)
        parts = subject.segments(wire, cuts)
        self.assertEqual(b"".join(parts), wire)
        self.assertEqual(len(parts), 4)
        self.assertTrue(all(parts))
        for cuts in [(0,), (len(wire),), (10, 5), (1, 1), (1, 2, 3, 4)]:
            with self.subTest(cuts=cuts), self.assertRaises(AssertionError):
                subject.segments(wire, cuts)


class HpackFixtureTests(unittest.TestCase):
    def test_integer_encoder_matches_rfc_7541_example_without_external_hpack_sdk(self):
        self.assertEqual(subject.integer(10, 5), b"\x0a")
        self.assertEqual(subject.integer(1337, 5), b"\x1f\x9a\x0a")
        with self.assertRaises(AssertionError):
            subject.integer(-1, 5)

    def test_literal_authority_and_host_use_their_static_name_indexes(self):
        self.assertEqual(subject.literal(":authority", "abc"), b"\x01\x03abc")
        self.assertEqual(subject.literal("host", "abc"), b"\x0f\x17\x03abc")
        both = subject.header_block(authority=subject.base.SNI, host="ignored.synthetic.test")
        self.assertLess(both.index(subject.base.SNI.encode()), both.index(b"ignored.synthetic.test"))
        fallback = subject.header_block(authority=None, host=subject.base.SNI)
        self.assertNotIn(subject.literal(":authority", subject.base.SNI), fallback)
        self.assertTrue(fallback.endswith(subject.literal("host", subject.base.SNI)))

    def test_huffman_authority_is_the_published_rfc_vector_not_plain_text_with_a_flag(self):
        encoded = subject.literal(":authority", subject.HUFFMAN_HOST, huffman=True)
        self.assertEqual(encoded, b"\x01\x8c" + bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff"))
        self.assertNotIn(subject.HUFFMAN_HOST.encode(), encoded)
        with self.assertRaises(AssertionError):
            subject.literal(":authority", "unsupported-vector.synthetic.test", huffman=True)

    def test_dynamic_name_fixture_needs_table_index_62_before_recovering_host(self):
        for name in [":authority", "host"]:
            block = subject.dynamic_block(name, subject.base.SNI)
            seed = b"\x40" + bytes([len(name)]) + name.encode() + b"\x00"
            self.assertIn(seed, block)
            self.assertTrue(block.endswith(b"\x0f\x2f" + bytes([len(subject.base.SNI)])
                                           + subject.base.SNI.encode()))
            self.assertLess(block.index(seed), block.index(b"\x0f\x2f"))

    def test_positive_early_authority_fixtures_are_not_misclassified_as_negative_blocks(self):
        fixtures = subject.positive_hpack_wires()
        tail_wire, tail_host = fixtures["authority-before-invalid-tail"]
        partial_wire, partial_host = fixtures["authority-before-incomplete-frame"]
        self.assertEqual((tail_host, partial_host), (subject.base.SNI, subject.base.SNI))
        self.assertTrue(tail_wire.endswith(subject.header_block() + b"\x80"))
        offset = len(subject.PREFACE) + 9
        declared = int.from_bytes(partial_wire[offset:offset + 3], "big")
        self.assertGreater(declared, len(partial_wire) - offset - 9)
        self.assertTrue(partial_wire.endswith(subject.header_block()))

    def test_host_precedence_and_early_padding_fixtures_are_explicit(self):
        fixtures = subject.positive_hpack_wires()
        for label in ["host-before-authority", "host-before-invalid-tail",
                      "host-before-incomplete-authority", "authority-before-incomplete-padding"]:
            with self.subTest(label=label):
                self.assertEqual(fixtures[label][1], subject.base.SNI)
        complete = fixtures["host-before-authority"][0]
        self.assertLess(complete.index(b"ignored.synthetic.test"), complete.index(subject.base.SNI.encode()))
        incomplete = fixtures["authority-before-incomplete-padding"][0]
        offset = len(subject.PREFACE) + 9
        self.assertEqual(incomplete[offset + 4] & 8, 8)
        self.assertGreater(int.from_bytes(incomplete[offset:offset + 3], "big"),
                           len(incomplete) - offset - 9)

    def test_last_complete_duplicate_field_wins_within_one_available_fragment(self):
        fixtures = subject.positive_hpack_wires()
        for field, label in [(":authority", "duplicate-authority-last-wins"),
                             ("host", "duplicate-host-last-wins")]:
            with self.subTest(field=field):
                wire, host = fixtures[label]
                self.assertEqual(host, subject.base.SNI)
                self.assertTrue(wire.endswith(subject.literal(field, "ignored.synthetic.test")
                                              + subject.literal(field, subject.base.SNI)))
        wire, host = fixtures["empty-last-authority-falls-back-to-host"]
        self.assertEqual(host, subject.base.SNI)
        self.assertTrue(wire.endswith(subject.literal(":authority", "ignored.synthetic.test")
                                     + subject.literal("host", subject.base.SNI)
                                     + subject.literal(":authority", "")))

    def test_uppercase_header_names_cannot_supply_a_sniff_host(self):
        fixtures = subject.negative_wires()
        for label, name in [("uppercase-authority", ":Authority"), ("uppercase-host", "Host")]:
            with self.subTest(name=name):
                self.assertTrue(fixtures[label].endswith(b"\x00" + subject.raw_string(name)
                                                        + subject.raw_string(subject.base.SNI)))

    def test_fixture_string_inputs_obey_the_encoded_per_field_bound(self):
        with self.assertRaises(AssertionError):
            subject.literal("host", "x" * 8193)

    def test_missing_authority_and_invalid_index_fixtures_remain_distinct(self):
        fixtures = subject.negative_wires()
        self.assertIn("missing-authority", fixtures)
        self.assertIn("zero-hpack-index", fixtures)
        self.assertIn("orphan-continuation", fixtures)
        self.assertIn("wrong-stream-continuation", fixtures)
        self.assertIn("invalid-padding", fixtures)
        for label in ["settings-wrong-stream", "settings-invalid-shape", "headers-stream-zero",
                      "short-priority", "invalid-huffman-eos"]:
            self.assertIn(label, fixtures)
        self.assertNotEqual(fixtures["missing-authority"], fixtures["zero-hpack-index"])
        self.assertTrue(all(wire.startswith(subject.PREFACE) for wire in fixtures.values()))
        self.assertTrue(all(len(wire) <= subject.base.MAX_PREREAD for wire in fixtures.values()))


class FunctionalActionTests(unittest.TestCase):
    def test_input_record_preserves_exact_submitted_bytes_and_synthetic_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            candidate = SimpleNamespace(directory=Path(directory))
            wire = subject.h2_wire(subject.header_block())
            config = {"sniffer": subject.options()}
            chunks = subject.segments(wire, (1, 8))
            subject.record_input(candidate, config=config, protocol="socks5", host=subject.base.IP,
                                 chunks=chunks, route="HIT", dial_host=subject.base.SNI)
            records = list(Path(directory).glob("h2-input-*.json"))
            self.assertEqual(len(records), 1)
            saved = json.loads(records[0].read_text())
            self.assertEqual(saved["config"], config)
            self.assertEqual(b"".join(bytes.fromhex(part) for part in saved["chunks_hex"]), wire)
            self.assertEqual(saved["dial_host"], subject.base.SNI)

    def test_failed_functional_write_closes_the_client_without_retry_or_sink_admission(self):
        stream = Mock()
        candidate = SimpleNamespace(tunnel_port=12001)
        with patch.object(subject.socket, "create_connection", return_value=stream) as connect, \
             patch.object(subject.base, "send_frontend", side_effect=OSError("once")) as send, \
             patch.object(subject.base, "selected_sink") as sink, self.assertRaises(OSError):
            subject.open_h2(candidate, {}, Mock(), Mock())
        connect.assert_called_once()
        send.assert_called_once()
        stream.close.assert_called_once()
        sink.assert_not_called()

    def test_rejected_frontend_cannot_pass_as_successful_h2_sniff_or_replay(self):
        stream, upstream = Mock(), Mock()
        candidate = SimpleNamespace(tunnel_port=12001)
        with patch.object(subject.socket, "create_connection", return_value=stream), \
             patch.object(subject.base, "send_frontend"), \
             patch.object(subject.base, "selected_sink"), \
             patch.object(subject.base, "accept_target", return_value=((subject.base.SNI, 80), upstream)), \
             patch.object(subject.base, "frontend_reply", return_value=False), \
             patch.object(subject.base, "Tunnel") as tunnel, self.assertRaises(AssertionError):
            subject.open_h2(candidate, {}, Mock(), Mock())
        stream.close.assert_called_once()
        upstream.close.assert_called_once()
        tunnel.assert_not_called()


class LifecycleContractTests(unittest.TestCase):
    def test_bad_reload_is_checked_while_enabled_with_a_fresh_h2_hit_and_actual_domain(self):
        current = subject.base.configuration(12001, 12002, 12003, 12004, 12005, 12006)
        candidate = SimpleNamespace(api=12002)
        tunnels = [Mock() for _ in range(4)]
        for tunnel in tunnels:
            tunnel.__enter__ = Mock(return_value=tunnel)
            tunnel.__exit__ = Mock(return_value=False)
        @contextmanager
        def fixture(*args, **kwargs):
            yield candidate, current, Mock(), Mock()
        changes = []
        def apply(candidate, previous, options, stage, **kwargs):
            updated = subject.base.changed(previous, options, stage)
            changes.append(updated)
            return updated
        with patch.object(subject.base, "fixture", fixture), \
             patch.object(subject.base, "apply", side_effect=apply), \
             patch.object(subject, "open_h2", side_effect=tunnels) as opened, \
             patch.object(subject.base, "require_marker") as marker, \
             patch.object(subject.base.http, "put") as put:
            subject.reload_lifecycle("rust", None, None)
        self.assertTrue(changes[-1]["sniffer"]["enable"])
        rejected = subject.base.changed(changes[-1], subject.options(), "h2-rejected-enabled-policy")
        rejected["sniffer"]["sniff"]["HTTP"]["ports"] = ["not-a-port"]
        put.assert_called_once_with(candidate, payload=rejected, expected=400)
        for held in tunnels[:2]:
            self.assertTrue(any(b"after-rejected-policy" in call.args[0]
                                for call in held.transfer.call_args_list))
        marker.assert_called_once_with(candidate, changes[-1])
        self.assertEqual(opened.call_args.kwargs.get("route", "HIT"), "HIT")
        self.assertEqual(opened.call_args.kwargs.get("dial_host", subject.base.SNI), subject.base.SNI)

    def test_scope_separates_cleartext_sniffing_from_h2_transport_and_grpc(self):
        result = subject.summary(SimpleNamespace(passed=6, failed=0), ["rust"])
        self.assertEqual(result["common_groups_per_engine"], 6)
        self.assertEqual(result["functional_request_retries"], 0)
        self.assertTrue(result["cleartext_prior_knowledge_sniff"])
        self.assertFalse(result["h2_outbound_transport"])
        self.assertFalse(result["grpc_supported"])
        self.assertFalse(result["tls_alpn_h2_claim"])
        self.assertTrue(result["dynamic_table_native_claim"])
        self.assertFalse(result["metadata_go_equivalence"])


if __name__ == "__main__":
    unittest.main()
