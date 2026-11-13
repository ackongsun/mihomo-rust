"""Bounded wire contracts for controller stream acceptance fixtures."""
import base64
import hashlib
import json
import struct
import unittest

import streaming_interop as subject


class Wire:
    def __init__(self, data, split=999999):
        self.data = bytearray(data)
        self.split = split
        self.written = bytearray()

    def recv(self, maximum):
        count = min(maximum, self.split, len(self.data))
        value = bytes(self.data[:count])
        del self.data[:count]
        return value

    def sendall(self, data):
        self.written.extend(data)

    def settimeout(self, _):
        pass


def frame(payload, opcode=1, final=True):
    length = len(payload)
    header = bytes([(128 if final else 0) | opcode])
    return header + (bytes([length]) if length < 126 else b'\x7e' + struct.pack('!H', length)) + payload


def chunk(data):
    return f'{len(data):x}\r\n'.encode() + data + b'\r\n'


class WireContracts(unittest.TestCase):
    def test_header_preserves_following_frame_and_requires_unique_fields(self):
        stream = Wire(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nnext', split=1)
        status, headers = subject.read_head(stream, subject.deadline())
        self.assertEqual((status, headers), (101, {'upgrade': 'websocket'}))
        self.assertEqual(bytes(stream.data), b'next')
        for data in [b'HTTP/1.1 200 OK\r\nX: a\r\nx: b\r\n\r\n', b'bad\r\n\r\n',
                     b'HTTP/1.1 200 OK\r\nmissing-colon\r\n\r\n', b'HTTP/1.1 200 OK\r\n']:
            with self.subTest(data=data), self.assertRaises(AssertionError):
                subject.read_head(Wire(data), subject.deadline())

    def test_handshake_checks_status_accept_and_tokens(self):
        accept = base64.b64encode(hashlib.sha1((subject.KEY + subject.GUID).encode()).digest()).decode()
        headers = {'upgrade': 'websocket', 'connection': 'keep-alive, Upgrade', 'sec-websocket-accept': accept}
        subject.validate_upgrade(101, headers)
        for status, changed in [(200, headers), (101, dict(headers, **{'sec-websocket-accept': 'wrong'})),
                                (101, dict(headers, connection='close')), (101, dict(headers, upgrade='h2c'))]:
            with self.assertRaises(AssertionError):
                subject.validate_upgrade(status, changed)

    def test_text_frames_handle_partial_reads_extended_length_and_fragmentation(self):
        payload = json.dumps({'text': 'x' * 150}).encode() + b'\n'
        stream = subject.Stream(1, '/connections', websocket=True)
        stream.socket = Wire(frame(payload[:80], final=False) + frame(payload[80:], opcode=0), split=1)
        self.assertEqual(stream.next_json(), {'text': 'x' * 150})

    def test_ping_is_answered_masked_without_consuming_the_json_message(self):
        stream = subject.Stream(1, '/connections', websocket=True)
        stream.socket = Wire(frame(b'ping', opcode=9) + frame(b'{"ready":true}\n'))
        self.assertEqual(stream.next_json(), {'ready': True})
        reply = stream.socket.written
        self.assertEqual(reply[:2], b'\x8a\x84')
        mask = reply[2:6]
        self.assertEqual(bytes(byte ^ mask[i % 4] for i, byte in enumerate(reply[6:])), b'ping')

    def test_bad_mask_rsv_control_opcode_length_and_utf8_are_rejected(self):
        bad = [b'\x81\x80', b'\xc1\x00', frame(b'x', opcode=2), frame(b'x', opcode=0),
               frame(b'x', opcode=9, final=False), b'\x81\x7e\x00\x01x',
               b'\x81\x7f' + struct.pack('!Q', subject.MAX_JSON + 1), frame(b'\xff\n'),
               frame(b'{}'), frame(b'{}\n{}\n')]
        for data in bad:
            stream = subject.Stream(1, '/connections', websocket=True)
            stream.socket = Wire(data)
            with self.subTest(data=data[:20]), self.assertRaises(AssertionError):
                stream.next_json()

    def test_client_control_frame_is_bounded_and_masked(self):
        stream = Wire(b'')
        subject.send_control(stream, 9, b'synthetic')
        self.assertEqual(stream.written[:2], b'\x89\x89')
        for opcode, payload in [(1, b'x'), (9, b'x' * 126), (8, b'x')]:
            with self.assertRaises(AssertionError):
                subject.send_control(stream, opcode, payload)

    def test_chunked_lines_support_split_and_combined_json(self):
        stream = subject.Stream(1, '/traffic', websocket=False)
        stream.headers_read = True
        stream.socket = Wire(chunk(b'{"up":') + chunk(b'1}\n{"up":2}\n'), split=1)
        self.assertEqual(stream.next_json(), {'up': 1})
        self.assertEqual(stream.next_json(), {'up': 2})

    def test_chunk_budget_truncation_and_json_errors_are_rejected(self):
        for data in [b'x\r\n', b'0\r\n\r\n', b'3\r\nabc??', chunk(b'bad\n'),
                     f'{subject.MAX_JSON + 1:x}\r\n'.encode(), chunk(b'\xff\n')]:
            stream = subject.Stream(1, '/traffic', websocket=False)
            stream.headers_read = True
            stream.socket = Wire(data)
            with self.subTest(data=data[:20]), self.assertRaises(AssertionError):
                stream.next_json()


class MetricContracts(unittest.TestCase):
    @staticmethod
    def burst_sample(up=0, down=0):
        return {'up': up, 'down': down, 'upTotal': 16, 'downTotal': 16}

    def test_shared_traffic_allows_subscribers_to_observe_adjacent_windows(self):
        idle = self.burst_sample()
        http = [self.burst_sample(16, 16), idle, idle, idle]
        websocket = [idle, self.burst_sample(16, 16), idle, idle]
        subject.validate_shared_traffic_samples(http)
        subject.validate_shared_traffic_samples(websocket)

    def test_shared_traffic_allows_split_bursts_and_asymmetric_direction_windows(self):
        idle = self.burst_sample()
        for samples in [
            [self.burst_sample(5, 5), self.burst_sample(11, 11), idle, idle],
            [self.burst_sample(5, 0), self.burst_sample(11, 5), self.burst_sample(0, 11), idle],
        ]:
            with self.subTest(samples=samples):
                subject.validate_shared_traffic_samples(samples)

    def test_shared_traffic_allows_repeated_reads_of_the_same_shared_window(self):
        active, idle = self.burst_sample(16, 16), self.burst_sample()
        subject.validate_shared_traffic_samples([active, active, idle, idle])

    def test_shared_traffic_rejects_wrong_totals_even_when_rates_are_in_range(self):
        for totals in [{'upTotal': 15}, {'downTotal': 17}, {'upTotal': 0, 'downTotal': 0}]:
            samples = [self.burst_sample(16, 16), dict(self.burst_sample(), **totals),
                       self.burst_sample(), self.burst_sample()]
            with self.subTest(totals=totals), self.assertRaises(AssertionError):
                subject.validate_shared_traffic_samples(samples)

    def test_shared_traffic_rejects_rates_above_actual_payload_totals(self):
        for rate in [{'up': 17}, {'down': 17}]:
            samples = [dict(self.burst_sample(16, 16), **rate), self.burst_sample(),
                       self.burst_sample(), self.burst_sample()]
            with self.subTest(rate=rate), self.assertRaises(AssertionError):
                subject.validate_shared_traffic_samples(samples)

    def test_shared_traffic_requires_observed_upload_and_download_then_final_idle(self):
        idle = self.burst_sample()
        invalid = [[idle] * 4, [self.burst_sample(16, 0), idle, idle, idle],
                   [self.burst_sample(0, 16), idle, idle, idle],
                   [self.burst_sample(16, 16), idle, idle, self.burst_sample(1, 0)],
                   [self.burst_sample(16, 16), idle, idle, self.burst_sample(0, 1)]]
        for samples in invalid:
            with self.subTest(samples=samples), self.assertRaises(AssertionError):
                subject.validate_shared_traffic_samples(samples)

    def test_shared_traffic_retains_complete_schema_and_unsigned_integer_checks(self):
        base = self.burst_sample(16, 16)
        invalid = [dict(base, up=True), dict(base, down=-1), dict(base, up='16'),
                   dict(base, down=16.0), dict(base, upTotal=True), dict(base, extra=1),
                   {key: value for key, value in base.items() if key != 'downTotal'}]
        for sample in invalid:
            with self.subTest(sample=sample), self.assertRaises(AssertionError):
                subject.validate_shared_traffic_samples([sample] + [self.burst_sample()] * 3)

    def test_shared_traffic_requires_the_bounded_four_sample_observation(self):
        for count in [0, 3, 5]:
            with self.subTest(count=count), self.assertRaises(AssertionError):
                subject.validate_shared_traffic_samples([self.burst_sample(16, 16)] * count)

    def test_traffic_requires_exact_unsigned_fields_and_no_wire_overhead(self):
        sample = {'up': 12, 'down': 13, 'upTotal': 12, 'downTotal': 13}
        self.assertEqual(subject.validate_traffic(sample), sample)
        for value in [dict(sample, up=True), dict(sample, down=-1), dict(sample, upTotal='12'),
                      dict(sample, extra=1), {key: item for key, item in sample.items() if key != 'down'},
                      dict(sample, up=13)]:
            with self.assertRaises(AssertionError):
                subject.validate_traffic(value)

    def test_memory_distinguishes_first_zero_from_real_byte_rss(self):
        self.assertEqual(subject.validate_memory({'inuse': 0, 'oslimit': 0}, first=True)['inuse'], 0)
        self.assertEqual(subject.validate_memory({'inuse': 8 << 20, 'oslimit': 0}, first=False)['inuse'], 8 << 20)
        for value, first in [({'inuse': 0, 'oslimit': 0}, False), ({'inuse': 8192, 'oslimit': 0}, False),
                             ({'inuse': True, 'oslimit': 0}, True), ({'inuse': 8 << 20, 'oslimit': 1}, False),
                             ({'inuse': 8 << 20, 'oslimit': 0}, True)]:
            with self.assertRaises(AssertionError):
                subject.validate_memory(value, first=first)


if __name__ == '__main__':
    unittest.main()
