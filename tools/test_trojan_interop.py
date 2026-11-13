"""Synthetic Trojan acceptance-fixture contracts; native runs are separate."""
from contextlib import nullcontext
import hashlib
import itertools
import json
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import trojan_interop as subject


def section(config, key):
    return json.loads(next(line.split(': ', 1)[1] for line in config.splitlines()
                           if line.startswith(key + ': ')))


class ConfigurationTests(unittest.TestCase):
    def test_native_go_listener_has_inline_ephemeral_tls_and_empty_user(self):
        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory) / 'cert', Path(directory) / 'key'
            cert.write_text('SYNTHETIC CERTIFICATE', encoding='ascii')
            key.write_text('SYNTHETIC PRIVATE KEY', encoding='ascii')
            config = subject.backend_configuration(20001, 20002, 'synthetic', 20003,
                                                    SimpleNamespace(certificate=cert, key=key), ws=True)
        listener, = section(config, 'listeners')
        self.assertEqual(listener['type'], 'trojan')
        self.assertEqual(listener['listen'], '127.0.0.1')
        self.assertEqual(listener['users'], [{'username': 'fixture', 'password': 'synthetic'},
                                            {'username': 'fixture-empty', 'password': ''}])
        self.assertEqual(listener['certificate'], 'SYNTHETIC CERTIFICATE')
        self.assertEqual(listener['private-key'], 'SYNTHETIC PRIVATE KEY')
        self.assertEqual(listener['ws-path'], subject.WS_PATH)
        self.assertNotIn('allow-insecure', listener)

    def test_outbound_defaults_require_tls_and_explicit_udp_without_overriding_alpn(self):
        node, = section(subject.frontend_configuration(20001, 20002, '', 20003), 'proxies')
        self.assertEqual(node['type'], 'trojan')
        self.assertEqual(node['password'], '')
        self.assertEqual(node['sni'], subject.SERVER_NAME)
        self.assertTrue(node['udp'])
        self.assertTrue(node['skip-cert-verify'])
        self.assertNotIn('alpn', node)
        self.assertNotIn('tls', node)  # Trojan itself mandates TLS.
        self.assertNotIn('network', node)
        for alpn in [[], ['synthetic/1']]:
            config = subject.frontend_configuration(20001, 20002, 'x', 20003,
                                                   extra={'alpn': alpn, 'network': 'ws',
                                                          'ws-opts': {'path': subject.WS_PATH}})
            node, = section(config, 'proxies')
            self.assertEqual(node['alpn'], alpn)
            self.assertEqual(node['ws-opts']['path'], subject.WS_PATH)

    def test_trust_environment_is_child_only_and_forces_go_override(self):
        certificates = SimpleNamespace(root=Path('/synthetic/root'),
                                       trust_directory=Path('/synthetic/empty'))
        self.assertEqual(subject.trust_environment(certificates), {
            'SSL_CERT_FILE': '/synthetic/root', 'SSL_CERT_DIR': '/synthetic/empty',
            'GODEBUG': 'x509sslcertoverrideplatform=1'})


class WireTests(unittest.TestCase):
    def test_header_uses_sha224_hex_and_real_socks_target(self):
        for password in ['', 'synthetic\x00秘密']:
            for command in [1, 3]:
                header = subject.request_header(password, command, '::1', 443)
                self.assertEqual(header, hashlib.sha224(password.encode()).hexdigest().encode()
                                 + b'\r\n' + bytes([command]) + b'\x04'
                                 + socket.inet_pton(socket.AF_INET6, '::1') + b'\x01\xbb\r\n')
        with self.assertRaises(AssertionError):
            subject.request_header('x', 127, '127.0.0.1', 80)

    def test_udp_writer_splits_8193_into_independent_same_target_frames(self):
        payload = bytes(index % 251 for index in range(8193))
        frames = subject.packet_frames('127.0.0.1', 8000, payload)
        self.assertEqual(len(frames), 2)
        with _socket_pair() as (writer, reader):
            failures = []
            def send():
                try:
                    wire = b''.join(frames)
                    for index in range(0, len(wire), 997):
                        writer.sendall(wire[index:index + 997])
                except BaseException as error:
                    failures.append(error)
            sender = threading.Thread(target=send, name='trojan-fragmented-wire-test')
            sender.start()
            try:
                self.assertEqual(subject.read_packet(reader), ('127.0.0.1', 8000, payload[:8192]))
                self.assertEqual(subject.read_packet(reader), ('127.0.0.1', 8000, payload[8192:]))
            finally:
                sender.join(1)
            self.assertFalse(sender.is_alive())
            self.assertEqual(failures, [])

    def test_udp_empty_ipv6_and_coalesced_frames_use_real_stream(self):
        with _socket_pair() as (writer, reader):
            writer.sendall(b''.join(subject.packet_frames('::1', 9, b'')
                                    + subject.packet_frames('127.0.0.1', 10, b'next')))
            self.assertEqual(subject.read_packet(reader), ('::1', 9, b''))
            self.assertEqual(subject.read_packet(reader), ('127.0.0.1', 10, b'next'))

    def test_udp_parser_rejects_domain_oversize_bad_delimiter_and_truncation(self):
        frames = [b'\x03\x01x\x00\x09\x00\x00\r\n',
                  b'\x01\x7f\x00\x00\x01\x00\x09\x20\x01\r\n',
                  b'\x01\x7f\x00\x00\x01\x00\x09\x00\x00xx',
                  b'\x04\x00', b'\x05']
        for frame in frames:
            with self.subTest(frame=frame), _socket_pair() as (writer, reader):
                writer.sendall(frame)
                writer.shutdown(socket.SHUT_WR)
                with self.assertRaises(AssertionError):
                    subject.read_packet(reader)
        with self.assertRaises(AssertionError):
            subject.packet_frames('127.0.0.1', 80, b'x' * 65508)


class OracleTests(unittest.TestCase):
    def test_udp_oracle_requires_exact_target_payload_and_origin_packet_count(self):
        expected = [('127.0.0.1', 80, b'one'), ('127.0.0.1', 80, b'two')]
        subject.assert_packets(expected, list(reversed(expected)), 2)
        for actual, count in [(expected[:1], 2), (expected, 1),
                              ([expected[0], expected[0]], 2),
                              ([('127.0.0.2', 80, b'one'), expected[1]], 2),
                              ([('127.0.0.1', 81, b'one'), expected[1]], 2)]:
            with self.subTest(actual=actual, count=count), self.assertRaises(AssertionError):
                subject.assert_packets(expected, actual, count)

    def test_negative_requires_actual_eof_and_zero_origin_connections(self):
        with _socket_pair() as (writer, reader):
            writer.shutdown(socket.SHUT_WR)
            subject.assert_closed(reader)
        with _socket_pair() as (writer, reader):
            writer.sendall(b'forbidden')
            with self.assertRaises(AssertionError):
                subject.assert_closed(reader)
        with _socket_pair() as (_, reader):
            with self.assertRaises(socket.timeout):
                subject.assert_closed(reader, timeout=0.01)

    def test_native_negative_checks_socks_handshake_eof_and_no_origin_fallback(self):
        for status in [0, 1]:
            with self.subTest(status=status), _socket_pair() as (writer, reader):
                writer.sendall(b'\x05\x00\x05' + bytes([status])
                               + b'\x00\x01\x00\x00\x00\x00\x00\x00')
                writer.shutdown(socket.SHUT_WR)
                origin = SimpleNamespace(port=20001, count=Mock(side_effect=[0, 0]))
                with patch.object(subject, 'connect', return_value=reader):
                    subject.negative_tcp(20000, origin)
                origin.count.assert_called()
        with _socket_pair() as (writer, reader):
            writer.sendall(b'\x05\x00')
            writer.shutdown(socket.SHUT_WR)
            origin = SimpleNamespace(port=20001, count=Mock(side_effect=[0, 1]))
            with patch.object(subject, 'connect', return_value=reader), self.assertRaises(AssertionError):
                subject.negative_tcp(20000, origin)

    def test_native_negative_timeout_never_counts_as_rejection(self):
        with _socket_pair() as (writer, reader):
            writer.sendall(b'\x05\x00\x05\x00\x00\x01' + bytes(6))
            origin = SimpleNamespace(port=20001, count=Mock(return_value=0))
            with patch.object(subject, 'connect', return_value=reader), \
                    patch.object(subject, 'REJECT_TIMEOUT', 0.01), self.assertRaises(socket.timeout):
                subject.negative_tcp(20000, origin)

    def test_tcp_oracle_rejects_zero_or_duplicate_origin_connections(self):
        for delta in [0, 2]:
            origin = SimpleNamespace(count=Mock(side_effect=[3, 3 + delta]))
            with patch.object(subject.ss, 'tcp_exchange'), self.assertRaises(AssertionError):
                subject.tcp_case(20000, origin)
        origin = SimpleNamespace(count=Mock(side_effect=[3, 4]))
        with patch.object(subject.ss, 'tcp_exchange') as exchange:
            subject.tcp_case(20000, origin, large=True)
        exchange.assert_called_once_with(20000, origin, large=True)

    def test_go_retry_close_bound_is_explicit_and_still_requires_eof(self):
        with _socket_pair() as (writer, reader):
            writer.sendall(b'\x05\x00\x05\x00\x00\x01' + bytes(6))
            writer.shutdown(socket.SHUT_WR)
            origin = SimpleNamespace(port=20001, count=Mock(side_effect=[0, 0]))
            with patch.object(subject, 'connect', return_value=reader):
                result = subject.negative_tcp(20000, origin, timeout=6.0)
            self.assertTrue(result['peer_closed'])
            self.assertFalse(result['origin_reached'])
            self.assertGreaterEqual(result['seconds'], 0)

    def test_go_observations_and_rust_policy_do_not_inflate_common_passes(self):
        report = subject.Report()
        report.case('common', lambda: None)
        report.case('go-policy', lambda: {'direct_fallback': True}, category='observation')
        report.case('rust-policy', lambda: None, category='rust-policy')
        report.case('failed-policy', lambda: (_ for _ in ()).throw(AssertionError('failed')),
                    category='rust-policy')
        summary = report.summary(go_only=False)
        self.assertEqual(summary['strict_passed'], 1)
        self.assertEqual(summary['observations'], 1)
        self.assertEqual(summary['rust_policy_passed'], 1)
        self.assertEqual(summary['rust_policy_failed'], 1)
        self.assertEqual(summary['cases'][1]['status'], 'OBSERVATION')
        self.assertEqual(summary['cases'][1]['values'], {'direct_fallback': True})

    def test_native_matrix_registers_fourteen_distinct_groups_per_transport(self):
        labels = []
        collector = SimpleNamespace(case=lambda name, action, category='strict': labels.append((name, category)))
        certificates = SimpleNamespace(certificate=SimpleNamespace(read_text=lambda **_: 'synthetic-cert'),
                                       key=SimpleNamespace(read_text=lambda **_: 'synthetic-key'))
        with patch.object(subject, 'Certificates', return_value=nullcontext(certificates)), \
                patch.object(subject.ss, 'PayloadOrigin', return_value=nullcontext(object())), \
                patch.object(subject.http, 'RawOrigin', return_value=nullcontext(object())), \
                patch.object(subject, 'UdpOrigin', return_value=nullcontext(object())), \
                patch.object(subject, 'Candidate', return_value=nullcontext(object())), \
                patch.object(subject, 'GoLoopbackBridge', return_value=nullcontext(SimpleNamespace(port=28000))), \
                patch.object(subject, 'free_port', side_effect=itertools.count(25000)):
            subject.run_suite(collector, {'go': Path('/synthetic/go')}, Path('/synthetic/go'), 29000)
        self.assertEqual(len(labels), 28)
        self.assertEqual(len(set(name for name, _ in labels)), 28)
        self.assertEqual(sum('/tls/' in name for name, _ in labels), 14)
        self.assertEqual(sum('/wss/' in name for name, _ in labels), 14)
        self.assertEqual(sum(category == 'observation' for _, category in labels), 2)
        self.assertEqual(sum(category == 'strict' for _, category in labels), 26)

    def test_artifacts_require_new_directory_and_never_include_config_or_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'new'
            result = subject.prepare_artifact_directory(path)
            self.assertEqual(result, path.resolve())
            with self.assertRaises(FileExistsError):
                subject.prepare_artifact_directory(path)
            report = subject.Report()
            report.case('literal-contract', lambda: None)
            output = path / 'summary.json'
            subject.write_report(output, report.summary(go_only=True))
            data = json.loads(output.read_text())
            self.assertEqual(data['strict_passed'], 1)
            self.assertEqual(data['strict_failed'], 0)
            self.assertEqual(data['go_baseline'], 'ac017cdd')
            self.assertEqual(data['cases'][0]['status'], 'PASS')
            self.assertEqual(set(path.iterdir()), {output})


from contextlib import contextmanager


@contextmanager
def _socket_pair():
    left, right = socket.socketpair()
    try:
        left.settimeout(0.2)
        right.settimeout(0.2)
        yield left, right
    finally:
        left.close()
        right.close()


if __name__ == '__main__':
    unittest.main()
