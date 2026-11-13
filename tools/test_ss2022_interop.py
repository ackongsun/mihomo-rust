"""Synthetic SS2022 fixture contracts; native acceptance runs separately."""
import base64
from contextlib import contextmanager, nullcontext
import itertools
import json
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import ss2022_interop as subject


def section(config, name):
    return json.loads(next(line.split(': ', 1)[1] for line in config.splitlines()
                           if line.startswith(name + ': ')))


@contextmanager
def socket_pair():
    first, second = socket.socketpair()
    with first, second:
        yield first, second


class ConfigurationTests(unittest.TestCase):
    def test_generated_psks_use_standard_base64_and_exact_method_length(self):
        for method, length in subject.METHODS.items():
            password = subject.new_password(method)
            self.assertEqual(len(base64.b64decode(password, validate=True)), length)
            subject.validate_password(method, password)
            for invalid in ['', 'not base64', password + ':',
                            base64.b64encode(bytes(length - 1)).decode(),
                            base64.b64encode(bytes(length + 1)).decode()]:
                with self.subTest(method=method, invalid=invalid), self.assertRaises(ValueError):
                    subject.validate_password(method, invalid)

    def test_aes_identity_chain_has_bounded_exact_length_keys(self):
        for method in list(subject.METHODS)[:2]:
            key = subject.new_password(method)
            for count in [2, 8]:
                subject.validate_password(method, ':'.join([key] * count))
            for password in [':'.join([key] * 9), ':' + key, key + ':']:
                with self.assertRaises(ValueError):
                    subject.validate_password(method, password)
        key = subject.new_password(subject.CHACHA)
        with self.assertRaises(ValueError):
            subject.validate_password(subject.CHACHA, key + ':' + key)

    def test_backend_is_actual_native_single_user_go_listener(self):
        method = next(iter(subject.METHODS))
        key = subject.new_password(method)
        listener, = section(subject.backend_configuration(20001, 20002, method, key, 20003), 'listeners')
        self.assertEqual(listener['type'], 'shadowsocks')
        self.assertEqual(listener['listen'], '127.0.0.1')
        self.assertEqual(listener['cipher'], method)
        self.assertEqual(listener['password'], key)
        self.assertTrue(listener['udp'])
        self.assertNotIn('users', listener)
        with self.assertRaises(ValueError):
            subject.backend_configuration(20001, 20002, method, key + ':' + key, 20003)

    def test_frontend_recovery_routes_are_explicit_and_keys_never_transformed(self):
        method = next(iter(subject.METHODS))
        key = subject.new_password(method)
        config = subject.frontend_configuration(20001, 20002, method, key, 20003,
                                                udp_enabled=False, recovery=True)
        node, = section(config, 'proxies')
        self.assertEqual(node['password'], key)
        self.assertFalse(node['udp'])
        self.assertEqual(section(config, 'rules'), ['DOMAIN,localhost,DIRECT', 'MATCH,choice'])


class OracleTests(unittest.TestCase):
    def test_owned_udp_buffers_are_bounded_and_setup_failure_closes_association(self):
        endpoint = Mock()
        endpoint.getsockopt.return_value = 131072
        subject.configure_udp_socket(endpoint)
        endpoint.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
        endpoint.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
        association = subject.Association(20001)
        association.socket = endpoint
        with patch.object(subject.udp.Association, '__enter__', return_value=association), \
                patch.object(subject, 'configure_udp_socket', side_effect=OSError('synthetic')), \
                patch.object(association, '__exit__') as close, self.assertRaises(OSError):
            association.__enter__()
        close.assert_called_once()

    def test_client_send_failure_names_operation_errno_size_and_buffer_without_payload(self):
        association = subject.Association(20001)
        association.endpoint = ('127.0.0.1', 20002)
        association.socket = Mock()
        association.socket.getsockopt.return_value = 9216
        association.socket.sendto.side_effect = OSError(40, 'Message too long')
        with self.assertRaisesRegex(AssertionError, 'client sendto failed.*errno=40.*bytes=10.*sndbuf=9216'):
            association.send(b'secret-key')

    def test_udp_oracle_requires_one_exact_reply_and_one_origin_packet(self):
        origin = SimpleNamespace(host='127.0.0.1', port=20000,
                                 count=Mock(side_effect=[5, 6]))
        association = SimpleNamespace(send=Mock(), receive=Mock(side_effect=[('127.0.0.1', 20000, b''), None]))
        with patch.object(subject, 'Association', return_value=nullcontext(association)):
            subject.udp_case(20001, origin, b'')
        for reply, delta in [(('127.0.0.2', 20000, b'x'), 1),
                             (('127.0.0.1', 20001, b'x'), 1),
                             (('127.0.0.1', 20000, b'wrong'), 1),
                             (('127.0.0.1', 20000, b'x'), 0),
                             (('127.0.0.1', 20000, b'x'), 2)]:
            origin.count = Mock(side_effect=[5, 5 + delta])
            association.receive = Mock(side_effect=[reply, None])
            with patch.object(subject, 'Association', return_value=nullcontext(association)), self.assertRaises(AssertionError):
                subject.udp_case(20001, origin, b'x')

    def test_negative_timeout_is_failure_and_actual_eof_is_required(self):
        with socket_pair() as (writer, reader):
            writer.shutdown(socket.SHUT_WR)
            subject.assert_closed(reader, timeout=0.01)
        with socket_pair() as (_, reader):
            with self.assertRaises(socket.timeout):
                subject.assert_closed(reader, timeout=0.01)
        with socket_pair() as (writer, reader):
            writer.sendall(b'unexpected')
            with self.assertRaises(AssertionError):
                subject.assert_closed(reader, timeout=0.01)

    def test_tcp_origin_count_catches_zero_or_duplicate_connections(self):
        for delta in [0, 2]:
            origin = SimpleNamespace(count=Mock(side_effect=[3, 3 + delta]))
            with patch.object(subject.ss, 'tcp_exchange'), self.assertRaises(AssertionError):
                subject.tcp_case(20000, origin)

    def test_negative_tcp_reads_real_socks_reply_and_requires_zero_origin_connections(self):
        for count in [0, 1]:
            with socket_pair() as (writer, reader):
                writer.sendall(b'\x05\x00\x05\x00\x00\x01' + bytes(6))
                writer.shutdown(socket.SHUT_WR)
                origin = SimpleNamespace(port=20001, count=Mock(side_effect=[0, count]))
                with patch.object(subject, 'connect', return_value=reader):
                    if count:
                        with self.assertRaises(AssertionError):
                            subject.negative_tcp(20000, origin, timeout=0.1)
                    else:
                        self.assertTrue(subject.negative_tcp(20000, origin, timeout=0.1)['peer_closed'])

    def test_negative_tcp_real_timeout_never_counts_as_rejection(self):
        with socket_pair() as (writer, reader):
            writer.sendall(b'\x05\x00\x05\x00\x00\x01' + bytes(6))
            origin = SimpleNamespace(port=20001, count=Mock(return_value=0))
            with patch.object(subject, 'connect', return_value=reader), self.assertRaises(socket.timeout):
                subject.negative_tcp(20000, origin, timeout=0.01)

    def test_fragment_wrapper_bounds_ciphertext_reads_and_writes(self):
        endpoint = Mock()
        endpoint.recv_into.return_value = 7
        wrapper = subject.FragmentedSocket(endpoint)
        self.assertEqual(wrapper.recv_into(memoryview(bytearray(300))), 7)
        self.assertEqual(len(endpoint.recv_into.call_args.args[0]), 7)
        endpoint.send.return_value = 7
        self.assertEqual(wrapper.send(b'x' * 300), 7)
        self.assertEqual(len(endpoint.send.call_args.args[0]), 7)
        wrapper.shutdown(socket.SHUT_WR)
        endpoint.shutdown.assert_called_once_with(socket.SHUT_WR)

    def test_udp_bounds_account_for_larger_server_response_and_chacha_nonce(self):
        for method in subject.METHODS:
            nonce = 24 if method == subject.CHACHA else 0
            self.assertEqual(subject.udp_payload_limits(method), (65507 - 58 - nonce, 65507 - 50 - nonce))
        self.assertEqual(subject.udp_payload_limits(next(iter(subject.METHODS)), 7),
                         (65507 - 50 - 7 * 16, 65507 - 50 - 7 * 16))

    def test_fragment_bridge_actual_socket_bytes_half_close_and_owned_thread_cleanup(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(1)
            errors = []
            def serve():
                try:
                    endpoint, _ = listener.accept()
                    with endpoint:
                        endpoint.settimeout(1)
                        self.assertEqual(subject.exact(endpoint, 5), b'hello')
                        self.assertEqual(endpoint.recv(1), b'')
                        endpoint.sendall(bytes(range(128)))
                except BaseException as error:
                    errors.append(error)
            worker = threading.Thread(target=serve, name='ss2022-fragment-test')
            worker.start()
            bridge = subject.FragmentedBridge(listener.getsockname()[1])
            try:
                with bridge, subject.connect(bridge.port) as client:
                    client.sendall(b'hello')
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(subject.exact(client, 128), bytes(range(128)))
                    self.assertEqual(client.recv(1), b'')
            finally:
                worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertFalse(bridge._thread.is_alive())
            self.assertEqual(errors, [])

    def test_native_matrix_uses_tcp_bridge_but_actual_udp_listener_port(self):
        labels = []
        collector = SimpleNamespace(case=lambda name, action, category='strict': labels.append((name, category)))
        fixture = SimpleNamespace(port=28001)
        with patch.object(subject.ss, 'PayloadOrigin', return_value=nullcontext(fixture)), \
                patch.object(subject.http, 'RawOrigin', return_value=nullcontext(fixture)), \
                patch.object(subject, 'UdpOrigin', return_value=nullcontext(fixture)), \
                patch.object(subject, 'Candidate', return_value=nullcontext(fixture)), \
                patch.object(subject, 'GoLoopbackBridge', return_value=nullcontext(fixture)), \
                patch.object(subject, 'FragmentedBridge', return_value=nullcontext(fixture)), \
                patch.object(subject, 'free_port', side_effect=itertools.count(25000)):
            subject.run_suite(collector, {'go': Path('/synthetic/go')}, Path('/synthetic/go'), 29000)
        self.assertEqual(len(labels), 36)
        self.assertEqual(len({name for name, _ in labels}), 36)
        self.assertEqual(sum(category == 'observation' for _, category in labels), 9)
        for method in subject.METHODS:
            self.assertEqual(sum(method in name for name, _ in labels), 12)

    def test_policy_probe_reports_actual_delivery_without_assuming_go_fallback(self):
        origin = SimpleNamespace(host='127.0.0.1', port=20000,
                                 count=Mock(side_effect=[3, 4, 4]))
        association = SimpleNamespace(send=Mock(), receive=Mock(side_effect=[('127.0.0.1', 20000, b'ss2022-policy-first'), None]))
        with patch.object(subject, 'Association', return_value=nullcontext(association)):
            result = subject.policy_probe(20001, origin)
        self.assertTrue(result['first_delivered'])
        self.assertTrue(result['origin_reached_first'])
        self.assertFalse(result['direct_recovery_delivered'])

    def test_artifacts_are_new_and_scope_never_claims_native_eih(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'new'
            self.assertEqual(subject.prepare_artifact_directory(path), path.resolve())
            with self.assertRaises(FileExistsError):
                subject.prepare_artifact_directory(path)
            report = subject.Report()
            report.case('literal-contract', lambda: None)
            report.case('go-policy', lambda: {'first_delivered': False}, category='observation')
            subject.write_report(path / 'summary.json', report.summary(go_only=True))
            summary = json.loads((path / 'summary.json').read_text())
            self.assertEqual(summary['strict_passed'], 1)
            self.assertEqual(summary['observations'], 1)
            self.assertEqual(summary['go_baseline'], 'ac017cdd')
            self.assertFalse(summary['native_eih_tested'])
            self.assertFalse(summary['rust_inbound_tested'])
            self.assertNotIn('password', json.dumps(summary))

    def test_library_fixture_config_is_private_and_captures_only_endpoint_metadata(self):
        method = next(iter(subject.METHODS))
        keys = [subject.new_password(method) for _ in range(8)]
        with tempfile.TemporaryDirectory() as directory:
            config = subject.write_fixture_configuration(Path(directory), method, keys)
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            saved = json.loads(config.read_text())
            self.assertEqual(saved['keys'], keys)
            self.assertEqual(saved['method'], method)
            self.assertEqual(saved['ready'], str(Path(directory) / 'ready.json'))
            self.assertNotIn(':'.join(keys), str(config))

    def test_library_fixture_owns_readiness_process_and_private_config_cleanup(self):
        process = Mock()
        process.poll.return_value = None
        process.wait.return_value = 0
        method = next(iter(subject.METHODS))
        def launch(command, **options):
            config = Path(command[-1])
            data = json.loads(config.read_text())
            Path(data['ready']).write_text(json.dumps({'port': 28001, 'key_count': 1}))
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            self.assertEqual(command[1], '--config')
            self.assertEqual(options['stdout'], subject.subprocess.DEVNULL)
            self.assertEqual(options['stderr'], subject.subprocess.DEVNULL)
            return process
        with patch.object(subject.subprocess, 'Popen', side_effect=launch):
            with subject.LibraryFixture(Path('/synthetic/fixture'), method, [subject.new_password(method)]) as fixture:
                self.assertEqual(fixture.port, 28001)
                directory = Path(fixture.directory.name)
                self.assertTrue(directory.exists())
        self.assertFalse(directory.exists())
        process.send_signal.assert_called_once_with(subject.signal.SIGTERM)
        process.wait.assert_called_once_with(timeout=4)

    def test_native_large_datagram_probe_reports_truncation_without_counting_strict_pass(self):
        origin = SimpleNamespace(host='127.0.0.1', port=20000, count=Mock(side_effect=[3, 4]))
        association = SimpleNamespace(send=Mock(), receive=Mock(side_effect=[('127.0.0.1', 20000, b'x' * 16374), None]))
        with patch.object(subject, 'Association', return_value=nullcontext(association)):
            result = subject.large_datagram_observation(20001, origin, 32768)
        self.assertEqual(result['sent_bytes'], 32768)
        self.assertEqual(result['received_bytes'], 16374)
        self.assertEqual(result['origin_packets'], 1)
        self.assertFalse(result['whole_datagram_delivered'])

    def test_library_matrix_separately_registers_scalar_and_one_seven_identity_hops(self):
        labels = []
        collector = SimpleNamespace(case=lambda name, action, category='strict': labels.append((name, category)))
        fixture = SimpleNamespace(port=28001)
        with patch.object(subject.ss, 'PayloadOrigin', return_value=nullcontext(fixture)), \
                patch.object(subject, 'UdpOrigin', return_value=nullcontext(fixture)):
            subject.run_library_suite(collector, {'go': Path('/synthetic/go')}, Path('/synthetic/fixture'), 29000)
        self.assertEqual(len(labels), 35)
        self.assertEqual(len({name for name, _ in labels}), 35)
        self.assertEqual(sum('/eih-1/' in name for name, _ in labels), 10)
        self.assertEqual(sum('/eih-7/' in name for name, _ in labels), 10)
        self.assertEqual(sum(category == 'observation' for _, category in labels), 7)


if __name__ == '__main__':
    unittest.main()
