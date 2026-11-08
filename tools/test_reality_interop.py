"""Local Reality option fixture contracts; these do not prove Go interoperability."""
from contextlib import contextmanager
import itertools
import json
from pathlib import Path
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import reality_interop as subject


def proxy(config):
    return json.loads(next(line.removeprefix("proxies: ") for line in config.splitlines()
                           if line.startswith("proxies: ")))[0]


class OptionMatrixTests(unittest.TestCase):
    def test_every_option_uses_product_config_and_both_real_transport_checks(self):
        candidates, events, labels, checks = [], [], [], []
        active = []
        @contextmanager
        def candidate(name, binary, port, config):
            self.assertFalse(active)
            active.append(name)
            node = proxy(config)
            candidates.append((name, binary, port, node))
            events.append(("enter", name))
            try:
                yield
            finally:
                events.append(("exit", name))
                active.pop()
        @contextmanager
        def endpoint():
            self.assertEqual(len(active), 1)
            yield SimpleNamespace(port=42000)
        def case(label, action):
            labels.append(label)
            action()
        def tcp(port, origin):
            self.assertEqual(len(active), 1)
            checks.append(("tcp", port))
        def udp(port, origin, payload):
            self.assertEqual(len(active), 1)
            self.assertEqual(payload, bytes(index % 251 for index in range(8192)))
            checks.append(("xudp", port))
        binaries = {"go": Path("/synthetic/go"), "rust": Path("/synthetic/rust")}
        with patch.object(subject, "Candidate", side_effect=candidate), \
                patch.object(subject, "free_port", side_effect=itertools.count(20000)), \
                patch.object(subject.ss, "PayloadOrigin", side_effect=endpoint), \
                patch.object(subject.udp, "EchoEndpoint", side_effect=endpoint), \
                patch.object(subject, "tcp_option_case", side_effect=tcp), \
                patch.object(subject, "udp_case", side_effect=udp):
            subject.reality_option_matrix(SimpleNamespace(case=case), binaries,
                                          SimpleNamespace(port=18000), "synthetic-public", 18001)
        self.assertEqual(len(candidates), 32)
        self.assertEqual(len(checks), 64)
        self.assertEqual(len(set(labels)), 64)
        self.assertFalse(active)
        self.assertEqual(len(events), 64)
        for index, (name, binary, port, node) in enumerate(candidates):
            self.assertEqual(events[index * 2:index * 2 + 2], [("enter", name), ("exit", name)])
            self.assertEqual(checks[index * 2:index * 2 + 2], [("tcp", port), ("xudp", port)])
            self.assertEqual(binary, binaries[name])
            self.assertEqual(node["server"], "127.0.0.1")
            self.assertEqual(node["port"], 18000)
            self.assertEqual(node["flow"], "xtls-rprx-vision")
            self.assertTrue(node["tls"])
            self.assertTrue(node["udp"])
            self.assertNotIn("support-x25519mlkem768", node)
            self.assertEqual(node["reality-opts"]["public-key"], "synthetic-public")
            self.assertEqual(node["reality-opts"]["short-id"], subject.SHORT_ID)
        expected_alpn = {("h2,http/1.1",), (), ("",), ("x" * 4096,)}
        for name in binaries:
            rows = [node for current, _, _, node in candidates if current == name]
            for fingerprint, flag in itertools.product(["chrome120", "firefox120"], [False, True]):
                variants = [node for node in rows if node["client-fingerprint"] == fingerprint
                            and node["reality-opts"]["support-x25519mlkem768"] is flag]
                self.assertEqual({tuple(node["alpn"]) for node in variants}, expected_alpn)
                self.assertEqual(len(variants), 4)

    def test_lifecycle_failures_propagate_and_never_retry_candidate(self):
        error = AssertionError("synthetic shutdown failure")
        candidate = MagicMock()
        candidate.__exit__.side_effect = error
        checks = SimpleNamespace(case=lambda _, action: action())
        with patch.object(subject, "Candidate", return_value=candidate) as factory, \
                patch.object(subject.ss, "PayloadOrigin"), patch.object(subject.udp, "EchoEndpoint"), \
                patch.object(subject, "tcp_option_case"), patch.object(subject, "udp_case"):
            with self.assertRaises(AssertionError) as result:
                subject.reality_option_matrix(checks, {"rust": Path("/synthetic/rust")},
                                              SimpleNamespace(port=18000), "public", 18001)
        self.assertIs(result.exception, error)
        factory.assert_called_once()


class EndpointContractTests(unittest.TestCase):
    def test_tcp_uses_exact_content_exchange_and_one_origin_connection(self):
        origin = SimpleNamespace(count=Mock(side_effect=[2, 3]))
        with patch.object(subject.ss, "tcp_exchange") as exchange:
            subject.tcp_option_case(18000, origin)
        exchange.assert_called_once_with(18000, origin)
        for final_count in [2, 4]:
            with self.subTest(final_count=final_count), patch.object(subject.ss, "tcp_exchange"):
                origin.count.side_effect = [2, final_count]
                with self.assertRaises(AssertionError):
                    subject.tcp_option_case(18000, origin)

    def udp(self, *, response=None, count=1, peer=("127.0.0.1", 42000)):
        payload = b"synthetic-xudp\x00\xff"
        endpoint = SimpleNamespace(port=18001, count=Mock(side_effect=[0, count]), peer=Mock(return_value=peer))
        association = MagicMock()
        association.receive.return_value = response if response is not None else ("127.0.0.1", 18001, payload)
        context = MagicMock()
        context.__enter__.return_value = association
        with patch.object(subject.udp, "Association", return_value=context):
            subject.udp_case(18000, endpoint, payload)
        association.send.assert_called_once_with(subject.udp.datagram("127.0.0.1", 18001, payload))
        association.receive.assert_called_once_with()
        context.__exit__.assert_called_once()

    def test_xudp_keeps_exact_source_content_count_and_one_attempt(self):
        self.udp()
        for changes in [{"response": ("127.0.0.2", 18001, b"synthetic-xudp\x00\xff")},
                        {"response": ("127.0.0.1", 18002, b"synthetic-xudp\x00\xff")},
                        {"response": ("127.0.0.1", 18001, b"changed")},
                        {"count": 0}, {"count": 2}, {"peer": ("192.0.2.1", 42000)},
                        {"peer": ("127.0.0.1", 0)}]:
            with self.subTest(changes=changes):
                with self.assertRaises(AssertionError):
                    self.udp(**changes)


class ReceiveFailureDiagnosticTests(unittest.TestCase):
    def failure(self, *, delta=0, broken=None):
        original = socket.timeout("original UDP receive failure")
        endpoint = SimpleNamespace(port=18001, count=Mock(side_effect=[7, 7 + delta]),
                                   peer=Mock(return_value=("127.0.0.1", 42000)))
        association = SimpleNamespace(send=Mock(), receive=Mock(side_effect=original),
                                      socket=Mock(), endpoint=("127.0.0.1", 18004), control=Mock())
        association.socket.getsockname.return_value = ("127.0.0.1", 18003)
        association.control.getsockname.return_value = ("127.0.0.1", 18005)
        association.control.getpeername.return_value = ("127.0.0.1", 18000)
        context, active, records = MagicMock(), [False], []
        def enter():
            active[0] = True
            return association
        def leave(*args):
            active[0] = False
            return False
        context.__enter__.side_effect = enter
        context.__exit__.side_effect = leave
        def emit(kind, **fields):
            self.assertTrue(active[0], "capture endpoints before association closes")
            self.assertEqual(kind, "DIAGNOSTIC")
            records.append(fields)
            if broken == "emit":
                raise ValueError("diagnostic output failed")
        if broken == "metadata":
            endpoint.count.side_effect = [7, OSError("diagnostic count failed")]
        with patch.object(subject.udp, "Association", return_value=context), \
                patch.object(subject.time, "monotonic", side_effect=[10.0, 10.75]), \
                patch.object(subject, "emit", side_effect=emit) as emitted:
            with self.assertRaises(socket.timeout) as result:
                subject.udp_case(18000, endpoint, b"synthetic")
        self.assertIs(result.exception, original)
        self.assertFalse(active[0])
        association.send.assert_called_once()
        association.receive.assert_called_once_with()
        context.__exit__.assert_called_once()
        self.assertEqual(endpoint.count.call_count, 2)
        if broken != "metadata":
            emitted.assert_called_once()
        return endpoint, records

    def test_no_packet_diagnostic_does_not_read_absent_origin_peer(self):
        endpoint, records = self.failure()
        endpoint.peer.assert_not_called()
        self.assertEqual(records, [{"case": "reality-xudp-receive-failure", "metadata_only": True,
                                    "frontend_port": 18000, "target": ("127.0.0.1", 18001),
                                    "origin_received_delta": 0, "origin_last_peer": None,
                                    "client_udp": ("127.0.0.1", 18003), "relay_bnd": ("127.0.0.1", 18004),
                                    "control_local": ("127.0.0.1", 18005), "control_peer": ("127.0.0.1", 18000),
                                    "elapsed_since_send_seconds": 0.75}])

    def test_received_packet_diagnostic_reports_peer_without_claiming_content_verified(self):
        endpoint, records = self.failure(delta=1)
        endpoint.peer.assert_called_once_with()
        self.assertEqual(records[0]["origin_received_delta"], 1)
        self.assertEqual(records[0]["origin_last_peer"], ("127.0.0.1", 42000))
        self.assertTrue(records[0]["metadata_only"])
        self.assertNotIn("payload_verified", records[0])
        self.assertNotIn("go_guard_triggered", records[0])

    def test_diagnostic_collection_and_output_errors_preserve_same_original_failure(self):
        for broken in ["metadata", "emit"]:
            with self.subTest(broken=broken):
                self.failure(broken=broken)


if __name__ == "__main__":
    unittest.main()
