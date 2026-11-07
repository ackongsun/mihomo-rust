#!/usr/bin/env python3
"""Local-only tests: python3 tools/test_go_loopback.py (no candidate build)."""
from __future__ import annotations

import errno
import socket
import struct
import threading
import unittest
from unittest.mock import patch

import go_loopback as bridge_module
from go_loopback import GoLoopbackBridge


def receive_all(stream):
    chunks = []
    while data := stream.recv(32768):
        chunks.append(data)
    return b"".join(chunks)


def receive_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise AssertionError("peer closed before expected bytes")
        data.extend(part)
    return bytes(data)


class GoLoopbackTests(unittest.TestCase):
    def setUp(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.listener.settimeout(3)
        self.addCleanup(self.listener.close)
        self.backend_port = self.listener.getsockname()[1]

    def connect(self, bridge):
        client = socket.create_connection(("127.0.0.1", bridge.port), timeout=3)
        self.addCleanup(client.close)
        backend, _ = self.listener.accept()
        backend.settimeout(3)
        self.addCleanup(backend.close)
        return client, backend

    def assert_closed(self, stream):
        try:
            self.assertEqual(stream.recv(1), b"")
        except ConnectionResetError:
            pass

    def test_bidirectional_bytes_backpressure_and_independent_half_close(self):
        request = bytes(range(256)) * 2049
        response = bytes(reversed(range(256))) * 1027
        with GoLoopbackBridge(self.backend_port) as bridge:
            client, backend = self.connect(bridge)
            errors = []

            def server():
                try:
                    self.assertEqual(receive_all(backend), request)
                    backend.sendall(response)
                    backend.shutdown(socket.SHUT_WR)
                except BaseException as error:
                    errors.append(error)

            worker = threading.Thread(target=server)
            worker.start()
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(receive_all(client), response)
            worker.join(3)
            self.assertFalse(worker.is_alive())
            if errors:
                raise errors[0]

    def test_concurrent_pairs_have_distinct_reserved_ports_and_no_cross_talk(self):
        with GoLoopbackBridge(self.backend_port) as bridge:
            pairs = [self.connect(bridge) for _ in range(8)]
            ports = {backend.getpeername()[1] for _, backend in pairs}
            self.assertEqual(len(ports), len(pairs))
            for index, (client, _) in enumerate(pairs):
                client.sendall(bytes([index]) * 257)
            for index, (client, backend) in enumerate(pairs):
                self.assertEqual(receive_exact(backend, 257), bytes([index]) * 257)
                backend.sendall(bytes([index + 32]))
                self.assertEqual(client.recv(1), bytes([index + 32]))

    def test_udp_reservation_and_context_exit_release(self):
        with GoLoopbackBridge(self.backend_port) as bridge:
            client, backend = self.connect(bridge)
            port = backend.getpeername()[1]
            for address in ("0.0.0.0", "127.0.0.1"):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    with self.assertRaises(OSError) as result:
                        probe.bind((address, port))
                    self.assertEqual(result.exception.errno, errno.EADDRINUSE)
            if socket.has_ipv6:
                try:
                    probe6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    probe6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    probe6.bind(("::1", 0))
                except OSError:
                    if "probe6" in locals():
                        probe6.close()
                else:
                    probe6.close()
                    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
                        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                        with self.assertRaises(OSError):
                            probe.bind(("::", port))
            owned_thread = bridge._thread
        self.assertFalse(owned_thread.is_alive())
        self.assert_closed(client)
        self.assert_closed(backend)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("0.0.0.0", port))

    def test_capacity_rejects_extra_peer_without_affecting_existing_pairs(self):
        with patch.object(bridge_module, "MAX_CONNECTIONS", 2):
            with GoLoopbackBridge(self.backend_port) as bridge:
                pairs = [self.connect(bridge) for _ in range(2)]
                with socket.create_connection(("127.0.0.1", bridge.port), timeout=3) as extra:
                    self.assert_closed(extra)
                for client, backend in pairs:
                    client.sendall(b"kept")
                    self.assertEqual(receive_exact(backend, 4), b"kept")

    def test_backend_reset_does_not_kill_bridge(self):
        with GoLoopbackBridge(self.backend_port) as bridge:
            client, backend = self.connect(bridge)
            backend.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            backend.close()
            self.assert_closed(client)
            client2, backend2 = self.connect(bridge)
            client2.sendall(b"next")
            self.assertEqual(receive_exact(backend2, 4), b"next")

    def test_client_reset_releases_pair_and_preserves_listener(self):
        with GoLoopbackBridge(self.backend_port) as bridge:
            client, backend = self.connect(bridge)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            client.close()
            self.assert_closed(backend)
            client2, backend2 = self.connect(bridge)
            backend2.sendall(b"alive")
            self.assertEqual(receive_exact(client2, 5), b"alive")

    def test_normal_pair_close_releases_reservation_before_context_exit(self):
        with GoLoopbackBridge(self.backend_port) as bridge:
            client, backend = self.connect(bridge)
            port = backend.getpeername()[1]
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(receive_all(backend), b"")
            backend.shutdown(socket.SHUT_WR)
            self.assertEqual(receive_all(client), b"")
            # A new accepted connection synchronizes with the next loop tick,
            # after the previous pair's second half-close has been processed.
            next_client, next_backend = self.connect(bridge)
            next_client.sendall(b"tick")
            self.assertEqual(receive_exact(next_backend, 4), b"tick")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind(("0.0.0.0", port))

    def test_closed_backend_is_rejected_and_exit_still_joins(self):
        self.listener.close()
        with GoLoopbackBridge(self.backend_port) as bridge:
            with socket.create_connection(("127.0.0.1", bridge.port), timeout=3) as client:
                self.assert_closed(client)

    def test_local_port_collision_reselection_is_bounded_without_connect_retry(self):
        with GoLoopbackBridge(self.backend_port) as bridge:
            with patch.object(bridge_module, "_reserve_udp", side_effect=OSError(errno.EADDRINUSE, "busy")) as reserve:
                with socket.create_connection(("127.0.0.1", bridge.port), timeout=3) as client:
                    self.assert_closed(client)
                self.assertEqual(reserve.call_count, 32)
            client, backend = self.connect(bridge)
            client.sendall(b"recovered")
            self.assertEqual(receive_exact(backend, 9), b"recovered")

    def test_local_collision_can_reselect_before_single_successful_connect(self):
        reserve_udp = bridge_module._reserve_udp
        attempts = 0

        def reserve(port):
            nonlocal attempts
            attempts += 1
            if attempts <= 2:
                raise OSError(errno.EADDRINUSE, "busy")
            return reserve_udp(port)

        with GoLoopbackBridge(self.backend_port) as bridge:
            with patch.object(bridge_module, "_reserve_udp", side_effect=reserve):
                client, backend = self.connect(bridge)
                client.sendall(b"once")
                self.assertEqual(receive_exact(backend, 4), b"once")
                self.assertEqual(attempts, 3)

    def test_ipv6_collision_releases_partial_ipv4_reservation(self):
        if not socket.has_ipv6:
            self.skipTest("IPv6 unavailable")
        try:
            occupied = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            self.addCleanup(occupied.close)
            occupied.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            occupied.bind(("::", 0))
        except OSError:
            self.skipTest("IPv6 unavailable")
        port = occupied.getsockname()[1]
        with self.assertRaises(OSError) as result:
            bridge_module._reserve_udp(port)
        self.assertEqual(result.exception.errno, errno.EADDRINUSE)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("0.0.0.0", port))

    def test_invalid_port_is_rejected_before_starting_thread(self):
        for port in (0, -1, 65536, True, "123"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                GoLoopbackBridge(port)


if __name__ == "__main__":
    unittest.main()
