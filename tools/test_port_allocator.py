#!/usr/bin/env python3
"""Run with python3 tools/test_port_allocator.py; only local sockets are used."""
from __future__ import annotations

import errno
import socket
import unittest
from unittest.mock import patch

import tcp_interop as tcp
from go_loopback import _reserve_udp


REAL_SOCKET = socket.socket


class PortAllocatorTests(unittest.TestCase):
    def first_candidate(self, port):
        class ForcedFirstCandidate(REAL_SOCKET):
            attempts = 0

            def bind(endpoint, address):
                if endpoint.family == socket.AF_INET and endpoint.type == socket.SOCK_STREAM and address[1] == 0:
                    ForcedFirstCandidate.attempts += 1
                    if ForcedFirstCandidate.attempts == 1:
                        address = (address[0], port)
                return super().bind(address)

        return patch.object(tcp.socket, "socket", ForcedFirstCandidate)

    def occupied_udp(self, family):
        # Select P while TCP is still held, proving that UDP ownership alone
        # makes this otherwise usable TCP candidate unsuitable for mixed Go.
        with REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM) as available:
            available.bind(("127.0.0.1", 0))
            port = available.getsockname()[1]
            occupied = REAL_SOCKET(family, socket.SOCK_DGRAM)
            try:
                if family == socket.AF_INET6:
                    occupied.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                occupied.bind(("0.0.0.0", port) if family == socket.AF_INET else ("::", port))
            except BaseException:
                occupied.close()
                raise
        self.addCleanup(occupied.close)
        return port

    def test_ipv4_udp_occupied_candidate_is_skipped(self):
        port = self.occupied_udp(socket.AF_INET)
        with self.first_candidate(port):
            selected = tcp.free_port()
        self.assertNotEqual(selected, port)

    @unittest.skipUnless(socket.has_ipv6, "IPv6 is unavailable")
    def test_ipv6_udp_occupied_candidate_is_skipped(self):
        try:
            port = self.occupied_udp(socket.AF_INET6)
        except OSError as error:
            if error.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL, errno.ENOPROTOOPT):
                self.skipTest("IPv6 wildcard binding is unavailable")
            raise
        with self.first_candidate(port):
            selected = tcp.free_port()
        self.assertNotEqual(selected, port)

    def test_tcp_remains_reserved_while_udp_families_are_checked(self):
        reservations = []

        def inspect(port):
            with REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM) as contender:
                with self.assertRaises(OSError) as error:
                    contender.bind(("127.0.0.1", port))
                self.assertEqual(error.exception.errno, errno.EADDRINUSE)
            held = _reserve_udp(port)
            reservations.extend(held)
            return held

        with patch.object(tcp, "_reserve_udp", side_effect=inspect) as probe:
            selected = tcp.free_port()
        self.assertEqual(probe.call_count, 1)
        self.assertTrue(1 <= selected <= 65535)
        self.assertTrue(reservations)
        self.assertTrue(all(reservation.fileno() == -1 for reservation in reservations))

    def test_udp_failures_stop_after_32_attempts_and_close_tcp(self):
        sockets = []

        class TrackingSocket(REAL_SOCKET):
            def __init__(endpoint, *args, **kwargs):
                super().__init__(*args, **kwargs)
                sockets.append(endpoint)

        with patch.object(tcp.socket, "socket", TrackingSocket), patch.object(
            tcp, "_reserve_udp", side_effect=OSError(errno.EADDRINUSE, "synthetic UDP conflict")
        ) as probe:
            with self.assertRaisesRegex(AssertionError, "after 32 attempts"):
                tcp.free_port()
        self.assertEqual(probe.call_count, 32)
        self.assertEqual(len(sockets), 32)
        self.assertTrue(all(endpoint.fileno() == -1 for endpoint in sockets))

    def test_success_releases_tcp_and_both_udp_families_before_return(self):
        selected = tcp.free_port()
        with REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM) as tcp_listener:
            tcp_listener.bind(("127.0.0.1", selected))
            reservations = _reserve_udp(selected)
            try:
                self.assertTrue(reservations)
                self.assertTrue(all(endpoint.getsockname()[1] == selected for endpoint in reservations))
            finally:
                for endpoint in reservations:
                    endpoint.close()


if __name__ == "__main__":
    unittest.main()
