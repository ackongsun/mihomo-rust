#!/usr/bin/env python3
"""Deterministic standard-library tests of the loopback SOCKS UDP client fixture.

Run with python3 tools/test_udp_client.py. No candidate binary, build, production
configuration or external endpoint is used.
"""
from __future__ import annotations

import socket
import unittest
from unittest.mock import patch

import udp_interop as udp


class UdpClientSourceTests(unittest.TestCase):
    def setUp(self):
        self.client = udp.udp_socket()
        self.relay = udp.udp_socket()
        self.foreign = udp.udp_socket()
        for endpoint in (self.client, self.relay, self.foreign):
            self.addCleanup(endpoint.close)
        self.association = udp.Association(0)
        self.association.socket = self.client
        self.association.endpoint = self.relay.getsockname()
        self.destination = self.client.getsockname()
        self.payload = b"current-association-payload"
        self.frame = udp.datagram("127.0.0.1", 12345, self.payload)

    def send(self, endpoint, frame=None):
        endpoint.sendto(self.frame if frame is None else frame, self.destination)

    def test_foreign_frame_is_not_parsed_or_delivered_before_valid_bnd_reply(self):
        self.send(self.foreign, b"not-a-socks-frame")
        self.send(self.relay)
        self.assertEqual(self.association.receive(), ("127.0.0.1", 12345, self.payload))
        self.assertEqual(self.association.unexpected_relay_packets, 1)
        self.assertEqual(self.association.last_unexpected_relay, self.foreign.getsockname())

    def test_foreign_only_remains_timeout_and_later_valid_reply_recovers(self):
        original_timeout = self.client.gettimeout()
        self.send(self.foreign)
        with patch.object(udp, "UDP_TIMEOUT", 0.05):
            with self.assertRaisesRegex(socket.timeout, "ignored_packets=1"):
                self.association.receive()
        self.assertEqual(self.client.gettimeout(), original_timeout)
        self.assertEqual(self.association.unexpected_relay_packets, 1)
        self.send(self.relay)
        self.assertEqual(self.association.receive()[2], self.payload)

    def test_silent_receive_never_delivers_foreign_reply(self):
        self.send(self.foreign)
        with patch.object(udp, "SILENCE_TIMEOUT", 0.05):
            self.assertIsNone(self.association.receive(silence=True))
        self.assertEqual(self.association.unexpected_relay_packets, 1)

    def test_sixteen_foreign_packets_exhaust_budget_without_delivering_next_packet(self):
        self.assertEqual(udp.RELAY_SOURCE_DROP_BUDGET, 16)
        for _ in range(16):
            self.send(self.foreign)
        self.send(self.relay)
        with self.assertRaisesRegex(socket.timeout, "source-drop budget exhausted.*ignored_packets=16"):
            self.association.receive()
        self.assertEqual(self.association.unexpected_relay_packets, 16)
        self.assertEqual(self.association.receive()[2], self.payload)

    def test_foreign_packets_do_not_renew_the_original_total_deadline(self):
        class TimedForeignSocket:
            def __init__(inner):
                inner.now, inner.receives, inner.timeout = 0.0, 0, 7.0
                inner.timeouts = []

            def gettimeout(inner):
                return inner.timeout

            def settimeout(inner, value):
                inner.timeout = value
                inner.timeouts.append(value)

            def getsockname(inner):
                return ("127.0.0.1", 12340)

            def recvfrom(inner, _capacity):
                inner.receives += 1
                inner.now += 0.4
                return b"unrelated-datagram", ("127.0.0.1", 12341)

        source = TimedForeignSocket()
        with patch.object(udp, "UDP_TIMEOUT", 1.0), patch.object(udp.time, "monotonic", lambda: source.now):
            with self.assertRaisesRegex(socket.timeout, "ignored_packets=3"):
                self.association.receive(source)
        self.assertEqual(source.receives, 3)
        self.assertEqual(self.association.unexpected_relay_packets, 3)
        self.assertEqual(source.gettimeout(), 7.0)
        self.assertEqual(len(source.timeouts), 4)
        self.assertAlmostEqual(source.timeouts[0], 1.0)
        self.assertAlmostEqual(source.timeouts[1], 0.6)
        self.assertAlmostEqual(source.timeouts[2], 0.2)

    def test_source_flood_cannot_masquerade_as_confirmed_silence(self):
        for _ in range(udp.RELAY_SOURCE_DROP_BUDGET):
            self.send(self.foreign)
        self.send(self.relay)
        with self.assertRaisesRegex(AssertionError, "before silence could be established"):
            self.association.receive(silence=True)
        self.assertEqual(self.association.receive()[2], self.payload)

    def test_current_relay_malformed_frame_remains_error_and_restores_timeout(self):
        original_timeout = self.client.gettimeout()
        self.send(self.relay, b"invalid-current-relay-frame")
        with self.assertRaises(AssertionError):
            self.association.receive()
        self.assertEqual(self.association.unexpected_relay_packets, 0)
        self.assertEqual(self.client.gettimeout(), original_timeout)


if __name__ == "__main__":
    unittest.main()
