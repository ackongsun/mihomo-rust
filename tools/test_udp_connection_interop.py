"""Contracts for UDP connection observation; no real proxy binary is used."""
import copy
import unittest
from unittest.mock import MagicMock

import udp_connection_interop as subject
from test_connection_interop import tracker


def udp_tracker():
    value = tracker()
    value["metadata"].update(network="udp", inboundName="DEFAULT-SOCKS", remoteDestination="")
    value["chains"] = ["DIRECT"]
    value["providerChains"] = [""]
    value["rule"], value["rulePayload"] = "Match", ""
    return value


class UdpObservationContracts(unittest.TestCase):
    def test_udp_rows_keep_uuid_time_and_string_port_validation(self):
        value = {"downloadTotal": 13, "uploadTotal": 12, "memory": 0, "connections": [udp_tracker()]}
        self.assertEqual(subject.validate_snapshot(value), value)
        for field, wrong in [("sourcePort", 12001), ("inboundPort", "001"), ("network", "quic")]:
            changed = copy.deepcopy(value)
            changed["connections"][0]["metadata"][field] = wrong
            with self.assertRaises(AssertionError):
                subject.validate_snapshot(changed)

    def test_mixed_tcp_udp_snapshot_does_not_relax_existing_tcp_fixture(self):
        tcp, udp = tracker(), udp_tracker()
        udp["id"] = "00112233-4455-4677-8899-aabbccddee00"
        value = {"downloadTotal": 26, "uploadTotal": 24, "memory": 0, "connections": [tcp, udp]}
        subject.validate_snapshot(value)
        with self.assertRaises(AssertionError):
            subject.tcp_connections.validate_snapshot(value)

    def test_udp_source_uses_datagram_port_and_first_destination(self):
        entry = udp_tracker()
        association = MagicMock()
        association.socket.getsockname.return_value = ("127.0.0.1", 12001)
        subject.require_metadata(entry, association, 12003, 12002)
        for change in [{"sourcePort": "12004"}, {"destinationPort": "12005"},
                       {"inboundPort": "12006"}, {"type": "HTTP"}, {"remoteDestination": "127.0.0.1"}]:
            changed = copy.deepcopy(entry)
            changed["metadata"].update(change)
            with self.assertRaises(AssertionError):
                subject.require_metadata(changed, association, 12003, 12002)

    def test_source_lookup_does_not_accept_a_different_network_or_duplicate_source(self):
        entry = udp_tracker()
        value = {"connections": [entry]}
        self.assertIs(subject.source_tracker(value, 12001), entry)
        with self.assertRaises(AssertionError):
            subject.source_tracker(value, 12002)
        with self.assertRaises(AssertionError):
            subject.source_tracker({"connections": [entry, entry]}, 12001)
        with self.assertRaises(AssertionError):
            subject.source_tracker({"connections": [tracker()]}, 12001)

    def test_configuration_keeps_proxy_auth_and_nested_udp_route_local(self):
        config = subject.configuration(12001, 12002, proxy_port=12003, target_port=12004, authenticated=True)
        self.assertEqual(config["external-controller"], "127.0.0.1:12001")
        self.assertEqual(config["mixed-port"], 12002)
        self.assertEqual(config["authentication"], [f"{subject.AUTH_USER}:{subject.AUTH_PASS}"])
        self.assertEqual(config["proxies"], [{"name": "udp-hop", "type": "socks5", "server": "127.0.0.1",
            "port": 12003, "udp": True, "username": subject.AUTH_USER, "password": subject.AUTH_PASS}])
        self.assertEqual(config["rules"], ["DST-PORT,12004,outer", "MATCH,REJECT"])
        self.assertFalse(config["dns"]["enable"])
        self.assertFalse(config["profile"]["store-selected"])

    def test_counter_checks_reject_wire_overhead_and_lost_udp_payload(self):
        entry = udp_tracker()
        subject.tcp_connections.require_counts(entry, 12, 13)
        for up, down in [(22, 13), (12, 23), (11, 13), (12, 12)]:
            with self.assertRaises(AssertionError):
                subject.tcp_connections.require_counts(entry, up, down)


if __name__ == "__main__":
    unittest.main()
