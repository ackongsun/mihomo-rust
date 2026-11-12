"""Contracts for synthetic TCP connection observation and close acceptance."""
import copy
import unittest
from unittest.mock import MagicMock, patch

import connection_interop as subject


def tracker():
    metadata = {name: "" for name in subject.METADATA_FIELDS}
    metadata.update(network="tcp", type="Socks5", sourceIP="127.0.0.1", destinationIP="127.0.0.1",
                    sourceGeoIP=None, destinationGeoIP=None, sourcePort="12001", destinationPort="12002",
                    inboundIP="127.0.0.1", inboundPort="12003", dnsMode="normal", uid=0, dscp=0)
    return {"id": "00112233-4455-4677-8899-aabbccddeeff", "metadata": metadata,
            "upload": 12, "download": 13, "start": "2026-11-13T08:00:00.123456789+08:00",
            "chains": ["DIRECT", "inner", "outer"], "providerChains": ["", "", ""],
            "rule": "DstPort", "rulePayload": "12002"}


class SnapshotContracts(unittest.TestCase):
    def test_empty_snapshot_preserves_null_and_all_public_totals(self):
        value = {"downloadTotal": 0, "uploadTotal": 0, "connections": None, "memory": 0}
        self.assertEqual(subject.validate_snapshot(value), value)
        for changed in [dict(value, connections=[]), dict(value, uploadTotal=True),
                        dict(value, downloadTotal=-1), dict(value, memory="0"),
                        {key: item for key, item in value.items() if key != "memory"},
                        dict(value, unexpected="must-not-ignore")]:
            with self.subTest(changed=changed), self.assertRaises(AssertionError):
                subject.validate_snapshot(changed)

    def test_live_snapshot_validates_tracker_instead_of_only_collection_length(self):
        value = {"downloadTotal": 13, "uploadTotal": 12, "connections": [tracker()], "memory": 0}
        self.assertEqual(subject.validate_snapshot(value), value)
        changed = copy.deepcopy(value)
        changed["connections"][0]["metadata"]["sourcePort"] = 12001
        with self.assertRaises(AssertionError):
            subject.validate_snapshot(changed)


class TrackerContracts(unittest.TestCase):
    def test_full_go_metadata_uuid_v4_and_offset_rfc3339_are_accepted(self):
        entry = tracker()
        self.assertEqual(subject.validate_tracker(entry), entry)
        entry["start"] = "2026-11-13T00:00:00Z"
        subject.validate_tracker(entry)

    def test_tracker_rejects_missing_fields_wrong_uuid_time_and_scalar_types(self):
        entry = tracker()
        for changed in [dict(entry, id="not-a-uuid"),
                        dict(entry, id="00112233-4455-1677-8899-aabbccddeeff"),
                        dict(entry, start="2026-11-13T08:00:00"),
                        dict(entry, start="2026-11-13T08:00:00+99:99"),
                        dict(entry, upload=True), dict(entry, download=-1),
                        dict(entry, chains=["DIRECT"], providerChains=[]),
                        {key: value for key, value in entry.items() if key != "rulePayload"}]:
            with self.subTest(changed=changed), self.assertRaises(AssertionError):
                subject.validate_tracker(changed)

    def test_metadata_requires_string_ports_and_real_typed_fields(self):
        entry = tracker()
        for change in [{"sourcePort": 12001}, {"destinationPort": "65536"},
                       {"inboundPort": "012003"}, {"uid": True}, {"dscp": -1},
                       {"sourceGeoIP": "CN"}, {"destinationGeoIP": [1]},
                       {"host": None}, {"network": "udp"}]:
            changed = dict(entry, metadata=dict(entry["metadata"], **change))
            with self.subTest(change=change), self.assertRaises(AssertionError):
                subject.validate_tracker(changed)

    def test_exact_payload_counts_do_not_accept_handshake_or_missing_tail_bytes(self):
        entry = tracker()
        subject.require_counts(entry, 12, 13)
        for upload, download in [(11, 13), (12, 12), (20, 13)]:
            with self.assertRaises(AssertionError):
                subject.require_counts(entry, upload, download)

    def test_builtin_hosts_metadata_cannot_be_reported_as_normal_dns(self):
        entry = tracker()
        entry["metadata"].update(host="localhost", dnsMode="hosts", remoteDestination="127.0.0.1")
        stream = MagicMock()
        stream.getsockname.return_value = ("127.0.0.1", 12001)
        subject.require_metadata(entry, stream, 12003, "socks5", 12002, host="localhost")
        entry["metadata"]["dnsMode"] = "normal"
        with self.assertRaises(AssertionError):
            subject.require_metadata(entry, stream, 12003, "socks5", 12002, host="localhost")


class FixtureContracts(unittest.TestCase):
    def test_configuration_contains_only_local_endpoints_and_fixed_nested_route(self):
        config = subject.configuration(12001, 12002, target_port=12003, nested=True)
        self.assertEqual(config["external-controller"], "127.0.0.1:12001")
        self.assertEqual(config["mixed-port"], 12002)
        self.assertFalse(config["dns"]["enable"])
        self.assertFalse(config["geo-auto-update"])
        self.assertEqual(config["rules"], ["DST-PORT,12003,outer", "MATCH,REJECT"])
        self.assertEqual(config["proxy-groups"], [
            {"name": "inner", "type": "select", "proxies": ["DIRECT", "REJECT"]},
            {"name": "outer", "type": "select", "proxies": ["inner", "REJECT"]}])
        self.assertNotIn("proxies", config)

    def test_local_origin_echoes_and_preserves_a_half_closed_tail(self):
        with subject.StreamingOrigin() as origin:
            with subject.connect(origin.port) as stream:
                stream.sendall(b"synthetic-payload")
                self.assertEqual(subject.exact(stream, 17), b"synthetic-payload")
                stream.shutdown(subject.socket.SHUT_WR)
                self.assertEqual(subject.remaining(stream), subject.TAIL)
        self.assertFalse(origin.thread.is_alive())
        self.assertEqual(origin.listener.fileno(), -1)

    def test_api_startup_waits_for_its_own_socket_without_functional_requests(self):
        now = [0.0]
        owner = MagicMock()
        owner.__enter__.return_value.process.poll.return_value = None
        with patch.object(subject, "Candidate", return_value=owner) as constructor, \
                patch.object(subject, "free_port", side_effect=[12001, 12002]), \
                patch.object(subject.time, "monotonic", side_effect=lambda: now[0]), \
                patch.object(subject.time, "sleep", side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)), \
                patch.object(subject.socket, "create_connection", side_effect=[ConnectionRefusedError(), MagicMock()]) as probe, \
                patch.object(subject, "request") as functional:
            with subject.candidate("go", "/unused") as endpoints:
                self.assertEqual(endpoints, (12001, 12002))
                self.assertGreater(now[0], 0)
            self.assertEqual(probe.call_count, 2)
            self.assertTrue(all(call.args[0] == ("127.0.0.1", 12001) for call in probe.call_args_list))
            self.assertTrue(constructor.call_args.kwargs["go_ready"])
            functional.assert_not_called()
            owner.__exit__.assert_called_once()

    def test_api_startup_uses_the_original_total_deadline_and_cleans_the_candidate(self):
        now = [0.0]
        owner = MagicMock()

        def proxy_started():
            now[0] = 14.98
            result = MagicMock()
            result.process.poll.return_value = None
            return result

        owner.__enter__.side_effect = proxy_started
        with patch.object(subject, "Candidate", return_value=owner), \
                patch.object(subject, "free_port", side_effect=[12001, 12002]), \
                patch.object(subject.time, "monotonic", side_effect=lambda: now[0]), \
                patch.object(subject.time, "sleep", side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)), \
                patch.object(subject.socket, "create_connection", side_effect=ConnectionRefusedError()), \
                patch.object(subject, "request") as functional:
            with self.assertRaises(AssertionError):
                with subject.candidate("rust", "/unused"):
                    self.fail("API readiness returned while its listener was unavailable")
            self.assertGreaterEqual(now[0], 15)
            self.assertLessEqual(now[0], 15.001)
            functional.assert_not_called()
            owner.__exit__.assert_called_once()

    def test_functional_failure_after_readiness_is_never_caught_or_retried(self):
        now = [0.0]
        owner = MagicMock()
        owner.__enter__.return_value.process.poll.return_value = None
        with patch.object(subject, "Candidate", return_value=owner), \
                patch.object(subject, "free_port", side_effect=[12001, 12002]), \
                patch.object(subject.time, "monotonic", side_effect=lambda: now[0]), \
                patch.object(subject.time, "sleep", side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)), \
                patch.object(subject.socket, "create_connection", return_value=MagicMock()) as probe:
            with self.assertRaisesRegex(OSError, "synthetic functional failure"):
                with subject.candidate("go", "/unused"):
                    raise OSError("synthetic functional failure")
            self.assertEqual(probe.call_count, 1)
            owner.__exit__.assert_called_once()

    def test_dial_failure_keeps_the_existing_tcp_deadline_separate_from_api_close(self):
        stream = MagicMock()
        stream.__enter__.return_value = stream
        endpoints = MagicMock()
        endpoints.__enter__.return_value = (12001, 12002)
        empty = {"connections": None, "uploadTotal": 0, "downloadTotal": 0, "memory": 0}
        with patch.object(subject.socket, "socket") as reservation, \
                patch.object(subject, "candidate", return_value=endpoints), \
                patch.object(subject, "connect", return_value=stream), \
                patch.object(subject, "request_tunnel", return_value={"accepted": True}), \
                patch.object(subject, "remaining", return_value=b"") as receive, \
                patch.object(subject, "closed") as api_close, \
                patch.object(subject, "snapshot", return_value=empty):
            reservation.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 12003)
            subject.failed_dial_case("go", "/unused")
            stream.settimeout.assert_called_with(12.0)
            receive.assert_called_once_with(stream, allow_reset=True)
            api_close.assert_not_called()


if __name__ == "__main__":
    unittest.main()
