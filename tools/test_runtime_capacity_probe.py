"""Measurement guards for the owned-process default-capacity probe."""
import copy
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

from connection_interop import METADATA_FIELDS
import runtime_capacity_probe as subject


def tracker(network, source_port, index=1):
    metadata = {name: "" for name in METADATA_FIELDS}
    metadata.update(network=network, type="Socks5", sourceIP="127.0.0.1", destinationIP="127.0.0.1",
                    sourceGeoIP=None, destinationGeoIP=None, sourcePort=str(source_port),
                    destinationPort="14001", inboundIP="127.0.0.1", inboundPort="14002",
                    dnsMode="normal", remoteDestination="127.0.0.1", uid=0, dscp=0)
    return {"id": str(uuid.UUID(int=index, version=4)), "metadata": metadata,
            "upload": 8192, "download": 8192, "start": "2026-11-14T01:00:00Z",
            "chains": ["DIRECT"], "providerChains": [""], "rule": "Match", "rulePayload": ""}


def snapshot(entries):
    return {"uploadTotal": len(entries) * 8192, "downloadTotal": len(entries) * 8192,
            "connections": entries or None, "memory": 16 * 1024 * 1024}


def expected(entries):
    return {(row["metadata"]["network"], int(row["metadata"]["sourcePort"])):
            {"destination_port": int(row["metadata"]["destinationPort"]),
             "upload": row["upload"], "download": row["download"]} for row in entries}


class RssParsing(unittest.TestCase):
    def test_ps_rss_is_one_positive_ascii_kib_value(self):
        for text, value in [("  12345\n", 12345), ("1", 1), ("\t2048 \n", 2048)]:
            with self.subTest(text=text):
                self.assertEqual(subject.parse_rss_kib(text), value)

    def test_failed_empty_multiple_or_overflowed_samples_cannot_turn_into_zero(self):
        for text in ["", " ", "0", "-1", "+1", "1 2", "1\n2", "１２", "unknown", None,
                     str((1 << 64) // 1024), "9" * 129]:
            with self.subTest(text=text), self.assertRaises(AssertionError):
                subject.parse_rss_kib(text)


class CapacityObservation(unittest.TestCase):
    def test_default_mixed_capacity_accepts_all_256_individually_valid_trackers(self):
        rows = [tracker("tcp" if index < 192 else "udp", 16000 + index, index + 1)
                for index in range(256)]
        self.assertEqual(subject.validate_snapshot(snapshot(rows), expected(rows), (256 * 8192,) * 2),
                         {row["id"] for row in rows})

    def test_null_after_release_preserves_accumulated_traffic(self):
        value = snapshot([])
        value.update(uploadTotal=123456, downloadTotal=234567)
        self.assertEqual(subject.validate_snapshot(value, {}, (123456, 234567)), set())
        for changed in [dict(value, connections=[]), dict(value, uploadTotal=0),
                        dict(value, downloadTotal=0), dict(value, memory=True),
                        {key: item for key, item in value.items() if key != "connections"}]:
            with self.subTest(changed=changed), self.assertRaises(AssertionError):
                subject.validate_snapshot(changed, {}, (123456, 234567))

    def test_same_count_cannot_hide_wrong_source_network_destination_or_byte_counters(self):
        rows = [tracker("tcp", 16001, 1), tracker("udp", 16002, 2)]
        valid = snapshot(rows)
        expected_rows = expected(rows)
        for section, key, value in [("metadata", "sourcePort", "16003"),
                                    ("metadata", "network", "udp"),
                                    ("metadata", "destinationPort", "14003"),
                                    ("metadata", "sourcePort", 16001),
                                    (None, "upload", 8191), (None, "download", 8193),
                                    (None, "id", "not-a-uuid")]:
            changed = copy.deepcopy(valid)
            row = changed["connections"][0]
            (row[section] if section else row)[key] = value
            with self.subTest(section=section, key=key), self.assertRaises(AssertionError):
                subject.validate_snapshot(changed, expected_rows, (16384, 16384))

    def test_duplicate_ids_missing_or_extra_trackers_cannot_report_capacity(self):
        rows = [tracker("tcp", 16001, 1), tracker("udp", 16002, 2)]
        valid = snapshot(rows)
        duplicate = copy.deepcopy(valid)
        duplicate["connections"][1]["id"] = duplicate["connections"][0]["id"]
        missing = copy.deepcopy(valid)
        missing["connections"].pop()
        extra = copy.deepcopy(valid)
        extra["connections"].append(tracker("tcp", 16003, 3))
        for changed in [duplicate, missing, extra]:
            with self.subTest(changed=changed), self.assertRaises(AssertionError):
                subject.validate_snapshot(changed, expected(rows), (16384, 16384))


class SamplingFailureBoundaries(unittest.TestCase):
    def test_connection_observer_preserves_bounded_failure_status_and_message(self):
        message = b'{"message":"Controller output capacity exceeded"}'
        response = SimpleNamespace(status=503, body=message + b"x" * 1024)
        with patch.object(subject, "request", return_value=response), self.assertRaises(AssertionError) as error:
            subject.api_snapshot(12345)
        self.assertIn("HTTP 503", str(error.exception))
        self.assertIn("Controller output capacity exceeded", str(error.exception))
        self.assertLessEqual(len(str(error.exception)), 300)

    def test_ps_timeout_propagates_without_a_fake_zero_sample_or_living_observer(self):
        process = SimpleNamespace(pid=123, poll=lambda: None)
        sampler = subject.RssSampler(process)
        with patch.object(subject.subprocess, "run",
                          side_effect=subject.subprocess.TimeoutExpired(["ps"], 1)):
            with self.assertRaises(AssertionError):
                with sampler:
                    sampler.thread.join(2)
                    sampler.check()
        self.assertFalse(sampler.thread.is_alive())
        self.assertEqual(sampler.samples, [])
        self.assertEqual(sampler.error["type"], "TimeoutExpired")

    def test_sample_crossing_phase_boundary_cannot_be_labelled_as_full_load(self):
        process = SimpleNamespace(pid=123, poll=lambda: None)
        sampler = subject.RssSampler(process)
        sampler.current = (1, "full")

        def read_ps(*args, **kwargs):
            sampler.current = (2, "after")
            sampler.stop.set()
            return SimpleNamespace(stdout="100\n", stderr="", returncode=0)

        with patch.object(subject.subprocess, "run", side_effect=read_ps):
            sampler.run()
        self.assertEqual(len(sampler.samples), 1)
        self.assertEqual(sampler.samples[0]["phase"], "transition")
        self.assertIsNone(sampler.samples[0]["phase_id"])
        self.assertEqual(sampler.samples[0]["rss_bytes"], 100 * 1024)


if __name__ == "__main__":
    unittest.main()
