#!/usr/bin/env python3
"""Standard-library checks of the synthetic DNS fixture wire reader."""
import struct
import unittest
from unittest.mock import patch

import dns_interop as dns


class DnsWireTests(unittest.TestCase):
    def test_query_flags_question_and_opt_roundtrip(self):
        packet = dns.make_query("Mixed.Synthetic.test", 28, rd=False, cd=True, udp_size=1232, do=True, identifier=712)
        parsed = dns.parse_dns(packet)
        self.assertEqual(parsed["id"], 712)
        self.assertEqual(parsed["questions"], [("Mixed.Synthetic.test", 28, 1)])
        self.assertFalse(parsed["flags"] & 0x100)
        self.assertTrue(parsed["flags"] & 0x10)
        self.assertEqual(parsed["additional"][0]["class"], 1232)
        self.assertEqual(parsed["additional"][0]["ttl"], 0x8000)

    def test_compressed_owner_and_answer_rdata_are_checked(self):
        query = dns.make_query("test.synthetic", 1, identifier=1)
        header = struct.pack("!6H", 1, 0x8180, 1, 1, 0, 0)
        packet = header + query[12:] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x7f\0\0\1"
        parsed = dns.parse_dns(packet)
        self.assertEqual(parsed["answers"][0]["name"], "test.synthetic")
        self.assertEqual(parsed["answers"][0]["data"], "127.0.0.1")

    def test_nxdomain_preserves_soa_and_unknown_records(self):
        query = dns.make_query("missing.synthetic", 1)
        soa = dns.encode_name("ns.synthetic") + dns.encode_name("hostmaster.synthetic") + struct.pack("!5I", 1, 2, 3, 4, 5)
        packet = dns.reply(query, authority=[dns.resource("synthetic", 6, 30, soa)], additional=[dns.resource("x.synthetic", 65280, 9, b"opaque")], rcode=3)
        parsed = dns.parse_dns(packet)
        self.assertEqual(parsed["rcode"], 3)
        self.assertEqual(parsed["authority"][0]["data"]["minimum"], 5)
        self.assertEqual(parsed["additional"][0]["data"], b"opaque")

    def test_cname_ptr_txt_and_ipv6_payloads_roundtrip(self):
        query = dns.make_query("records.synthetic", 255)
        records = [dns.resource("records.synthetic", 5, 60, dns.encode_name("canonical.synthetic")), dns.resource("records.synthetic", 12, 60, dns.encode_name("reverse.synthetic")), dns.resource("records.synthetic", 16, 60, b"\x03one\x03two"), dns.resource("records.synthetic", 28, 60, bytes.fromhex("00000000000000000000000000000001"))]
        parsed = dns.parse_dns(dns.reply(query, answers=records))
        self.assertEqual([r["data"] for r in parsed["answers"]], ["canonical.synthetic", "reverse.synthetic", [b"one", b"two"], "::1"])

    def test_pointer_cycles_and_out_of_packet_pointers_fail_with_bounded_work(self):
        for encoded in [b"\xc0\x0c", b"\xc0\xff", b"\xc0\x0e\xc0\x0c"]:
            with self.subTest(encoded=encoded), self.assertRaises(AssertionError):
                dns.parse_dns(struct.pack("!6H", 1, 0, 1, 0, 0, 0) + encoded + b"\0\1\0\1")

    def test_truncated_header_name_and_declared_rdata_are_rejected(self):
        for packet in [b"", b"\0" * 11, struct.pack("!6H", 1, 0, 1, 0, 0, 0) + b"\x05abc", struct.pack("!6H", 1, 0, 0, 1, 0, 0) + b"\0" + struct.pack("!HHIH", 1, 1, 10, 4) + b"\x7f"]:
            with self.subTest(packet=packet), self.assertRaises(AssertionError):
                dns.parse_dns(packet)

    def test_bad_a_txt_and_name_rdata_lengths_are_rejected(self):
        query = dns.make_query("bad.synthetic", 1)
        for rtype, data in [(1, b"\0" * 3), (28, b"\0" * 15), (16, b"\x05abc"), (5, b"\0\0")]:
            with self.subTest(rtype=rtype), self.assertRaises(AssertionError):
                dns.parse_dns(dns.reply(query, answers=[dns.resource("bad.synthetic", rtype, 1, data)]))

    def test_count_and_packet_work_limits_are_rejected_before_iteration(self):
        with self.assertRaises(AssertionError):
            dns.parse_dns(struct.pack("!6H", 1, 0, 65535, 0, 0, 0))
        with self.assertRaises(AssertionError):
            dns.parse_dns(struct.pack("!6H", 1, 0, 0, 65535, 0, 0))
        with self.assertRaises(AssertionError):
            dns.parse_dns(bytes(65536))

    def test_invalid_fixture_names_and_trailing_wire_data_are_rejected(self):
        for name in ["a..test", "a" * 64 + ".test", "é.test", ".bad.test"]:
            with self.subTest(name=name), self.assertRaises((AssertionError, UnicodeError)):
                dns.encode_name(name)
        with self.assertRaises(AssertionError):
            dns.parse_dns(dns.make_query("valid.synthetic", 1) + b"trailing")

    def test_partial_tcp_reads_do_not_extend_the_original_deadline(self):
        class SlowSocket:
            def __init__(self):
                self.now, self.receives = 0.0, 0

            def settimeout(self, timeout):
                self.timeout = timeout

            def recv(self, _size):
                self.now += .6
                self.receives += 1
                return b"x"

        stream = SlowSocket()
        with patch.object(dns.time, "monotonic", lambda: stream.now):
            with self.assertRaises(TimeoutError):
                dns.exact_deadline(stream, 8, 2.0)
        self.assertEqual(stream.receives, 4)


if __name__ == "__main__":
    unittest.main()
