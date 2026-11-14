"""Negative fixture checks: malformed evidence must not become native PASS."""
import copy
import threading
import unittest

import hosts_interop as subject


def address(name, value="127.0.0.1", *, qtype=1, ttl=10):
    return {"name": name, "type": qtype, "class": 1, "ttl": ttl, "data": value}


def response(name="owned.hosts.test", qtype=1, answers=None):
    return {"rcode": 0, "flags": 0x8480, "questions": [(name, qtype, 1)],
            "answers": [address(name)] if answers is None else answers}


class DnsEvidenceTests(unittest.TestCase):
    def test_multi_ip_order_is_unspecified_but_exact_values_and_count_are_required(self):
        value = response(answers=[address("owned.hosts.test", "127.0.0.2"), address("owned.hosts.test")])
        subject.assert_dns(value, "owned.hosts.test", 1, ["127.0.0.1", "127.0.0.2"])
        for answers in ([address("owned.hosts.test")],
                        [address("owned.hosts.test"), address("owned.hosts.test")],
                        value["answers"] + [address("owned.hosts.test")]):
            with self.subTest(answers=answers), self.assertRaises(AssertionError):
                subject.assert_dns(response(answers=answers), "owned.hosts.test", 1,
                                   ["127.0.0.1", "127.0.0.2"])

    def test_local_ip_alias_may_not_invent_a_cname(self):
        value = response()
        value["answers"].append({"name": "owned.hosts.test", "type": 5, "class": 1,
                                  "ttl": 10, "data": "other.hosts.test"})
        with self.assertRaises(AssertionError):
            subject.assert_dns(value, "owned.hosts.test", 1, ["127.0.0.1"])

    def test_dangling_alias_requires_original_question_and_final_canonical_owner(self):
        original, canonical = "alias.hosts.test", "canonical.upstream.test"
        value = response(original, answers=[
            {"name": original, "type": 5, "class": 1, "ttl": 10, "data": canonical},
            address(canonical, ttl=0)])
        subject.assert_dns(value, original, 1, ["127.0.0.1"], cname=canonical, local=False)
        for target, field, replacement in (("question", None, [(canonical, 1, 1)]),
                                           (0, "name", canonical),
                                           (0, "data", "middle.hosts.test"),
                                           (0, "class", 2),
                                           (1, "name", original)):
            wrong = copy.deepcopy(value)
            if target == "question":
                wrong["questions"] = replacement
            else:
                wrong["answers"][target][field] = replacement
            with self.subTest(field=field, target=target), self.assertRaises(AssertionError):
                subject.assert_dns(wrong, original, 1, ["127.0.0.1"], cname=canonical, local=False)

    def test_cname_question_must_return_first_hop_without_ip_answers(self):
        original, first = "first.hosts.test", "second.hosts.test"
        value = response(original, 5, [{"name": original, "type": 5, "class": 1,
                                        "ttl": 10, "data": first}])
        subject.assert_dns(value, original, 5, [], cname=first)
        value["answers"].append(address(original))
        with self.assertRaises(AssertionError):
            subject.assert_dns(value, original, 5, [], cname=first)

    def test_wrong_family_is_not_a_valid_nodata_response(self):
        subject.assert_dns(response(qtype=28, answers=[]), "owned.hosts.test", 28, [])
        with self.assertRaises(AssertionError):
            subject.assert_dns(response(qtype=28), "owned.hosts.test", 28, [])

    def test_local_flags_ttl_owner_and_class_are_checked(self):
        for field, replacement in (("ttl", 0), ("class", 2), ("name", "other.hosts.test")):
            value = response()
            value["answers"][0][field] = replacement
            with self.subTest(field=field), self.assertRaises(AssertionError):
                subject.assert_dns(value, "owned.hosts.test", 1, ["127.0.0.1"])
        for flags in (0x8080, 0x8400, 0x0480):
            value = response()
            value["flags"] = flags
            with self.subTest(flags=flags), self.assertRaises(AssertionError):
                subject.assert_dns(value, "owned.hosts.test", 1, ["127.0.0.1"])


class LocalDnsPlanTests(unittest.TestCase):
    def test_plain_fallback_has_one_owned_family_without_removing_hosts_ipv6_targets(self):
        server = subject.LocalDns()
        server.lock, server.records = threading.Lock(), []
        for qtype, expected in ((1, ["127.0.0.1"]), (28, [])):
            packet = subject.dns.make_query("fallback.upstream.test", qtype, identifier=qtype)
            answer = subject.dns.parse_dns(server.answer(packet, "udp"))
            self.assertEqual(answer["id"], qtype)
            self.assertEqual(answer["rcode"], 0)
            self.assertEqual(answer["questions"], [("fallback.upstream.test", qtype, 1)])
            self.assertEqual([item["data"] for item in answer["answers"]], expected)
        self.assertEqual([row[2] for row in server.records], [1, 28])


class BoundedIoEvidenceTests(unittest.TestCase):
    class Stream:
        def __init__(self, chunks):
            self.chunks = iter(chunks)

        def settimeout(self, value):
            self.timeout = value

        def recv(self, count):
            chunk = next(self.chunks, b"")
            if len(chunk) > count:
                raise AssertionError("fake fixture exceeded requested read")
            return chunk

    def test_eof_reader_requires_real_eof_and_preserves_fragmented_bytes(self):
        stream = self.Stream([b"one", b"two", b""])
        self.assertEqual(subject.read_eof(stream, subject.time.monotonic() + 1), b"onetwo")

    def test_exact_reader_does_not_accept_truncation(self):
        with self.assertRaises(AssertionError):
            subject.read_exact(self.Stream([b"a", b""]), 2, subject.time.monotonic() + 1)

    def test_expired_deadline_cannot_be_an_io_success(self):
        with self.assertRaises(AssertionError):
            subject.read_eof(self.Stream([b""]), subject.time.monotonic() - 1)


if __name__ == "__main__":
    unittest.main()
