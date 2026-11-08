import io
import json
import os
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import dns_interop as dns
import dns_fallback_interop as fallback


class FallbackFixtureContractTests(unittest.TestCase):
    def test_case_inventory_covers_actual_selection_and_role_paths(self):
        cases = fallback.cases()
        names = {case.name for case in cases}
        self.assertEqual(len(names), len(cases))
        self.assertTrue({
            "main-lazy", "main-speculative", "fallback-first-main-wins",
            "one-ip-rejected", "one-ipv6-rejected", "main-nxdomain", "main-nodata",
            "main-cname-only", "main-servfail", "main-refused", "forced-domain",
            "txt-not-fallback", "https-not-fallback", "main-tc-tcp", "fallback-tc-tcp",
            "fallback-not-refiltered", "key-punctuation", "key-leading-hyphen",
            "key-space", "key-backslash", "key-nul", "root-name",
            "direct-inherits-main", "direct-explicit-equals-main",
            "proxy-inherits-main", "proxy-explicit-equals-main",
        }.issubset(names))
        self.assertTrue(all(case.role in {"dns", "direct", "proxy"} for case in cases))

    def test_lazy_and_forced_paths_have_exact_non_retrying_counts(self):
        cases = {case.name: case for case in fallback.cases()}
        self.assertEqual(cases["main-lazy"].expected_fallback, ())
        self.assertEqual(cases["main-speculative"].expected_fallback, ("udp",))
        self.assertEqual(cases["forced-domain"].expected_main, ())
        self.assertEqual(cases["forced-domain"].expected_fallback, ("udp",))
        self.assertEqual(cases["main-tc-tcp"].expected_main, ("udp", "tcp"))
        self.assertEqual(cases["fallback-tc-tcp"].expected_fallback, ("udp", "tcp"))
        self.assertEqual(cases["fallback-first-main-wins"].expected_source, "main")
        self.assertEqual(cases["fallback-first-main-wins"].barrier, "fallback-before-main")

    def test_configuration_has_only_two_loopback_upstreams_and_no_active_resource_download(self):
        case = fallback.Case("synthetic", "synthetic.test")
        config = fallback.configuration(18080, 18081, 18082, 18083, 18084, case)
        self.assertTrue(config["dns"]["enable"])
        self.assertEqual(config["dns"]["nameserver"], ["127.0.0.1:18082"])
        self.assertEqual(config["dns"]["fallback"], ["127.0.0.1:18083"])
        self.assertFalse(config["dns"]["fallback-filter"]["geoip"])
        self.assertIs(config["ipv6"], True)
        self.assertIs(config["dns"]["ipv6"], True)
        self.assertEqual(config["rules"][-1], "MATCH,REJECT")
        self.assertFalse(config["geo-auto-update"])
        self.assertTrue(all("127.0.0.1:18084" in value for value in config["geox-url"].values()))

    def test_explicit_same_endpoints_are_kept_as_explicit_role_configuration(self):
        for role, option in [("direct", "direct-nameserver"), ("proxy", "proxy-server-nameserver")]:
            case = fallback.Case("explicit", "role.synthetic.test", role=role, explicit_role=True)
            config = fallback.configuration(18080, 18081, 18082, 18083, 18084, case)
            self.assertEqual(config["dns"][option], config["dns"]["nameserver"])
            self.assertIs(config["ipv6"], False)
            self.assertIs(config["dns"]["ipv6"], False)

    def test_scripted_reply_uses_existing_codec_and_keeps_all_selected_sections(self):
        request = dns.make_query("whole.synthetic.test", 1, identifier=7)
        plan = fallback.ReplyPlan(ips=("127.0.0.1", "192.0.2.1"), marker=b"whole-marker")
        parsed = dns.parse_dns(fallback.render_reply(request, plan, "udp"))
        self.assertEqual(parsed["id"], 7)
        self.assertEqual([entry["data"] for entry in parsed["answers"]], ["127.0.0.1", "192.0.2.1"])
        self.assertTrue(parsed["authority"])
        self.assertTrue(parsed["additional"])
        self.assertIn(b"whole-marker", parsed["additional"][0]["data"])

    def test_upstream_truncation_is_a_protocol_action_not_functional_retry(self):
        packet = dns.make_query("trunc.synthetic.test", 1)
        plan = fallback.ReplyPlan(truncate_udp=True)
        udp = dns.parse_dns(fallback.render_reply(packet, plan, "udp"))
        tcp = dns.parse_dns(fallback.render_reply(packet, plan, "tcp"))
        self.assertTrue(udp["flags"] & 0x200)
        self.assertFalse(udp["answers"])
        self.assertFalse(tcp["flags"] & 0x200)
        self.assertEqual(tcp["answers"][0]["data"], "127.0.0.1")

    def test_ascii_special_wire_keys_are_not_normalized_before_transport(self):
        selected = [case for case in fallback.cases() if case.name.startswith("key-")]
        self.assertGreaterEqual(len(selected), 5)
        for case in selected:
            packet = dns.make_query(case.query_name, 1, identifier=9)
            response = fallback.render_reply(packet, case.fallback, "udp")
            self.assertEqual(dns.parse_dns(response)["questions"], [(case.query_name, 1, 1)])
            self.assertEqual(case.expected_main, ())

    def test_trace_barriers_are_bounded_and_record_exact_transport_actions(self):
        trace = fallback.ExchangeTrace()
        name = "counts.synthetic.test"
        trace.record("main", name, "udp")
        trace.record("fallback", name, "udp")
        trace.record("fallback", name, "tcp")
        expected = {"main": ("udp",), "fallback": ("udp", "tcp")}
        self.assertEqual(trace.counts(name), expected)
        self.assertEqual(trace.wait_counts(name, expected, time.monotonic() + .2), expected)
        with self.assertRaises(TimeoutError):
            trace.wait_counts("missing.synthetic.test", expected, time.monotonic())
        for index in range(fallback.TRACE_LIMIT - 3):
            trace.record("main", f"bounded-{index}.test", "udp")
        with self.assertRaises(AssertionError):
            trace.record("main", "overflow.test", "udp")

    def test_trace_qtypes_and_ids_distinguish_queries_without_exposing_names(self):
        trace = fallback.ExchangeTrace()
        trace.record("main", "private-query.test", "udp", 1, 7)
        trace.record("main", "private-query.test", "udp", 28, 9)
        events = trace.events("private-query.test")
        self.assertEqual(events, [
            {"role": "main", "transport": "udp", "qtype": 1, "id": 7},
            {"role": "main", "transport": "udp", "qtype": 28, "id": 9},
        ])
        self.assertEqual(trace.counts("private-query.test")["main"], ("udp", "udp"))
        self.assertNotIn("private", json.dumps(events))

    def test_typed_trace_captures_real_qclass_without_changing_legacy_diagnostics(self):
        trace = fallback.ExchangeTrace()
        trace.record("main", "private-query.test", "udp", 1, 7, qclass=1)
        self.assertEqual(trace.events("private-query.test"), [
            {"role": "main", "transport": "udp", "qtype": 1, "id": 7},
        ])
        typed = trace.events("private-query.test", include_class=True)
        self.assertEqual(typed, [
            {"role": "main", "transport": "udp", "qtype": 1, "qclass": 1, "id": 7},
        ])
        self.assertNotIn("private", json.dumps(typed))

    def test_ipv4_roles_reject_single_aaaa_even_when_old_transport_counts_match(self):
        for role in ["direct", "proxy"]:
            case = fallback.Case("typed-role", "private-query.test", role=role)
            trace = fallback.ExchangeTrace()
            trace.record("main", case.query_name, "udp", 28, 7, qclass=1)
            self.assertEqual(trace.counts(case.query_name), {"main": ("udp",), "fallback": ()})
            with self.assertRaises(AssertionError):
                fallback.validate_query_types(case, trace.events(case.query_name, include_class=True))

    def test_ipv4_roles_reject_wrong_or_missing_class_and_untyped_metadata(self):
        case = fallback.Case("typed-role", "private-query.test", role="direct")
        valid = {"role": "main", "transport": "udp", "qtype": 1, "qclass": 1, "id": 7}
        for changes in [
            {"qclass": 3}, {"qclass": None}, {"qclass": True},
            {"qtype": None}, {"qtype": True},
        ]:
            with self.assertRaises(AssertionError):
                fallback.validate_query_types(case, [{**valid, **changes}])
        missing = dict(valid)
        del missing["qclass"]
        with self.assertRaises(AssertionError):
            fallback.validate_query_types(case, [missing])

    def test_dns_service_rejects_changed_question_type_or_class_with_unchanged_counts(self):
        case = fallback.Case("typed-aaaa", "private-query.test", qtype=28)
        valid = {"role": "main", "transport": "udp", "qtype": 28, "qclass": 1, "id": 7}
        for changes in [{"qtype": 1}, {"qtype": 16}, {"qclass": 3}, {"qclass": None}]:
            with self.assertRaises(AssertionError):
                fallback.validate_query_types(case, [{**valid, **changes}])

    def test_typed_query_evidence_covers_in_question_types_and_excludes_ids_and_names(self):
        for qtype in [1, 28, 5, 16, 65]:
            case = fallback.Case("typed-service", "private-query.test", qtype=qtype)
            event = {"role": "main", "transport": "udp", "qtype": qtype, "qclass": 1,
                     "id": 7, "name": "private-query.test"}
            expected = {"main": [{"transport": "udp", "qtype": qtype, "qclass": 1}], "fallback": []}
            self.assertEqual(fallback.validate_query_types(case, [event]), expected)
            self.assertEqual(fallback.validate_query_types(case, [{**event, "id": 99}]), expected)
            self.assertNotIn("private", json.dumps(expected))
            self.assertNotIn("id", expected["main"][0])

    def test_typed_query_evidence_preserves_tc_tcp_and_forced_fallback_paths(self):
        case = fallback.Case("typed-tc", "private-query.test", qtype=28)
        events = [
            {"role": "fallback", "transport": "udp", "qtype": 28, "qclass": 1, "id": 7},
            {"role": "fallback", "transport": "tcp", "qtype": 28, "qclass": 1, "id": 9},
        ]
        self.assertEqual(fallback.validate_query_types(case, events), {
            "main": [], "fallback": [
                {"transport": "udp", "qtype": 28, "qclass": 1},
                {"transport": "tcp", "qtype": 28, "qclass": 1},
            ],
        })

    def test_response_gate_requires_explicit_release_without_sleep(self):
        trace = fallback.ExchangeTrace()
        with self.assertRaises(TimeoutError):
            trace.wait_release("closed", time.monotonic())
        trace.release("opened")
        trace.wait_release("opened", time.monotonic() + .2)

    def test_upstream_records_before_answer_and_unknown_queries_fail_closed(self):
        trace = fallback.ExchangeTrace()
        name = "owned.synthetic.test"
        upstream = fallback.ScriptedUpstream("main", {name: fallback.ReplyPlan()}, trace)
        response = upstream.answer(dns.make_query(name, 1), "udp")
        self.assertEqual(dns.parse_dns(response)["answers"][0]["data"], "127.0.0.1")
        self.assertEqual(trace.counts(name), {"main": ("udp",), "fallback": ()})
        with self.assertRaises(AssertionError):
            upstream.answer(dns.make_query("unexpected.synthetic.test", 1), "udp")

    def test_query_adapter_preserves_one_absolute_deadline_and_validates_identity(self):
        self.assertEqual(fallback.QUERY_TIMEOUT, 5.0)
        packet = dns.make_query("expired.synthetic.test", 1)
        with self.assertRaises(TimeoutError):
            fallback.query_packet(18081, packet, deadline=time.monotonic())
        with self.assertRaises(AssertionError):
            fallback.query_packet(0, packet)

    def test_tcp_body_wait_uses_the_original_query_deadline_on_a_real_socket(self):
        packet = dns.make_query("deadline.synthetic.test", 1)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(1)
        release, errors = threading.Event(), []

        def serve():
            try:
                stream, _ = listener.accept()
                with stream:
                    deadline = time.monotonic() + 1
                    size = struct.unpack("!H", dns.exact_deadline(stream, 2, deadline))[0]
                    request = dns.exact_deadline(stream, size, deadline)
                    response = fallback.render_reply(request, fallback.ReplyPlan(), "tcp")
                    stream.sendall(struct.pack("!H", len(response)))
                    if not release.wait(1):
                        raise TimeoutError("unit response release was not observed")
            except BaseException as error:
                errors.append(type(error).__name__)

        worker = threading.Thread(target=serve, name="dns-fallback-unit-deadline")
        worker.start()
        try:
            with self.assertRaises(TimeoutError):
                fallback.query_packet(listener.getsockname()[1], packet, tcp=True, deadline=time.monotonic() + .1)
        finally:
            release.set()
            listener.close()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])

    def test_whole_message_evidence_excludes_id_but_keeps_answer_authority_and_additional(self):
        packet = dns.make_query("whole.synthetic.test", 1, identifier=7)
        parsed = dns.parse_dns(fallback.render_reply(packet, fallback.ReplyPlan(), "udp"))
        normalized = fallback.normalize_response(parsed)
        self.assertNotIn("id", normalized)
        for section in ["questions", "answers", "authority", "additional", "rcode"]:
            self.assertEqual(normalized[section], parsed[section])

    def test_selected_whole_message_and_exact_counts_are_both_required(self):
        case = fallback.Case("main-lazy", "selected.synthetic.test")
        packet = dns.make_query(case.query_name, 1)
        expected = dns.parse_dns(fallback.render_reply(packet, case.main, "udp"))
        fallback.check_case(case, expected, {"main": ("udp",), "fallback": ()})
        wrong = dns.parse_dns(fallback.render_reply(packet, case.fallback, "udp"))
        with self.assertRaises(AssertionError):
            fallback.check_case(case, wrong, {"main": ("udp",), "fallback": ()})
        with self.assertRaises(AssertionError):
            fallback.check_case(case, expected, {"main": ("udp", "udp"), "fallback": ()})

    def test_bounded_child_output_checks_limit_while_reading(self):
        self.assertEqual(fallback.read_bounded_output(io.BytesIO(b"a" * fallback.OUTPUT_LIMIT)), b"a" * fallback.OUTPUT_LIMIT)
        with self.assertRaises(AssertionError):
            fallback.read_bounded_output(io.BytesIO(b"a" * (fallback.OUTPUT_LIMIT + 1)))

    def test_readiness_file_is_actually_opened_and_read_with_a_byte_limit(self):
        with tempfile.TemporaryDirectory(prefix="dns-fallback-ready-unit-") as directory:
            ready = Path(directory) / "ready.log"
            ready.write_bytes(b"a" * (fallback.OUTPUT_LIMIT + 1))
            with ready.open("rb") as stream:
                with self.assertRaises(AssertionError):
                    fallback.read_bounded_output(stream)
                self.assertLessEqual(stream.tell(), fallback.OUTPUT_LIMIT + 1)

    def test_cleanup_observes_real_term_and_wait_status_of_its_child(self):
        program = "import signal,sys; signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); print('R',flush=True); signal.pause()"
        child = subprocess.Popen([sys.executable, "-c", program], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                self.assertTrue(selector.select(2))
                self.assertEqual(os.read(child.stdout.fileno(), 1), b"R")
            self.assertEqual(fallback.stop_owned(child), {"term_sent": True, "exit_code": 0})
            self.assertEqual(child.returncode, 0)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2)
            child.stdout.close()

    def test_cleanup_signals_only_its_owned_child_and_requires_successful_exit(self):
        class Child:
            def __init__(self, code=0):
                self.code, self.returncode, self.signals, self.waits = code, None, [], []

            def poll(self):
                return self.returncode

            def terminate(self):
                self.signals.append("TERM")

            def wait(self, timeout):
                self.waits.append(timeout)
                self.returncode = self.code
                return self.code

        child = Child()
        fallback.stop_owned(child)
        self.assertEqual(child.signals, ["TERM"])
        self.assertEqual(child.returncode, 0)
        self.assertTrue(all(0 < timeout <= 5 for timeout in child.waits))
        with self.assertRaises(AssertionError):
            fallback.stop_owned(Child(code=1))

    def test_cleanup_reaps_forced_kill_but_never_counts_it_as_normal_shutdown(self):
        class Child:
            def __init__(self):
                self.returncode, self.signals, self.waits = None, [], 0

            def poll(self):
                return self.returncode

            def terminate(self):
                self.signals.append("TERM")

            def kill(self):
                self.signals.append("KILL")

            def wait(self, timeout):
                self.waits += 1
                if self.waits == 1:
                    raise subprocess.TimeoutExpired("owned-synthetic-child", timeout)
                self.returncode = -9
                return self.returncode

        child = Child()
        with self.assertRaises(AssertionError):
            fallback.stop_owned(child)
        self.assertEqual(child.signals, ["TERM", "KILL"])
        self.assertEqual(child.waits, 2)
        self.assertEqual(child.returncode, -9)

    def test_cli_requires_fixed_explicit_binaries_and_accepts_go_only(self):
        args = fallback.parse_arguments(["--go-binary", "/synthetic/go", "--go-only"])
        self.assertTrue(args.go_only)
        self.assertEqual(args.go_binary, Path("/synthetic/go"))
        self.assertIsNone(args.rust_binary)
        with self.assertRaises(SystemExit):
            fallback.parse_arguments(["--go-binary", "/synthetic/go"])

    def test_reports_are_new_files_and_do_not_overwrite_existing_evidence(self):
        with tempfile.TemporaryDirectory(prefix="dns-fallback-unit-") as directory:
            destination = Path(directory) / "evidence.json"
            report = {"reference_commit": fallback.REFERENCE_COMMIT, "counts": {"common-strict": 1}}
            fallback.write_report(destination, report)
            self.assertEqual(json.loads(destination.read_text()), report)
            with self.assertRaises(FileExistsError):
                fallback.write_report(destination, report)

    def test_failure_event_keeps_actual_counts_and_stage_without_raw_exception_text(self):
        counts = {"main": ("udp",), "fallback": ("udp",)}
        event = fallback.failure_event("go", "direct-inherits-main", "role-payload",
            OSError("https://private-user:private-password@private.invalid/?private-query"), counts)
        self.assertEqual(event["phase"], "role-payload")
        self.assertEqual(event["counts"], counts)
        self.assertEqual(event["reason"], "synthetic fixture operation failed")
        self.assertNotIn("private", json.dumps(event))

    def test_completed_origin_diagnostic_does_not_invent_a_zero_counter(self):
        class Origin:
            def __init__(self, count):
                self.value = count

            def count(self):
                return self.value

        self.assertIsNone(fallback.completed_origin_accept_count(object()))
        self.assertIsNone(fallback.completed_origin_accept_count(Origin(0)))
        self.assertEqual(fallback.completed_origin_accept_count(Origin(1)), 1)

    def test_cli_can_select_one_internal_case_without_running_the_dns_matrix(self):
        args = fallback.parse_arguments(["--go-binary", "/synthetic/go", "--go-only", "--case", "direct-inherits-main"])
        self.assertEqual(args.case_names, ["direct-inherits-main"])
        with self.assertRaises(SystemExit):
            fallback.parse_arguments(["--go-binary", "/synthetic/go", "--go-only", "--case", "unknown-case"])

    def test_late_failure_saves_completed_records_without_counting_failed_case(self):
        cases = [fallback.Case("first", "first.synthetic.test", role="direct"),
                 fallback.Case("second", "second.synthetic.test", role="direct")]
        counts = {"main": ("udp",), "fallback": ()}
        failure = fallback.CaseFailure(fallback.failure_event("go", "second", "role-handshake", AssertionError("private diagnostic"), counts))
        with tempfile.TemporaryDirectory(prefix="dns-fallback-failure-unit-") as directory:
            destination = Path(directory) / "failed.json"
            with mock.patch.object(fallback, "cases", return_value=cases), \
                 mock.patch.object(fallback, "binary_path", side_effect=lambda value: value), \
                 mock.patch.object(fallback, "run_case", side_effect=[{"counts": counts}, failure]):
                with self.assertRaises(fallback.CaseFailure):
                    fallback.main(["--go-binary", "/synthetic/go", "--go-only", "--output", str(destination)])
            report = json.loads(destination.read_text())
            self.assertEqual(report["status"], "failed")
            self.assertEqual(set(report["candidates"]["go"]), {"first"})
            self.assertEqual(report["completed_case_counts"], {"go": 1})
            self.assertNotIn("counts", report)
            self.assertEqual(report["failure"]["phase"], "role-handshake")
            self.assertNotIn("private", destination.read_text())


class GeoipLaneContractTests(unittest.TestCase):
    def test_real_mmdb_lane_covers_known_other_unknown_lan_and_cidr_override(self):
        cases = {case.name: case for case in fallback.cases()}
        for name, source in [
            ("geoip-known-tag", "main"),
            ("geoip-other-tag", "fallback"),
            ("geoip-unknown-address", "fallback"),
            ("geoip-lan-exempt", "main"),
            ("geoip-cidr-overrides-lan", "fallback"),
        ]:
            case = cases[name]
            self.assertTrue(case.geoip)
            self.assertEqual(case.database, "meta.mmdb")
            self.assertIn(case.geoip_code, {"bb", "zz"})
            self.assertEqual(case.expected_source, source)
            self.assertEqual(case.role, "dns")
        self.assertEqual(cases["geoip-known-tag"].main.ips, ("192.0.2.1",))
        self.assertEqual(cases["geoip-known-tag"].geoip_code, "bb")
        self.assertEqual(cases["geoip-known-tag"].cidrs, ())
        self.assertEqual(cases["geoip-unknown-address"].main.ips, ("198.51.100.1",))
        self.assertEqual(cases["geoip-lan-exempt"].main.ips, ("10.1.2.3",))
        self.assertEqual(cases["geoip-cidr-overrides-lan"].cidrs, ("10.0.0.0/8",))

    def test_code_lan_has_no_database_and_still_uses_real_query_paths(self):
        cases = {case.name: case for case in fallback.cases()}
        for name, source in [("geoip-code-lan-public", "fallback"), ("geoip-code-lan-private", "main")]:
            case = cases[name]
            self.assertIsNone(case.database)
            self.assertEqual(case.geoip_code, "LAN")
            config = fallback.configuration(18080, 18081, 18082, 18083, 18084, case)
            self.assertTrue(config["dns"]["fallback-filter"]["geoip"])
            self.assertEqual(config["dns"]["fallback-filter"]["geoip-code"], "LAN")
            self.assertEqual(case.expected_source, source)

    def test_database_install_is_only_the_committed_synthetic_fixture(self):
        with tempfile.TemporaryDirectory(prefix="dns-fallback-mmdb-unit-") as directory:
            root = Path(directory)
            fallback.install_database(root, None)
            self.assertFalse((root / "Country.mmdb").exists())
            fallback.install_database(root, "meta.mmdb")
            source = Path(__file__).resolve().parents[1] / "crates/mihomo-geodata/tests/data/meta.mmdb"
            self.assertEqual((root / "Country.mmdb").read_bytes(), source.read_bytes())
        with tempfile.TemporaryDirectory(prefix="dns-fallback-mmdb-unit-") as directory:
            with self.assertRaises(AssertionError):
                fallback.install_database(Path(directory), "../private-user-database")


if __name__ == "__main__":
    unittest.main()
