"""Contracts for the synthetic installed-assets UI acceptance fixture."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import MagicMock, patch

import external_ui_interop as subject


class AssetsTests(unittest.TestCase):
    def test_assets_are_synthetic_bounded_and_separate_from_runtime_secrets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            assets = subject.build_assets(root)
            self.assertEqual(assets["root"], root / "public-assets")
            self.assertEqual((assets["root"] / "index.html").read_bytes(), b"<!doctype html><title>Synthetic UI</title>\n")
            self.assertEqual((assets["root"] / "zero.bin").stat().st_size, 0)
            self.assertEqual((assets["root"] / "large.bin").stat().st_size, subject.LARGE_BYTES)
            self.assertEqual((assets["root"] / "hold.bin").stat().st_size, subject.HOLD_BYTES)
            self.assertEqual(int((assets["root"] / "index.html").stat().st_mtime), subject.MTIME)
            self.assertTrue((assets["root"] / "linked.txt").is_symlink())
            self.assertEqual((assets["root"] / "linked.txt").read_bytes(), b"synthetic linked outside root\n")
            self.assertTrue((assets["root"] / "no-index" / "entry.txt").exists())
            self.assertTrue((assets["root"] / "dashboard" / "installed.txt").exists())
            with (assets["root"] / "large.bin").open("rb") as stream:
                for offset in [0, 16379, subject.LARGE_BYTES - 64]:
                    stream.seek(offset)
                    self.assertEqual(stream.read(64), bytes((i * 17 + 31) % 251 for i in range(offset, min(offset + 64, subject.LARGE_BYTES))))
            with (assets["root"] / "large.bin").open("rb") as stream:
                self.assertEqual(assets["large_sha256"], hashlib.file_digest(stream, "sha256").hexdigest())

    def test_configuration_uses_only_loopback_and_synthetic_lazy_url(self):
        value = subject.configuration(18093, 18095, 18094)
        self.assertEqual(value["external-controller"], "127.0.0.1:18093")
        self.assertEqual(value["external-ui"], "public-assets")
        self.assertEqual(value["secret"], subject.TOKEN)
        self.assertFalse(value["dns"]["enable"])
        self.assertFalse(value["geo-auto-update"])
        self.assertEqual(value["rules"], ["IP-CIDR,127.0.0.1/32,DIRECT,no-resolve", "MATCH,REJECT"])
        self.assertEqual(value["external-ui-url"], "http://synthetic:marker@127.0.0.1:18094/never-download?marker=synthetic")
        self.assertTrue(all(url.startswith("http://127.0.0.1:18094/") for url in value["geox-url"].values()))
        name = subject.configuration(18093, 18095, 18094, path="", name="nested/dashboard", url="not a URL", controller=False)
        self.assertNotIn("external-controller", name)
        self.assertEqual(name["external-ui"], "")
        self.assertEqual(name["external-ui-name"], "nested/dashboard")
        self.assertEqual(name["external-ui-url"], "not a URL")


class TrackingReader(io.BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.sizes = []

    def read(self, size=-1):
        self.sizes.append(size)
        return super().read(size)


class StreamTests(unittest.TestCase):
    def test_complete_is_incremental_exact_and_digest_checked(self):
        data = bytes((i * 17 + 31) % 251 for i in range(65543))
        stream = TrackingReader(data)
        result = subject.read_stream(stream, maximum=subject.STREAM_CAP, expected_bytes=len(data), expected_pattern=True, prefix_bytes=17)
        self.assertEqual(result["bytes"], len(data))
        self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(result["prefix_hex"], data[:17].hex())
        self.assertTrue(result["complete"])
        self.assertTrue(all(0 < size <= subject.CHUNK for size in stream.sizes))

    def test_truncated_empty_overflow_and_corrupt_streams_never_pass(self):
        for data, expected, pattern in [(b"", 128, False), (b"short", 128, False), (b"wrong", 5, True), (b"x" * 65, 65, False)]:
            with self.subTest(expected=expected, actual=len(data), pattern=pattern):
                with self.assertRaises(AssertionError):
                    subject.read_stream(TrackingReader(data), maximum=64, expected_bytes=expected, expected_pattern=pattern)

    def test_metadata_does_not_trigger_unbounded_read_or_allocation(self):
        stream = TrackingReader(b"")
        with self.assertRaises(AssertionError):
            subject.read_stream(stream, maximum=subject.STREAM_CAP, expected_bytes=subject.HOLD_BYTES)
        self.assertEqual(stream.sizes, [])

    def test_prefix_and_actual_cap_are_validated(self):
        for options in [{"maximum": 0}, {"maximum": subject.STREAM_CAP + 1}, {"maximum": 1, "prefix_bytes": 16385}, {"maximum": 1, "prefix_bytes": -1}]:
            with self.assertRaises(AssertionError):
                subject.read_stream(io.BytesIO(b""), **options)


class ComparatorTests(unittest.TestCase):
    def setUp(self):
        self.reference = {"status": 200, "headers": {"content-type": "text/html; charset=utf-8", "content-length": "3", "last-modified": "Tue, 14 Nov 2023 22:13:20 GMT"}, "body_hex": "616263"}

    def test_exact_status_content_length_mime_charset_and_body(self):
        subject.assert_common(self.reference, json.loads(json.dumps(self.reference)))
        for change in [{"status": 201}, {"body_hex": "616264"}, {"headers": dict(self.reference["headers"], **{"content-type": "text/html"})}, {"headers": dict(self.reference["headers"], **{"content-length": "4"})}]:
            with self.subTest(change=change), self.assertRaises(AssertionError):
                subject.assert_common(self.reference, dict(self.reference, **change))

    def test_error_bytes_can_be_excluded_without_weakening_headers(self):
        subject.assert_common(self.reference, dict(self.reference, body_hex="00"), body=False)
        with self.assertRaises(AssertionError):
            subject.assert_common(self.reference, dict(self.reference, headers={}), body=False)

    def test_redirect_location_is_exact_including_relative_form_and_query(self):
        value = {"status": 301, "headers": {"location": "./?x=1"}, "body_hex": ""}
        for location in ["/ui/?x=1", "./", "./?x=2"]:
            with self.assertRaises(AssertionError):
                subject.assert_common(value, dict(value, headers={"location": location}))

    def test_declared_differences_are_never_common(self):
        for case in ["multipart-range", "if-range-valid", "directory-listing", "capacity", "automatic-download", "ui-prefix-not-public"]:
            self.assertEqual(subject.policy_for(case), "rust-policy")
        for case in ["etag-if-match", "etag-if-none-match", "backslash"]:
            self.assertEqual(subject.policy_for(case), "go-observation")
        self.assertEqual(subject.policy_for("index"), "common-strict")

    def test_progress_evidence_retains_exact_mime_and_hash_without_error_echo(self):
        case = subject.Case("index", "/ui/", 200, b"abc")
        result = {"status": 200, "headers": {"content-type": "text/html; charset=utf-8"}, "body_hex": "616263", "bytes": 3}
        evidence = subject.case_evidence(case, result)
        self.assertEqual(evidence["sha256"], hashlib.sha256(b"abc").hexdigest())
        self.assertNotIn("body_hex", evidence)
        error_case = subject.Case("missing", "/ui/missing?synthetic-secret", 404)
        error = subject.case_evidence(error_case, dict(result, status=404, body_hex=b"synthetic-secret".hex()))
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            subject.emit_case("go", error_case.name, error)
        event = json.loads(output.getvalue())
        self.assertEqual(event["case"], "missing")
        self.assertEqual(event["status"], 404)
        self.assertNotIn("synthetic-secret", output.getvalue())
        self.assertNotIn("body_hex", event)

    def test_go_rows_are_observations_and_scope_drives_comparison(self):
        go_common = subject.record("go", "index", {"status": 200, "headers": {}, "sha256": "synthetic"})
        rust_common = subject.record("rust", "index", {"status": 200, "headers": {}, "sha256": "synthetic"})
        go_policy = subject.record("go", "multipart-range", {"status": 206, "headers": {}})
        rust_policy = subject.record("rust", "multipart-range", {"status": 416, "headers": {}})
        self.assertEqual(go_common["category"], "go-observation")
        self.assertEqual(go_policy["category"], "go-observation")
        self.assertEqual(go_policy["comparison_scope"], "rust-policy")
        counts = subject.compare_records({"index": go_common, "multipart-range": go_policy},
                                         {"index": rust_common, "multipart-range": rust_policy})
        self.assertEqual(counts["common-strict"], 1)
        self.assertEqual(counts["rust-policy"], 1)
        self.assertEqual(counts["go-observation"], 1)
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            with self.assertRaises(AssertionError):
                subject.compare_records({"index": go_common}, {"index": dict(rust_common, sha256="wrong")})
        failure = json.loads(output.getvalue())
        self.assertEqual(failure["case"], "index")
        self.assertEqual(failure["go_status"], 200)
        self.assertEqual(failure["rust_status"], 200)
        self.assertTrue(failure["body_evidence_diff"])
        self.assertEqual(failure["differing_headers"], [])
        self.assertNotIn("wrong", output.getvalue())
        report = {"counts": {"common-strict": 99}, "candidates": {}}
        with patch.object(subject, "write_report", side_effect=OSError("synthetic-sensitive")) as writer, \
             patch("sys.stdout", new_callable=io.StringIO) as output:
            with self.assertRaisesRegex(AssertionError, "original comparison"):
                try:
                    raise AssertionError("original comparison")
                except AssertionError:
                    subject.write_failed_report(Path("/synthetic/report"), report)
                    raise
        writer.assert_called_once()
        self.assertFalse(report["comparison_complete"])
        self.assertNotIn("counts", report)
        self.assertNotIn("synthetic-sensitive", output.getvalue())


class EvidenceTests(unittest.TestCase):
    def report(self, **changes):
        return dict({"event": "result", "mode": "complete", "status": 200, "headers": {}, "bytes": 3,
                     "fnv1a64": "0123456789abcdef", "prefix_hex": "616263", "complete": True,
                     "partial": False, "closed": True, "verified": True,
                     "local": "127.0.0.1:43210", "peer": "127.0.0.1:18093"}, **changes)

    def test_probe_full_evidence_requires_full_exact_body_and_wire_owner(self):
        subject.validate_probe_report(self.report(), mode="complete", expected_bytes=3)
        for changes in [{"bytes": 0}, {"bytes": 2}, {"complete": False}, {"verified": False}, {"peer": "192.0.2.1:80"}, {"local": ""}, {"fnv1a64": "bad"}, {"prefix_hex": "zz"}, {"partial": True}]:
            with self.subTest(changes=changes), self.assertRaises(AssertionError):
                subject.validate_probe_report(self.report(**changes), mode="complete", expected_bytes=3)

    def test_partial_and_hold_accept_large_metadata_without_claiming_success(self):
        for mode in ["partial", "hold"]:
            value = self.report(mode=mode, complete=False, partial=mode == "partial", verified=False)
            subject.validate_probe_report(value, mode=mode, expected_bytes=subject.HOLD_BYTES)
            with self.assertRaises(AssertionError):
                subject.validate_probe_report(dict(value, verified=True), mode=mode, expected_bytes=subject.HOLD_BYTES)

    def test_hold_requires_real_wire_close_with_bounded_drain(self):
        value = self.report(mode="hold", bytes=32768, prefix_hex="61" * 256,
                            complete=False, partial=False, verified=False)
        subject.validate_probe_report(value, mode="hold", expected_bytes=subject.HOLD_BYTES)
        for change in [{"closed": False}, {"bytes": subject.STREAM_CAP + 1}, {"complete": True}]:
            with self.assertRaises(AssertionError):
                subject.validate_probe_report(dict(value, **change), mode="hold", expected_bytes=subject.HOLD_BYTES)

    def test_sentinel_zero_requires_ready_alive_and_no_accepts_or_requests(self):
        ready = {"event": "ready", "kind": "sentinel", "address": "127.0.0.1:18094"}
        subject.sentinel_is_lazy([ready], True)
        for events, alive in [([], True), ([ready], False), ([ready, {"event": "counts", "accepts": 1, "requests": 0}], True), ([ready, {"event": "counts", "accepts": 0, "requests": 1}], True)]:
            with self.assertRaises(AssertionError):
                subject.sentinel_is_lazy(events, alive)
        for counts in [{"accepts": False, "requests": 0}, {"accepts": 0, "requests": "0"},
                       {"accepts": -1, "requests": 0}, {"accepts": 33, "requests": 0}]:
            with self.assertRaises(AssertionError):
                subject.sentinel_is_lazy([ready, {"event": "counts", **counts}], True)


class CommandTests(unittest.TestCase):
    def test_go_only_does_not_require_rust_or_probe(self):
        args = subject.parse_arguments(["--go", "/synthetic/go", "--go-only", "--output", "/synthetic/report.json"])
        self.assertTrue(args.go_only)
        self.assertIsNone(args.rust)
        self.assertIsNone(args.probe)

    def test_comparison_requires_rust_and_device_requires_probe(self):
        with self.assertRaises(SystemExit):
            subject.parse_arguments(["--go", "/synthetic/go"])
        with self.assertRaises(SystemExit):
            subject.parse_arguments(["--go", "/synthetic/go", "--rust", "/synthetic/rust", "--device", "miwifi"])

    def test_candidate_launch_uses_explicit_runtime_directory_and_distinct_cwd(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            candidate = subject.Candidate("go", Path("/synthetic/go"), root, {"external-controller": "127.0.0.1:18093"})
            process = MagicMock()
            process.poll.return_value = None
            process.wait.return_value = 0
            with patch.object(subject.subprocess, "Popen", return_value=process) as launch, patch.object(candidate, "wait_ready"):
                candidate.__enter__()
                command = launch.call_args.args[0]
                self.assertEqual(command[command.index("-d") + 1], str(root / "run-go"))
                self.assertEqual(launch.call_args.kwargs["cwd"], root / "cwd-go")
                candidate.__exit__(None, None, None)
                process.terminate.assert_called_once()

    def test_candidate_readiness_failure_cleans_up_without_replacing_primary_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            candidate = subject.Candidate("rust", Path("/synthetic/rust"), Path(temporary), {"external-controller": "127.0.0.1:18093"})
            process = MagicMock()
            process.poll.return_value = None
            process.wait.return_value = 0
            with patch.object(subject.subprocess, "Popen", return_value=process), patch.object(candidate, "wait_ready", side_effect=AssertionError("primary readiness")):
                with self.assertRaisesRegex(AssertionError, "primary readiness"):
                    candidate.__enter__()
                process.terminate.assert_called_once()


class DeviceContractTests(unittest.TestCase):
    def test_private_namespace_setup_changes_only_loopback_state(self):
        namespace = MagicMock()
        subject.prepare_namespace(namespace)
        self.assertEqual(namespace.run.call_args_list, [unittest.mock.call(["ip", "link", "set", "lo", "up"])])

    def test_probe_spec_keeps_large_metadata_but_bounds_actual_read_and_prefix(self):
        spec = subject.probe_spec(18093, "GET", "/ui/hold.bin", mode="hold", expected_bytes=subject.HOLD_BYTES, release_file="/tmp/mihomo-rust-tproxy.synthetic/release")
        self.assertEqual(spec["address"], "127.0.0.1:18093")
        self.assertEqual(spec["expected_bytes"], subject.HOLD_BYTES)
        self.assertLessEqual(spec["max_body_bytes"], subject.STREAM_CAP)
        self.assertLessEqual(spec["prefix_bytes"], subject.CHUNK)
        self.assertLessEqual(spec["timeout_ms"], 30000)
        self.assertEqual(spec["headers"], [])

    def test_remote_functional_request_runs_exactly_once_and_preserves_failure(self):
        namespace, device = MagicMock(), MagicMock()
        namespace.device = device
        failed = subject.subprocess.CompletedProcess([], 7, "", "synthetic secret must not surface")
        with patch.object(subject.tun, "foreground", return_value=failed) as foreground:
            with self.assertRaisesRegex(AssertionError, "UI probe failed"):
                subject.remote_request(namespace, "/tmp/mihomo-rust-tproxy.synthetic", subject.probe_spec(18093, "GET", "/ui/"), [], [], "one")
        self.assertEqual(foreground.call_count, 1)
        argv = foreground.call_args.args[1]
        self.assertEqual(argv[0], "/tmp/mihomo-rust-tproxy.synthetic/probe")
        self.assertEqual(argv[1:3], ["request", "--request"])
        self.assertIsNone(foreground.call_args.kwargs.get("role"))

    def test_normalization_keeps_wire_integrity_and_exact_selected_cors(self):
        report = {"status": 200, "headers": {"content-type": "text/css; charset=utf-8", "access-control-allow-origin": subject.ORIGIN,
                                               "set-cookie": "synthetic-sensitive", "connection": "close"},
                  "bytes": 3, "prefix_hex": "616263", "fnv1a64": "0123456789abcdef", "complete": True}
        value = subject.normalize_remote(report)
        self.assertEqual(value["body_hex"], "616263")
        self.assertEqual(value["fnv1a64"], report["fnv1a64"])
        self.assertEqual(value["headers"]["access-control-allow-origin"], subject.ORIGIN)
        self.assertNotIn("set-cookie", value["headers"])
        self.assertNotIn("connection", value["headers"])
        partial = subject.normalize_remote(dict(report, bytes=subject.LARGE_BYTES, prefix_hex="616263"))
        self.assertNotIn("body_hex", partial)

    def test_kernel_readiness_requires_exact_loopback_port_state_and_owned_inode(self):
        header = "sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode"
        row = "0: 0100007F:46AD 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 123 1"
        self.assertTrue(subject.listener_owned(header + "\n" + row, "socket:[123]\n", 18093))
        self.assertFalse(subject.listener_owned(header + "\n" + row, "socket:[124]\n", 18093))
        self.assertFalse(subject.listener_owned(header + "\n" + row.replace(" 0A ", " 01 "), "socket:[123]\n", 18093))
        self.assertFalse(subject.listener_owned(header + "\n" + row.replace("0100007F", "00000000"), "socket:[123]\n", 18093))
        with self.assertRaises(AssertionError):
            subject.listener_owned(header + "\n" + row, "regular-file-path\n", 18093)

    def test_device_pure_check_occupies_both_ports_and_never_downloads_or_creates_assets(self):
        namespace = MagicMock()
        guards = [(MagicMock(), "url-log"), (MagicMock(), "api-log"), (MagicMock(), "mixed-log")]
        records, processes, logs = {}, [], []
        result = subject.subprocess.CompletedProcess([], 0, "synthetic success", "")
        with patch.object(subject, "remote_sentinel_start", side_effect=guards) as sentinels, \
             patch.object(subject, "remote_sentinel_counts", return_value={"accepts": 0, "requests": 0}) as counts, \
             patch.object(subject, "remote_config", return_value="/tmp/mihomo-rust-tproxy.synthetic/pure") as config, \
             patch.object(subject.tun, "foreground", return_value=result) as foreground, \
             patch.object(subject, "stop_owned") as stop, patch("sys.stdout", new_callable=io.StringIO):
            subject.device_check_config(namespace, "/tmp/mihomo-rust-tproxy.synthetic", "rust", records, processes, logs)
        self.assertEqual([call.kwargs.get("port", 18094) for call in sentinels.call_args_list], [18094, 18093, 18095])
        self.assertEqual(counts.call_count, 3)
        self.assertTrue(all(call.kwargs["lazy"] for call in counts.call_args_list))
        self.assertEqual(foreground.call_count, 1)
        self.assertEqual(foreground.call_args.args[1], ["/tmp/mihomo-rust-tproxy.synthetic/rust", "-t", "-d", "/tmp/mihomo-rust-tproxy.synthetic/pure"])
        self.assertEqual(foreground.call_args.args[4], [])  # Candidate text stays private.
        self.assertEqual(stop.call_count, 3)
        self.assertEqual(config.call_args.args[3]["external-ui"], "missing-assets")
        self.assertFalse(records["pure-config-check"]["ui_assets_created"])
        self.assertTrue(records["pure-config-check"]["occupied_ports_ignored"])

    def test_asset_upload_never_transfers_sparse_metadata_size_and_preserves_empty(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subject.build_assets(root)
            device = MagicMock()
            subject.upload_assets(device, root, "/tmp/mihomo-rust-tproxy.synthetic/assets")
            uploaded = [call.args[0] for call in device.upload.call_args_list]
            self.assertTrue(any(Path(path).name == "large.bin" for path in uploaded))
            self.assertFalse(any(Path(path).name in {"hold.bin", "zero.bin", "linked.txt"} for path in uploaded))
            self.assertTrue(all(0 < Path(path).stat().st_size <= subject.STREAM_CAP for path in uploaded))
            commands = "\n".join(call.args[0] for call in device.run.call_args_list)
            self.assertIn("count=0", commands)
            self.assertIn("seek=128", commands)
            self.assertIn("TZ=UTC", commands)
            self.assertIn("ln -s", commands)
            self.assertIn("zero.bin", commands)

    def test_cleanup_retains_identity_guards_and_preserves_primary_failure(self):
        namespace, first, second = MagicMock(), MagicMock(), MagicMock()
        first.stop.side_effect = RuntimeError("synthetic-sensitive")
        namespace.device.cleanup_ok = True
        with patch.object(subject.tun, "wait_namespace_empty") as empty, patch("sys.stdout", new_callable=io.StringIO) as output:
            subject.cleanup_namespace(namespace, [first, second], ["synthetic-safe-log"], original_failure=AssertionError("primary"))
            second.stop.assert_called_once()
            first.stop.assert_called_once()
            empty.assert_called_once_with(namespace)
            namespace.close.assert_called_once()
            self.assertFalse(namespace.device.cleanup_ok)
            self.assertNotIn("synthetic-sensitive", output.getvalue())
        with patch.object(subject.tun, "wait_namespace_empty"):
            with self.assertRaisesRegex(AssertionError, "UI fixture cleanup"):
                subject.cleanup_namespace(namespace, [first], [])


class StartupAndResourceTests(unittest.TestCase):
    def test_startup_matrix_covers_distinct_updater_and_serving_predicates(self):
        cases = {case["name"]: case for case in subject.startup_scenarios()}
        expected = {"all-empty", "url-alone", "named-base", "lazy-invalid-url", "name-alone",
                    "controller-disabled", "missing-updater", "empty-updater", "named-missing-updater", "disabled-missing-updater"}
        self.assertEqual(set(cases), expected)
        self.assertEqual(cases["named-base"]["ui_name"], "dashboard")
        self.assertEqual(cases["name-alone"]["ui_path"], "")
        self.assertFalse(cases["controller-disabled"]["controller"])
        self.assertTrue(all(cases[name]["active_download"] for name in expected if "updater" in name))
        self.assertFalse(cases["lazy-invalid-url"]["active_download"])

    def test_wire_drain_requires_real_eof_or_reset_and_retains_only_prefix(self):
        class Stream:
            def __init__(self, chunks):
                self.chunks = iter(chunks)
                self.sizes = []
            def recv(self, count):
                self.sizes.append(count)
                value = next(self.chunks)
                if isinstance(value, Exception):
                    raise value
                return value
        for ending in [b"", ConnectionResetError()]:
            stream = Stream([b"a" * 300, b"b" * 400, ending])
            value = subject.read_closed(stream, maximum=1024, prefix_bytes=17)
            self.assertEqual(value["bytes"], 700)
            self.assertEqual(value["prefix_hex"], "61" * 17)
            self.assertTrue(value["closed"])
            self.assertFalse(value["complete"])
            self.assertFalse(value["verified"])
            self.assertTrue(all(0 < count <= subject.CHUNK for count in stream.sizes))
        with self.assertRaises(AssertionError):
            subject.read_closed(Stream([b"x" * 1024, b"x"]), maximum=1024)
        with self.assertRaises(TimeoutError):
            subject.read_closed(Stream([TimeoutError()]), maximum=1024)

    def test_capacity_policy_requires_rust_503_and_rest_still_works(self):
        self.assertEqual(subject.capacity_result("go", 200, 200)["category"], "go-observation")
        self.assertEqual(subject.capacity_result("rust", 503, 200)["category"], "rust-policy")
        for label, status, rest in [("rust", 200, 200), ("rust", 503, 503), ("go", 503, 200)]:
            with self.assertRaises(AssertionError):
                subject.capacity_result(label, status, rest)


class FacilityBoundaryTests(unittest.TestCase):
    def test_native_total_budget_caps_each_operation_without_extending_on_progress(self):
        with patch.object(subject.time, "monotonic", return_value=100):
            with subject.native_budget(60):
                self.assertEqual(subject.bounded_deadline(5), 105)
                self.assertEqual(subject.bounded_deadline(999), 160)
                with patch.object(subject.time, "monotonic", return_value=159):
                    self.assertEqual(subject.bounded_deadline(30), 160)
                with patch.object(subject.time, "monotonic", return_value=161):
                    with self.assertRaises(AssertionError):
                        subject.bounded_deadline(5)
            self.assertEqual(subject.bounded_deadline(30), 130)

    def test_socket_absolute_deadline_is_rechecked_before_each_receive(self):
        with subject.DeadlineSocket(10) as stream:
            stream.settimeout = MagicMock()
            with patch.object(subject.time, "monotonic", side_effect=[8, 9.5, 10.1]):
                stream.arm()
                stream.arm()
                with self.assertRaises(AssertionError):
                    stream.arm()
            self.assertEqual([call.args[0] for call in stream.settimeout.call_args_list], [2, .5])
            with patch.object(stream, "arm", side_effect=AssertionError("deadline before receive")):
                with self.assertRaisesRegex(AssertionError, "deadline before receive"):
                    stream.recv_into(bytearray(1))

    def test_cleanup_budget_is_restored_on_success_and_failure(self):
        device = MagicMock()
        device.deadline = 100
        def cleanup():
            self.assertEqual(device.deadline, 240)
            return "cleaned"
        with patch.object(subject.time, "monotonic", return_value=150):
            self.assertEqual(subject.run_cleanup(device, cleanup), "cleaned")
            self.assertEqual(device.deadline, 100)
            with self.assertRaisesRegex(AssertionError, "primary"):
                subject.run_cleanup(device, lambda: (_ for _ in ()).throw(AssertionError("primary")))
            self.assertEqual(device.deadline, 100)

    def test_term_requires_live_identity_and_successful_real_signal(self):
        process = MagicMock()
        process.pid = 123
        process.alive.side_effect = [True, False]
        process.namespace.run.return_value.returncode = 0
        processes = [process]
        evidence = subject.terminate_candidate(process, processes)
        process.namespace.run.assert_called_once_with(["kill", "-TERM", "123"], check=False)
        self.assertTrue(evidence["term_sent"])
        self.assertFalse(evidence["exit_status_verified"])
        self.assertEqual(processes, [])
        dead = MagicMock()
        dead.alive.return_value = False
        with self.assertRaises(AssertionError):
            subject.terminate_candidate(dead, [dead])
        dead.namespace.run.assert_not_called()
        process.alive.side_effect = None
        process.alive.return_value = True
        process.namespace.run.return_value.returncode = 1
        with self.assertRaises(AssertionError):
            subject.terminate_candidate(process, [process])

    def test_sentinel_slow_drip_has_one_absolute_header_deadline(self):
        stream = MagicMock()
        stream.recv.return_value = b"G"
        with patch.object(subject.time, "monotonic", side_effect=[.1, 1.5, 2.1]):
            with self.assertRaises(TimeoutError):
                subject.read_sentinel_head(stream, 2)
        self.assertEqual(stream.recv.call_count, 2)

    def test_sentinel_shutdown_closes_active_stream_before_join(self):
        sentinel = subject.Sentinel()
        sentinel.listener, sentinel.thread, sentinel.active = MagicMock(), MagicMock(), MagicMock()
        sentinel.condition = subject.threading.Condition()
        sentinel.stopped = subject.threading.Event()
        sentinel.thread.is_alive.return_value = False
        active = sentinel.active
        sentinel.__exit__(None, None, None)
        active.shutdown.assert_called_once_with(subject.socket.SHUT_RDWR)
        active.close.assert_called_once()
        sentinel.thread.join.assert_called_once_with(3)

    def test_pending_readiness_file_is_optional_and_still_has_real_byte_cap(self):
        device = MagicMock()
        device.run.return_value.stdout = ""
        self.assertEqual(subject.read_ready_log(device, "/tmp/mihomo-rust-tproxy.synthetic/ready"), "")
        script = device.run.call_args.args[0]
        self.assertIn("test ! -f", script)
        self.assertIn("count=1", script)
        device.run.return_value.stdout = "x" * (subject.SMALL_CAP + 1)
        with self.assertRaises(AssertionError):
            subject.read_ready_log(device, "/tmp/mihomo-rust-tproxy.synthetic/ready")

    def test_child_output_is_bounded_and_overflow_child_is_reaped(self):
        spawned = []
        original = subject.subprocess.Popen
        def launch(*args, **kwargs):
            process = original(*args, **kwargs)
            spawned.append(process)
            return process
        with tempfile.TemporaryDirectory() as temporary, patch.object(subject.subprocess, "Popen", side_effect=launch):
            with self.assertRaises(AssertionError):
                subject.run_bounded_command([sys.executable, "-c", "import os; os.write(1, b'x' * 65537)"], Path(temporary), 10)
        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].poll())
        self.assertTrue(spawned[0].stdout.closed)


if __name__ == "__main__":
    unittest.main()
