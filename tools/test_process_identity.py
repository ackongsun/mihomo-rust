"""Local shell identity checks; no SSH, privileges or real namespaces."""
import importlib.util
from contextlib import ExitStack
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location("identity_tun_under_test", Path(__file__).with_name("tun_interop.py"))
subject = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = subject
SPEC.loader.exec_module(subject)


def stat(start=100, state="S", cpu=0):
    return f"42 (a b) c) {state} " + " ".join([str(cpu)] * 18 + [str(start)] + ["0"] * 4) + "\n"


class BinaryCommandTests(unittest.TestCase):
    def device(self, local):
        device = (subject.LocalDevice if local else subject.shared.Device).__new__(
            subject.LocalDevice if local else subject.shared.Device)
        device.deadline = time.monotonic() + 30
        device.ssh = ["sh", "-s"]  # Controlled local subprocess, never SSH.
        return device

    def test_completed_process_preserves_raw_bytes_and_default_text(self):
        for local in [False, True]:
            with self.subTest(local=local):
                device = self.device(local)
                script = "printf 'a\\r\\n\\000\\377'; printf 'e\\r\\n' >&2"
                raw = device.run(script, binary=True)
                self.assertIsInstance(raw, subprocess.CompletedProcess)
                self.assertEqual((raw.stdout, raw.stderr, raw.returncode), (b"a\r\n\0\xff", b"e\r\n", 0))
                text = device.run("printf 'a\\r\\n'")
                self.assertEqual(text.stdout, "a\n")

    def test_binary_errors_still_raise_interop_error_and_check_false_returns_process(self):
        for local in [False, True]:
            with self.subTest(local=local):
                device = self.device(local)
                with self.assertRaises(subject.InteropError):
                    device.run("printf '\\377bad' >&2; exit 7", binary=True)
                result = device.run("exit 7", binary=True, check=False)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (7, b"", b""))


class ProcessIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.proc, self.programs = self.root / "proc", self.root / "bin"
        self.task = self.proc / "42"
        (self.task / "ns").mkdir(parents=True)
        self.programs.mkdir()
        (self.task / "exe").symlink_to("/tmp/private/probe")
        (self.task / "ns/net").symlink_to("net:[202]")
        self.argv = ["/tmp/private/probe", "arg with space", "\nscript\r\n", "", "tail"]
        self.expected = ("\0".join(self.argv) + "\0").encode()
        (self.task / "stat").write_text(stat())
        (self.task / "cmdline").write_bytes(self.expected)
        self.credentials(["61111"] * 8)
        self.program("readlink", '''if test "$1" = /proc/self/ns/net; then
 printf 'net:[%s]\\n' "$IDENTITY_NS"
else
 exec /usr/bin/readlink "$@"
fi
''')
        self.program("ip", '''test "$1:$2:$3" = netns:exec:mh-tpx-12345678-r
shift 3
IDENTITY_NS=${IDENTITY_CHILD:-202}
export IDENTITY_NS
exec "$@"
''')
        device = BinaryCommandTests().device(False)
        self.environment = ["env", "PATH=" + str(self.programs) + os.pathsep + os.environ["PATH"],
                            "IDENTITY_NS=101", "TASK_ROOT=" + str(self.proc)]
        device.ssh = [*self.environment, "sh", "-s"]
        self.device = device
        self.calls = []
        self.namespace = SimpleNamespace(name="mh-tpx-12345678-r", parent=101, inode=202, device=device)
        def run(arguments, **options):
            self.calls.append((arguments, options))
            script = subject.shared.namespace_script(self.namespace.name, self.namespace.parent,
                                                      self.namespace.inode, arguments)
            script = script.replace("cd -P /proc/42", "cd -P " + shlex.quote(str(self.task)))
            return device.run(script, **options)
        self.namespace.run = run
        self.process = subject.OwnedProcess(self.namespace, 42, self.argv[0], "/tmp/log", self.argv, uid=61111)

    def program(self, name, body):
        path = self.programs / name
        path.write_text("#!/bin/sh\nset -eu\n" + body)
        path.chmod(0o700)

    def credentials(self, values):
        (self.task / "status").write_text("Name: probe\nUid: " + " ".join(values[:4]) + "\nGid: " + " ".join(values[4:]) + "\n")

    def race(self, action):
        self.program("dd", 'case "$1" in\nif=cmdline)\n /bin/dd "$@"\n ' + action
                     + '\n ;;\n*) exec /bin/dd "$@" ;;\nesac\n')

    def test_exact_binary_argv_and_one_guarded_call_per_alive(self):
        with patch.object(subject.shared.RemoteProcess, "alive", side_effect=AssertionError("extra identity RPC")):
            self.assertTrue(self.process.alive())
        self.assertEqual(self.process.argv, self.expected)
        self.assertEqual(self.process.started, "100")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][1], {"check": False, "binary": True})

    def test_parent_child_nonparent_and_actual_collector_namespace_are_guarded(self):
        for parent, child in [(999, 202), (101, 999), (101, 101)]:
            with self.subTest(parent=parent, child=child):
                self.namespace.parent, self.namespace.inode = parent, child
                if parent == child:
                    with self.assertRaises(subject.InteropError):
                        self.process.alive()
                else:
                    self.assertFalse(self.process.alive())
                self.assertIsNone(self.process.started)

    def test_all_uid_gid_fields_are_required(self):
        for column in range(8):
            with self.subTest(column=column):
                values = ["61111"] * 8
                values[column] = "0"
                self.credentials(values)
                self.assertFalse(self.process.alive())
                self.assertIsNone(self.process.started)

    def test_actual_collector_namespace_is_checked_after_preflight_guards(self):
        count = shlex.quote(str(self.root / "ip-count"))
        self.program("ip", f'''test "$1:$2:$3" = netns:exec:mh-tpx-12345678-r
shift 3
count=0
if test -f {count}; then read -r count < {count}; fi
count=$((count + 1))
printf '%s\\n' "$count" > {count}
IDENTITY_NS=202
if test "$count" = 3; then IDENTITY_NS=303; fi
export IDENTITY_NS
exec "$@"
''')
        self.assertFalse(self.process.alive())
        self.assertIsNone(self.process.started)
        self.assertEqual((self.root / "ip-count").read_text(), "3\n")

    def test_exe_target_namespace_and_cached_start_are_required(self):
        self.assertTrue(self.process.alive())
        for relative, wrong, expected in [("exe", "/tmp/foreign", self.argv[0]),
                                          ("ns/net", "net:[999]", "net:[202]")]:
            with self.subTest(relative=relative):
                path = self.task / relative
                path.unlink()
                path.symlink_to(wrong)
                self.assertFalse(self.process.alive())
                path.unlink()
                path.symlink_to(expected)
        (self.task / "stat").write_text(stat(101))
        self.assertFalse(self.process.alive())
        self.assertEqual(self.process.started, "100")

    def test_changed_crlf_empty_extra_argument_and_truncation_fail(self):
        for changed in [self.expected.replace(b"\r\n", b"\n"), self.expected.replace(b"\0\0", b"\0"),
                        self.expected + b"\0", self.expected[:-1]]:
            with self.subTest(changed=changed):
                (self.task / "cmdline").write_bytes(changed)
                self.assertFalse(self.process.alive())
                self.assertIsNone(self.process.started)

    def test_cwd_pin_prevents_lookup_of_replaced_numeric_pid(self):
        self.race('mv "$TASK_ROOT/42" "$TASK_ROOT/retired"\n mkdir "$TASK_ROOT/42"\n printf foreign > "$TASK_ROOT/42/stat"')
        self.assertTrue(self.process.alive())
        self.assertEqual((self.task / "stat").read_text(), "foreign")

    def test_post_read_exit_does_not_accept_already_emitted_argv(self):
        self.race("rm stat")
        self.assertFalse(self.process.alive())
        self.assertIsNone(self.process.started)

    def test_post_read_exe_namespace_credentials_and_start_change_fail(self):
        actions = ["rm exe; ln -s /tmp/foreign exe", "rm ns/net; ln -s 'net:[999]' ns/net",
                   "printf 'Uid: 61111 61111 61111 61111\\nGid: 0 0 0 0\\n' > status",
                   "printf '%s' '" + stat(101).rstrip() + "' > stat"]
        for action in actions:
            with self.subTest(action=action):
                self.temp.cleanup()
                self.setUp()
                self.race(action)
                self.assertFalse(self.process.alive())
                self.assertIsNone(self.process.started)

    def test_cpu_counter_change_preserves_start_identity(self):
        self.race("printf '%s' '" + stat(cpu=999).rstrip() + "' > stat")
        self.assertTrue(self.process.alive())
        self.assertEqual(self.process.started, "100")

    def test_dead_missing_oversized_and_malformed_stat_fail(self):
        for value in [stat(state="Z"), stat(state="X"), stat(state="x"), "malformed", "x" * 4097]:
            with self.subTest(value=value[:40]):
                (self.task / "stat").write_text(value)
                self.assertFalse(self.process.alive())
                self.assertIsNone(self.process.started)
        (self.task / "stat").unlink()
        self.assertFalse(self.process.alive())

    def test_corrupted_binary_envelopes_never_cache_identity(self):
        for output in [b"", b"42 (probe) S\0" + self.expected, b"43 (probe) S\0" + self.expected,
                       stat().encode() + b"\0" + self.expected + b"x"]:
            with self.subTest(output=output):
                self.namespace.run = Mock(return_value=subprocess.CompletedProcess([], 0, output))
                self.assertFalse(self.process.alive())
                self.assertIsNone(self.process.started)


class FailureObservationTests(unittest.TestCase):
    def test_only_relevant_origin_is_sampled_and_errors_remain_observations(self):
        first = SimpleNamespace(pid=42, spawned_at=10, alive=Mock(return_value=False))
        other = SimpleNamespace(pid=43, spawned_at=15, alive=Mock(side_effect=RuntimeError("identity transport failed")))
        with patch.object(subject.time, "monotonic", return_value=25):
            records = subject.failure_origin_evidence({"ipv4": first, "ipv6": other}, "ipv4")
            self.assertEqual(records, [{"family": "ipv4", "pid": 42,
                                        "elapsed_since_spawn_seconds": 15,
                                        "identity_verified_alive": False}])
            other.alive.assert_not_called()
            records = subject.failure_origin_evidence({"ipv6": other}, None)
        self.assertEqual(records[0]["identity_check_error"], "identity transport failed")

    def test_original_functional_failure_survives_diagnostic_failure(self):
        for broken_observation in [False, True]:
            with self.subTest(broken_observation=broken_observation), ExitStack() as patches:
                device = Mock(deadline=0, cleanup_ok=True)
                device.run.return_value = SimpleNamespace(stdout="net:[41]\n")
                namespace = SimpleNamespace(run=Mock(), close=Mock())
                registered = []
                def register(namespace, arguments, log, owned, **options):
                    process = SimpleNamespace(pid=50 + len(registered), spawned_at=10,
                                              alive=Mock(return_value=False), stop=Mock())
                    registered.append(process)
                    owned.append(process)
                    return process
                patches.enter_context(patch.object(subject.shared, "Namespace", return_value=namespace))
                patches.enter_context(patch.object(subject, "spawn", side_effect=register))
                for name in ["wait_origin", "wait_ready", "wait_tun", "check_fib", "resources", "wait_namespace_empty"]:
                    patches.enter_context(patch.object(subject, name))
                for name, result in [("base_commands", []), ("tun_route_commands", []), ("read_records", []),
                                     ("tun_counters", {}), ("tun_snapshot", None),
                                     ("matrix", [subject.shared.Case("ipv4", "tcp-bulk")])]:
                    patches.enter_context(patch.object(subject, name, return_value=result))
                original = subject.InteropError("original functional failure")
                patches.enter_context(patch.object(subject, "foreground", side_effect=original))
                emit = patches.enter_context(patch.object(subject, "emit"))
                if broken_observation:
                    patches.enter_context(patch.object(subject, "failure_origin_evidence",
                                                       side_effect=RuntimeError("diagnostic failed")))
                with self.assertRaises(subject.InteropError) as result:
                    subject.run_candidate(device, "/tmp/mihomo-rust-tproxy.Test123", "rust")
                self.assertIs(result.exception, original)
                if not broken_observation:
                    self.assertEqual(emit.call_args.kwargs["case"], "functional-failure-fixture-identities")
                    self.assertEqual(len(emit.call_args.kwargs["origins"]), 1)
                    registered[0].alive.assert_called_once()
                    registered[1].alive.assert_not_called()


if __name__ == "__main__":
    unittest.main()
