"""TCP fixture readiness contracts; no process, socket, or real files are used."""
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import unittest
from unittest.mock import MagicMock, patch

import tcp_interop as subject


class MemoryFile:
    def __init__(self, files, name):
        self.files, self.name = files, name

    def write_text(self, text, **_):
        self.files[self.name] = text.encode()

    def exists(self):
        return self.name in self.files

    def is_file(self):
        return self.exists()

    def read_bytes(self):
        if not self.exists():
            raise FileNotFoundError(self.name)
        return self.files[self.name]


class MemoryDirectory:
    def __init__(self, files):
        self.files = files

    def __truediv__(self, name):
        return MemoryFile(self.files, name)

    def __str__(self):
        return "/synthetic-candidate"


class CandidateFixture:
    def __init__(self, *, listener=None, on_sleep=None):
        self.files = {}
        self.now = 0.0
        self.exitcode = None
        self.listener = listener or (lambda _: True)
        self.on_sleep = on_sleep or (lambda _: None)
        self.directory = MemoryDirectory(self.files)
        self.temporary = MagicMock()
        self.temporary.name = str(self.directory)
        self.process = MagicMock()
        self.process.returncode = None
        self.process.poll.side_effect = lambda: self.exitcode
        self.process.wait.return_value = 0
        self.connection = MagicMock()
        self.stack = ExitStack()

    def sleep(self, seconds):
        self.now += seconds
        if self.now > subject.START_TIMEOUT + 1:
            raise AssertionError("candidate exceeded its original startup deadline")
        self.on_sleep(self)

    def connect(self, *_args, **_kwargs):
        if not self.listener(self):
            raise ConnectionRefusedError("synthetic listener is not ready")
        return self.connection

    def __enter__(self):
        self.stack.enter_context(patch.object(subject, "Path", return_value=self.directory))
        self.stack.enter_context(patch.object(subject.tempfile, "TemporaryDirectory", return_value=self.temporary))
        self.popen = self.stack.enter_context(patch.object(subject.subprocess, "Popen", return_value=self.process))
        self.socket = self.stack.enter_context(patch.object(subject.socket, "create_connection", side_effect=self.connect))
        self.stack.enter_context(patch.object(subject.time, "monotonic", side_effect=lambda: self.now))
        self.sleeper = self.stack.enter_context(patch.object(subject.time, "sleep", side_effect=self.sleep))
        return self

    def __exit__(self, *_):
        self.stack.close()

    def candidate(self, **kwargs):
        return subject.Candidate("synthetic", Path("/unused"), 12001, "rules: [MATCH,DIRECT]\n", **kwargs)


class CandidateReadinessTests(unittest.TestCase):
    def test_open_listener_does_not_pass_before_post_up_marker(self):
        def publish_marker(fixture):
            fixture.files["candidate.ready"] = b"ready"

        with CandidateFixture(on_sleep=publish_marker) as fixture:
            with fixture.candidate(go_ready=True):
                self.assertGreaterEqual(fixture.now, 0.02)
                self.assertEqual(fixture.files["candidate.ready"], b"ready")
            fixture.temporary.cleanup.assert_called_once()

    def test_marker_does_not_pass_before_listener_is_connectable(self):
        with CandidateFixture(listener=lambda fixture: fixture.now >= 0.04) as fixture:
            fixture.files["candidate.ready"] = b"ready"
            with fixture.candidate(go_ready=True):
                self.assertGreaterEqual(fixture.now, 0.04)
            self.assertGreaterEqual(fixture.socket.call_count, 2)

    def test_missing_marker_times_out_and_terminates_reaps_and_cleans(self):
        with CandidateFixture() as fixture:
            with self.assertRaises(AssertionError):
                fixture.candidate(go_ready=True).__enter__()
            self.assertGreaterEqual(fixture.now, subject.START_TIMEOUT)
            self.assertLess(fixture.now, subject.START_TIMEOUT + 0.1)
            fixture.process.send_signal.assert_called_once_with(signal.SIGTERM)
            fixture.process.wait.assert_called_once_with(timeout=subject.STOP_TIMEOUT)
            fixture.process.kill.assert_not_called()
            fixture.temporary.cleanup.assert_called_once()

    def test_process_exit_before_marker_still_reaps_and_cleans(self):
        with CandidateFixture() as fixture:
            fixture.exitcode = 7
            fixture.process.returncode = 7
            fixture.process.wait.return_value = 7
            with self.assertRaisesRegex(AssertionError, "exited"):
                fixture.candidate(go_ready=True).__enter__()
            fixture.process.send_signal.assert_not_called()
            fixture.process.wait.assert_called_once_with(timeout=subject.STOP_TIMEOUT)
            fixture.temporary.cleanup.assert_called_once()

    def test_marker_requires_exact_contents(self):
        def replace_marker(fixture):
            if fixture.now >= 0.04:
                fixture.files["candidate.ready"] = b"ready"

        with CandidateFixture(on_sleep=replace_marker) as fixture:
            fixture.files["candidate.ready"] = b"ready\n"
            with fixture.candidate(go_ready=True):
                self.assertGreaterEqual(fixture.now, 0.04)

    def test_default_listener_readiness_does_not_add_go_flag(self):
        with CandidateFixture() as fixture:
            with fixture.candidate():
                self.assertEqual(fixture.now, 0)
            self.assertEqual(fixture.popen.call_args.args[0], ["/unused", "-d", "/synthetic-candidate"])
            fixture.sleeper.assert_not_called()

    def test_go_ready_uses_explicit_post_up_and_sanitized_environment(self):
        contaminated = {"CLASH_POST_UP": "untrusted-command", "MIHOMO_CONFIG": "untrusted-config",
                        "HTTP_PROXY": "http://untrusted", "https_proxy": "http://untrusted",
                        "ALL_PROXY": "socks5://untrusted", "PRESERVED": "synthetic"}
        with patch.dict(os.environ, contaminated, clear=True), CandidateFixture() as fixture:
            fixture.files["candidate.ready"] = b"ready"
            with fixture.candidate(go_ready=True):
                pass
            invocation = fixture.popen.call_args
            self.assertEqual(invocation.args[0], ["/unused", "-d", "/synthetic-candidate",
                                                  "-post-up", "printf ready > candidate.ready"])
            self.assertEqual(invocation.kwargs["env"], {"PRESERVED": "synthetic", "NO_PROXY": "*"})
            self.assertEqual(invocation.kwargs["cwd"], fixture.directory)


if __name__ == "__main__":
    unittest.main()
