"""Streaming upload checks against a controlled local shell, never SSH."""
import gzip
import hashlib
import importlib.util
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("device_upload_under_test", Path(__file__).with_name("tproxy_interop.py"))
subject = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = subject
SPEC.loader.exec_module(subject)
RUN = subprocess.run
TEMPORARY_FILE = tempfile.TemporaryFile


class ShellDevice(subject.Device):
    def __init__(self, root, *, remote_gzip=True, wrong_sha=False, probe_status=None):
        self.ssh = ["/bin/sh", "-c", "unused"]
        self.bin = root / "remote-bin"
        self.bin.mkdir()
        self.environment = {"PATH": str(self.bin)}
        self.wrong_sha, self.probe_status = wrong_sha, probe_status
        self.probes, self.hash_checks = 0, 0
        programs = {
            "cat": "import shutil,sys; shutil.copyfileobj(sys.stdin.buffer,sys.stdout.buffer,65536)\n",
            "chmod": "import os,sys; assert sys.argv[1]=='700'; os.chmod(sys.argv[2],0o700)\n",
        }
        if remote_gzip:
            programs["gzip"] = '''import gzip,sys
assert sys.argv[1:] == ["-dc"]
with gzip.GzipFile(fileobj=sys.stdin.buffer, mode="rb") as source:
    while True:
        chunk = source.read(65536)
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
'''
        for name, body in programs.items():
            program = self.bin / name
            program.write_text(f"#!{sys.executable}\n" + body)
            program.chmod(0o700)

    def run(self, script, *, check=True, timeout=30):
        if script == "command -v gzip >/dev/null 2>&1":
            self.probes += 1
            if self.probe_status is not None:
                return subprocess.CompletedProcess(script, self.probe_status, "", "")
            return RUN(["/bin/sh", "-c", script], env=self.environment,
                       text=True, capture_output=True, check=False, timeout=timeout)
        arguments = shlex.split(script)
        if arguments[0] == "sha256sum" and len(arguments) == 2:
            self.hash_checks += 1
            digest = hashlib.sha256()
            with Path(arguments[1]).open("rb") as source:
                for chunk in iter(lambda: source.read(65536), b""):
                    digest.update(chunk)
            value = "0" * 64 if self.wrong_sha else digest.hexdigest()
            return subprocess.CompletedProcess(script, 0, value + "  " + arguments[1] + "\n", "")
        raise AssertionError("unexpected simulated remote command")


class UploadTests(unittest.TestCase):
    def upload(self, device, source, destination, *, fail=False, expire=False):
        spools, inputs, wire, calls = [], [], bytearray(), []
        def temporary(*args, **kwargs):
            stream = TEMPORARY_FILE(*args, **kwargs)
            spools.append(stream)
            return stream
        def execute(arguments, **options):
            self.assertEqual(options["timeout"], 60)
            self.assertNotIn("input", options)
            stream = options["stdin"]
            self.assertTrue(hasattr(stream, "fileno"))
            inputs.append(stream)
            calls.append(arguments)
            self.assertEqual(stream.tell(), 0)
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                wire.extend(chunk)
            stream.seek(0)
            if expire:
                raise subprocess.TimeoutExpired(arguments, 60)
            if fail:
                return subprocess.CompletedProcess(arguments, 1, b"", b"synthetic receiver failure")
            return RUN(arguments, env=device.environment, **options)
        self.spools, self.inputs, self.wire, self.calls = spools, inputs, wire, calls
        with patch.object(subject.tempfile, "TemporaryFile", side_effect=temporary), \
                patch.object(subject.subprocess, "run", side_effect=execute), patch.object(subject, "emit") as emit:
            device.upload(source, str(destination))
        return emit.call_args.kwargs

    def test_gzip_wire_stream_restores_original_hash_and_executable_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, destination = root / "artifact with spaces", root / "remote ; literal"
            payload = (b"synthetic ELF fixture\0" * 8192) + bytes(range(256))
            source.write_bytes(payload)
            device = ShellDevice(root)
            event = self.upload(device, source, destination)
            self.assertEqual(destination.read_bytes(), payload)
            self.assertEqual(destination.stat().st_mode & 0o777, 0o700)
            self.assertLess(len(self.wire), len(payload))
            self.assertEqual(gzip.decompress(self.wire), payload)
            self.assertEqual(self.wire[4:8], b"\0" * 4)
            self.assertEqual(self.wire[3] & 8, 0)  # No original filename header.
            self.assertEqual(event["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(event["encoding"], "gzip")
            self.assertEqual(event["wire_bytes"], len(self.wire))
            self.assertIn("gzip -dc", self.calls[0][-1])
            self.assertEqual(device.hash_checks, 1)
            self.assertTrue(all(stream.closed for stream in self.spools + self.inputs))
            self.assertEqual(list(root.glob("*.gz")), [])

    def test_missing_remote_gzip_keeps_the_original_identity_upload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, destination = root / "artifact", root / "remote"
            payload = b"identity payload\0" * 128
            source.write_bytes(payload)
            event = self.upload(ShellDevice(root, remote_gzip=False), source, destination)
            self.assertEqual(destination.read_bytes(), payload)
            self.assertEqual(bytes(self.wire), payload)
            self.assertEqual(event["encoding"], "identity")
            self.assertEqual(event["wire_bytes"], len(payload))
            self.assertIn("cat >", self.calls[0][-1])
            self.assertEqual(self.spools, [])
            self.assertTrue(self.inputs[0].closed)

    def test_incompressible_payload_never_exceeds_original_wire_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, destination = root / "artifact", root / "remote"
            source.write_bytes(b"\x01")
            event = self.upload(ShellDevice(root), source, destination)
            self.assertEqual(event["encoding"], "identity")
            self.assertEqual(event["wire_bytes"], 1)
            self.assertEqual(destination.read_bytes(), b"\x01")
            self.assertTrue(all(stream.closed for stream in self.spools + self.inputs))

    def test_receiver_failure_propagates_and_closes_stdin_spool(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "artifact"
            source.write_bytes(b"compressible fixture\n" * 1024)
            device = ShellDevice(root)
            with self.assertRaisesRegex(subject.InteropError, "binary upload failed"):
                self.upload(device, source, root / "remote", fail=True)
            self.assertEqual(len(self.calls), 1)
            self.assertEqual(device.hash_checks, 0)
            self.assertTrue(self.spools and all(stream.closed for stream in self.spools + self.inputs))

    def test_wrong_original_sha_propagates_after_decompression_and_closes_spool(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "artifact"
            source.write_bytes(b"compressible fixture\n" * 1024)
            device = ShellDevice(root, wrong_sha=True)
            with self.assertRaisesRegex(subject.InteropError, "uploaded binary digest mismatch"):
                self.upload(device, source, root / "remote")
            self.assertEqual(device.hash_checks, 1)
            self.assertEqual(len(self.calls), 1)
            self.assertTrue(all(stream.closed for stream in self.spools + self.inputs))

    def test_upload_timeout_propagates_without_retry_and_closes_spool(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "artifact"
            source.write_bytes(b"compressible fixture\n" * 1024)
            device = ShellDevice(root)
            with self.assertRaises(subprocess.TimeoutExpired):
                self.upload(device, source, root / "remote", expire=True)
            self.assertEqual(len(self.calls), 1)
            self.assertEqual(device.hash_checks, 0)
            self.assertTrue(all(stream.closed for stream in self.spools + self.inputs))

    def test_compression_reads_source_only_in_bounded_chunks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, destination = root / "artifact", root / "remote"
            source.write_bytes(b"bounded compression\n" * 16384)
            resolved, original_open, reads = source.resolve(), Path.open, []
            class Reader:
                def __init__(self, file):
                    self.file = file
                def __enter__(self):
                    return self
                def __exit__(self, *error):
                    self.file.close()
                def read(self, size=-1):
                    if not 0 < size <= 65536:
                        raise AssertionError("unbounded artifact read")
                    reads.append(size)
                    return self.file.read(size)
                def __getattr__(self, name):
                    return getattr(self.file, name)
            def open_file(path, *arguments, **options):
                file = original_open(path, *arguments, **options)
                return Reader(file) if path.resolve() == resolved and arguments == ("rb",) else file
            with patch.object(Path, "open", open_file):
                event = self.upload(ShellDevice(root), source, destination)
            self.assertEqual(event["encoding"], "gzip")
            self.assertGreater(len(reads), 2)

    def test_capability_transport_failure_is_not_retried_as_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "artifact"
            source.write_bytes(b"fixture")
            device = ShellDevice(root, probe_status=255)
            with self.assertRaisesRegex(subject.InteropError, "remote gzip capability probe failed"):
                self.upload(device, source, root / "remote")
            self.assertEqual(device.probes, 1)
            self.assertEqual(self.calls, [])
            self.assertEqual(self.spools, [])

    def test_empty_and_oversized_artifacts_are_rejected_before_remote_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "artifact"
            device = ShellDevice(root)
            for size in [0, subject.MAX_BINARY_BYTES + 1]:
                with source.open("wb") as output:
                    output.truncate(size)
                with self.assertRaisesRegex(subject.InteropError, "64 MiB"):
                    self.upload(device, source, root / "remote")
                self.assertEqual(device.probes, 0)


if __name__ == "__main__":
    unittest.main()
