#!/usr/bin/env python3
"""Test cross-build dispatch with temporary command stubs, never real Cargo."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
TARGET = "aarch64-unknown-linux-musl"


class CrossEntryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="mihomo-cross-stubs-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        for name, target in [("bash", "/bin/bash"), ("dirname", "/usr/bin/dirname"), ("tr", "/usr/bin/tr")]:
            (self.bin / name).symlink_to(target)
        self.record = self.directory / "cargo.json"
        self.environment = {
            "PATH": str(self.bin),
            "MIHOMO_OPENWRT_CACHE": str(self.directory / "cache"),
            "OPENWRT_TEST_RECORD": str(self.record),
            "OPENWRT_TEST_PRIVATE": "synthetic-env-value-must-not-be-printed",
        }
        self.tool("cargo", """
printf '%s\n' "$@" >"$OPENWRT_TEST_RECORD"
printf '__TOOLS__\n' >>"$OPENWRT_TEST_RECORD"
for variable in CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER CC_aarch64_unknown_linux_musl AR_aarch64_unknown_linux_musl CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER CC_x86_64_unknown_linux_musl AR_x86_64_unknown_linux_musl; do
    printf '%s=%s\n' "$variable" "${!variable-}" >>"$OPENWRT_TEST_RECORD"
done
exit "${OPENWRT_TEST_CARGO_EXIT:-0}"
""")
        self.tool("rustup", """
[[ "$*" == "target list --installed" ]] || exit 92
printf '%s\n' "${OPENWRT_TEST_TARGETS-aarch64-unknown-linux-musl}"
""")
        self.compiler = self.directory / "cache" / "clang-cc"
        self.compiler.parent.mkdir()
        self.write_tool(self.compiler, """
case "$*" in
  -dumpmachine) printf '%s\n' "${OPENWRT_TEST_MACHINE:-aarch64-openwrt-linux-musl}" ;;
  --version) ;;
  *) exit 91 ;;
esac
""")
        self.tool("llvm-ar", "[[ \"$*\" == --version ]]\n")

    def write_tool(self, path, body):
        path.write_text("#!/bin/bash\n" + body)
        path.chmod(0o755)

    def tool(self, name, body):
        self.write_tool(self.bin / name, body)

    def read_record(self):
        lines = self.record.read_text().splitlines()
        separator = lines.index("__TOOLS__")
        return {"arguments": lines[:separator],
                "toolchain": dict(line.split("=", 1) for line in lines[separator + 1:])}

    def run_entry(self, *arguments):
        result = subprocess.run(
            ["/bin/bash", str(ROOT / "build.sh"), "cross", *arguments],
            env=self.environment, capture_output=True, text=True, timeout=5,
        )
        self.assertNotIn(self.environment["OPENWRT_TEST_PRIVATE"], result.stdout + result.stderr)
        return result

    def test_default_target_uses_existing_wrapper_and_locked_release_binary(self):
        result = self.run_entry()
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.read_record()
        self.assertEqual(record["arguments"], [
            "build", "--locked", "--release", "--package", "mihomo", "--bin", "mihomo", "--target", TARGET,
        ])
        self.assertEqual(record["toolchain"]["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"], str(self.compiler))
        self.assertEqual(record["toolchain"]["CC_aarch64_unknown_linux_musl"], str(self.compiler))
        self.assertEqual(record["toolchain"]["AR_aarch64_unknown_linux_musl"], "llvm-ar")

    def test_explicit_target_and_standard_toolchain_environment_with_spaces(self):
        target = "x86_64-unknown-linux-musl"
        compiler = self.directory / "compiler with spaces"
        self.write_tool(compiler, self.compiler.read_text().split("\n", 1)[1])
        self.environment.update({
            "OPENWRT_TEST_TARGETS": target,
            "OPENWRT_TEST_MACHINE": "x86_64-linux-musl",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER": str(compiler),
            "CC_x86_64_unknown_linux_musl": str(compiler),
            "AR_x86_64_unknown_linux_musl": str(self.bin / "llvm-ar"),
        })
        result = self.run_entry(target)
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.read_record()
        self.assertEqual(record["arguments"][-1], target)
        self.assertEqual(record["toolchain"]["CC_x86_64_unknown_linux_musl"], str(compiler))

    def test_cargo_failure_status_is_preserved(self):
        self.environment["OPENWRT_TEST_CARGO_EXIT"] = "37"
        self.assertEqual(self.run_entry().returncode, 37)
        self.assertTrue(self.record.exists())

    def test_missing_rust_target_fails_before_cargo(self):
        self.environment["OPENWRT_TEST_TARGETS"] = "aarch64-apple-darwin"
        result = self.run_entry()
        self.assertEqual(result.returncode, 2)
        self.assertIn("Rust target is not installed", result.stderr)
        self.assertFalse(self.record.exists())

    def test_missing_compiler_and_archiver_are_explicit_failures(self):
        self.compiler.unlink()
        result = self.run_entry()
        self.assertEqual(result.returncode, 2)
        self.assertIn("no existing OpenWrt wrapper", result.stderr)
        self.assertFalse(self.record.exists())
        self.setUp_archiver_case()
        result = self.run_entry()
        self.assertEqual(result.returncode, 2)
        self.assertIn("target AR variable", result.stderr)
        self.assertFalse(self.record.exists())

    def setUp_archiver_case(self):
        self.write_tool(self.compiler, "printf '%s\\n' aarch64-linux-musl\n")
        (self.bin / "llvm-ar").unlink()

    def test_host_compiler_is_rejected(self):
        self.environment["OPENWRT_TEST_MACHINE"] = "aarch64-apple-darwin"
        result = self.run_entry()
        self.assertEqual(result.returncode, 2)
        self.assertIn("C compiler target must match", result.stderr)
        self.assertFalse(self.record.exists())

    def test_missing_cargo_and_rustup_never_invoke_a_build(self):
        (self.bin / "cargo").unlink()
        self.assertIn("Cargo is unavailable", self.run_entry().stderr)
        self.tool("cargo", "exit 93\n")
        (self.bin / "rustup").unlink()
        self.assertIn("rustup is required", self.run_entry().stderr)
        self.assertFalse(self.record.exists())

    def test_invalid_or_extra_arguments_fail_without_echoing_them(self):
        for arguments in [("not-a-target",), ("secret\ninvalid",), (TARGET, "extra")]:
            result = self.run_entry(*arguments)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("secret", result.stderr)
            self.assertFalse(self.record.exists())


if __name__ == "__main__":
    unittest.main()
