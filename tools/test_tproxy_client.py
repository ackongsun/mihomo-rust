"""Unprivileged checks for the isolated TPROXY acceptance harness."""
import importlib.util
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "tproxy_interop_under_test", Path(__file__).with_name("tproxy_interop.py")
)
subject = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = subject
SPEC.loader.exec_module(subject)


def run_owned_shell(script, environment):
    # The session leader remains alive while its EXIT trap stops its own group
    # and reaps the direct child, including failures before the PID handoff.
    owned = '''fixture_child=
fixture_claimed=0
finish_fixture() {
 fixture_status=$?
 trap - EXIT
 trap '' TERM INT
 if test "$fixture_claimed" = 0; then fixture_child=${!:-}; fi
 kill -TERM -- "-$$" 2>/dev/null || :
 if test -n "$fixture_child"; then
  wait "$fixture_child" 2>/dev/null || :
 fi
 exit "$fixture_status"
}
trap finish_fixture EXIT
trap 'exit 143' TERM INT
''' + script + '''
fixture_child=$!
fixture_claimed=1
if wait "$fixture_child"; then fixture_status=0; else fixture_status=$?; fi
fixture_child=
exit "$fixture_status"
'''
    process = subprocess.Popen(["/bin/sh", "-s"], text=True, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=environment, start_new_session=True)
    try:
        output, errors = process.communicate(owned, timeout=3)
        return subprocess.CompletedProcess(process.args, process.returncode, output, errors)
    finally:
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.communicate(timeout=1)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()


def shell_diagnostics(result, child_log):
    def escaped(value):
        raw = value.encode("utf-8", errors="backslashreplace") if isinstance(value, str) else value
        return repr((raw or b"")[:4096])

    try:
        with child_log.open("rb") as stream:
            child = escaped(stream.read(4096))
    except FileNotFoundError:
        child = "<missing>"
    except OSError as error:
        child = "<unreadable> " + escaped(str(error))
    return (f"returncode={result.returncode} stdout={escaped(result.stdout)} "
            f"stderr={escaped(result.stderr)} child.log={child}")


class IsolationContractTests(unittest.TestCase):
    def test_spawn_preserves_actual_multiline_child_cmdline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mocks = f'''readlink() {{
 test "$#" = 1 && test "$1" = /proc/self/ns/net || return 1
 printf '%s\\n' 'net:[41]'
}}
ip() {{
test "$#" -ge 4 || exit 1
test "$1" = netns && test "$2" = exec && test "$3" = mh-tpx-12345678-r || exit 1
shift 3
if test "$#" = 3 && test "$1" = sh && test "$2" = -c; then
 test "$3" = {shlex.quote(subject.READ_NAMESPACE)} || exit 1
 printf '%s\\n' 'net:[42]'
else
 test "$1" = {shlex.quote(sys.executable)} || exit 1
 exec "$@"
fi
}}
'''
            recorded = root / "actual-argv.json"
            code = ("import json, pathlib, sys\n"
                    f"recorded = pathlib.Path({str(recorded)!r})\n"
                    "temporary = recorded.with_suffix('.tmp')\n"
                    "temporary.write_text(json.dumps(sys.orig_argv))\n"
                    "temporary.replace(recorded)\n")
            arguments = [sys.executable, "-c", code, "literal $(id); 'quoted value'"]
            script = subject.spawn_script("mh-tpx-12345678-r", 41, 42, arguments, str(root / "child.log"))
            result = run_owned_shell(mocks + script, dict(os.environ))
            diagnostic = shell_diagnostics(result, root / "child.log")
            self.assertEqual(result.returncode, 0, diagnostic)
            self.assertTrue(result.stdout.strip().isdecimal(), diagnostic)
            self.assertTrue(recorded.exists(), diagnostic)
            self.assertEqual(json.loads(recorded.read_text()), arguments)

    def test_shell_early_exit_reaps_started_background_child_and_preserves_status(self):
        for ending, status in [("false", 1), ("exit 7", 7), ("exit 0", 0)]:
            with self.subTest(ending=ending), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                ready, release, pidfile = root / "ready", root / "release", root / "child.pid"
                os.mkfifo(ready)
                os.mkfifo(release)
                code = ("import os, pathlib\n"
                        f"release = os.open({str(release)!r}, os.O_RDWR)\n"
                        f"pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid()))\n"
                        "print('ready', flush=True)\n"
                        "os.read(release, 1)\n")
                command = shlex.join([sys.executable, "-c", code])
                script = (f"set -eu\n{command} >{shlex.quote(str(ready))} 2>/dev/null </dev/null &\n"
                          f"IFS= read -r ready <{shlex.quote(str(ready))}\n"
                          "test \"$ready\" = ready\n"
                          "printf 'outer-out\\n'; printf 'outer-error\\n' >&2\n"
                          f"{ending}\n")
                try:
                    result = run_owned_shell(script, dict(os.environ))
                    self.assertEqual(result.returncode, status)
                    self.assertEqual(result.stdout, "outer-out\n")
                    self.assertEqual(result.stderr, "outer-error\n")
                    pid = int(pidfile.read_text())
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
                finally:
                    # Red tests release only this synthetic child's own FIFO;
                    # they never signal a possibly reused PID or process group.
                    try:
                        descriptor = os.open(release, os.O_WRONLY | os.O_NONBLOCK)
                    except OSError:
                        pass
                    else:
                        try:
                            os.write(descriptor, b"x")
                        finally:
                            os.close(descriptor)

    def test_shell_child_nonzero_status_and_stderr_are_preserved(self):
        code = "import sys; print('child-error', file=sys.stderr); sys.exit(9)"
        script = shlex.join([sys.executable, "-c", code]) + " &\n"
        result = run_owned_shell(script, dict(os.environ))
        self.assertEqual(result.returncode, 9)
        self.assertEqual(result.stderr, "child-error\n")

    def test_shell_failure_diagnostics_escape_and_bound_each_channel(self):
        with tempfile.TemporaryDirectory() as directory:
            child_log = Path(directory) / "child.log"
            child_log.write_bytes(b"\x00\xff" + b"c" * 4094 + b"child-tail")
            result = subprocess.CompletedProcess([], 1,
                                                 "\x00\n" + "o" * 4094 + "stdout-tail",
                                                 "\r\x1b" + "e" * 4094 + "stderr-tail")
            diagnostic = shell_diagnostics(result, child_log)
            for escaped in [r"\x00", r"\n", r"\r", r"\x1b", r"\xff"]:
                self.assertIn(escaped, diagnostic)
            for tail in ["child-tail", "stdout-tail", "stderr-tail", "\x00", "\r", "\x1b"]:
                self.assertNotIn(tail, diagnostic)
            self.assertIn("returncode=1", diagnostic)
            child_log.unlink()
            self.assertIn("child.log=<missing>", shell_diagnostics(result, child_log))

    def test_failed_shell_deadline_terminates_and_reaps_its_background_child(self):
        with tempfile.TemporaryDirectory() as directory:
            pidfile = Path(directory) / "child.pid"
            code = ("import os, pathlib, signal\n"
                    f"pathlib.Path({str(pidfile)!r}).write_text(str(os.getpid()))\n"
                    "signal.pause()\n")
            script = shlex.join([sys.executable, "-c", code]) + " </dev/null >/dev/null 2>&1 &\n"
            with self.assertRaises(subprocess.TimeoutExpired) as failure:
                run_owned_shell(script, dict(os.environ))
            self.assertEqual(failure.exception.timeout, 3)
            pid = int(pidfile.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_spawn_ignores_hup_before_backgrounding_and_quotes_arguments(self):
        payload = "$(id);`whoami`"
        script = subject.spawn_script("mh-tpx-12345678-r", 41, 42,
                                      ["/tmp/probe", "--value", payload], "/tmp/log file")
        lines = script.splitlines()
        self.assertIn("trap '' HUP", lines)
        self.assertNotIn("nohup", script)
        background = next(line for line in lines if line.endswith(" &"))
        self.assertLess(lines.index("trap '' HUP"), lines.index(background))
        command, redirection = background.split(" >", 1)
        self.assertEqual(shlex.split(command), ["ip", "netns", "exec", "mh-tpx-12345678-r", "/tmp/probe", "--value", payload])
        self.assertEqual(shlex.split(redirection), ["/tmp/log file", "2>&1", "</dev/null", "&"])
        self.assertIn("printf '%s\\n' $!", script)

    def test_missing_capabilities_report_the_specific_fixed_tool_name(self):
        script = subject.capability_script()
        self.assertNotIn("nohup", script)
        self.assertNotIn("stat ", script)
        self.assertIn("missing-tool:%s", script)
        self.assertIn('"$tool"', script)
        self.assertIn("exit 1", script)

    def test_namespace_commands_check_both_identity_and_production_separation(self):
        script = subject.namespace_script("mh-tpx-12345678-r", 41, 42, ["ip", "link", "set", "lo", "up"])
        self.assertIn("/proc/self/ns/net", script)
        self.assertIn("41", script)
        self.assertIn("42", script)
        self.assertEqual(shlex.split(script.splitlines()[-1]), ["ip", "netns", "exec", "mh-tpx-12345678-r", "ip", "link", "set", "lo", "up"])

    def test_production_or_unidentified_namespaces_are_never_mutated(self):
        for parent, child in [(41, 41), (0, 42), (41, 0), (41, -1)]:
            with self.assertRaises(subject.InteropError):
                subject.namespace_script("mh-tpx-12345678-r", parent, child, ["nft", "flush", "ruleset"])
        for name in ["", "default", "mh-tpx-x;id-r", "mh-tpx-12345678-r\n"]:
            with self.assertRaises(subject.InteropError):
                subject.namespace_script(name, 41, 42, ["ip", "link"])

    def test_readlink_namespace_identity_is_strict_without_stat(self):
        self.assertEqual(subject.parse_namespace_identity("net:[4026531840]\n"), 4026531840)
        for value in ["net:[0]", "net:[-1]", "net:[42bad]", "mnt:[42]", "42", "net:[42] garbage", " net:[42]", "net:[18446744073709551616]"]:
            with self.assertRaises(subject.InteropError):
                subject.parse_namespace_identity(value)
        script = subject.namespace_script("mh-tpx-12345678-r", 41, 42, ["ip", "link"])
        self.assertNotIn("stat ", script)
        self.assertIn("net:[41]", script)
        self.assertIn("net:[42]", script)
        self.assertIn("sh -c", script)

    def test_arguments_are_shell_quoted_as_individual_words(self):
        payload = "$(printf injected);`id`\nvalue"
        script = subject.namespace_script("mh-tpx-12345678-r", 41, 42, ["printf", "%s", payload])
        self.assertEqual(shlex.split(script[script.rfind("ip netns exec"):]), ["ip", "netns", "exec", "mh-tpx-12345678-r", "printf", "%s", payload])

    def test_host_and_private_directory_are_narrowly_validated(self):
        for value in ["miwifi", "root@192.0.2.1", "test-host"]:
            subject.validate_host(value)
        for value in ["-oProxyCommand=id", "host;id", "host\nnext"]:
            with self.assertRaises(subject.InteropError):
                subject.validate_host(value)
        subject.validate_directory("/tmp/mihomo-rust-tproxy.Ab12cd")
        for value in ["/tmp", "/", "/tmp/mihomo-rust-tproxy.x/../other", "/tmp/mihomo-rust-tproxy.x;id"]:
            with self.assertRaises(subject.InteropError):
                subject.validate_directory(value)


class MatrixContractTests(unittest.TestCase):
    def test_backend_return_routes_keep_the_socks_associate_relay_source(self):
        commands = subject.loopback_commands()
        expectations = subject.fib_expectations()
        for family, bits, relay, origin in [
                ("-4", "32", subject.RELAY_ORIGIN4, subject.ORIGIN4),
                ("-6", "128", subject.RELAY_ORIGIN6, subject.ORIGIN6)]:
            self.assertIn(["ip", family, "route", "add", "local", relay + "/" + bits,
                           "dev", "lo", "src", origin, "table", subject.BACKEND_TABLE], commands)
            self.assertIn((["ip", family, "route", "get", relay, "uid", str(subject.BACKEND_UID)], origin), expectations)

    def test_loopback_fib_uses_uid_preferred_sources_before_local_rule(self):
        commands = subject.loopback_commands()
        self.assertFalse(any("veth" in command for command in commands))
        for family, client, relay, origin in [
                ("-4", subject.CLIENT4, subject.RELAY_ORIGIN4, subject.ORIGIN4),
                ("-6", subject.CLIENT6, subject.RELAY_ORIGIN6, subject.ORIGIN6)]:
            self.assertIn(["ip", family, "rule", "del", "priority", "0", "lookup", "local"], commands)
            self.assertIn(["ip", family, "rule", "add", "priority", "100", "lookup", "local"], commands)
            self.assertIn(["ip", family, "rule", "add", "priority", "20", "uidrange", "61111-61111", "lookup", subject.CLIENT_TABLE], commands)
            self.assertIn(["ip", family, "rule", "add", "priority", "21", "uidrange", "61112-61112", "lookup", subject.BACKEND_TABLE], commands)
            self.assertIn(["ip", family, "rule", "add", "priority", "22", "uidrange", "0-0", "lookup", subject.ROOT_TABLE], commands)
            self.assertTrue(any(command[:4] == ["ip", family, "route", "add"] and "src" in command
                                and command[command.index("src") + 1] == client and subject.CLIENT_TABLE in command
                                for command in commands))
            self.assertTrue(any(command[:4] == ["ip", family, "route", "add"] and "src" in command
                                and command[command.index("src") + 1] == origin and subject.BACKEND_TABLE in command
                                for command in commands))
            self.assertTrue(any(command[:4] == ["ip", family, "route", "add"] and "src" in command
                                and command[command.index("src") + 1] == relay and subject.ROOT_TABLE in command
                                for command in commands))
            self.assertFalse(any(command[:4] == ["ip", family, "route", "replace"] for command in commands))
        self.assertEqual(len(subject.fib_expectations()), 9)
        self.assertEqual(subject.route_source("local 198.19.2.2 dev lo src 198.19.1.2 uid 61111\n"), subject.CLIENT4)
        for value in ["", "src 198.19.1.2 src 198.19.2.1", "src"]:
            with self.assertRaises(subject.InteropError):
                subject.route_source(value)

    def test_loopback_nft_intercepts_only_client_uid_and_keeps_wire_ports(self):
        rules = subject.loopback_nft_rules()
        self.assertIn("type route hook output", rules)
        self.assertIn("meta skuid 61111", rules)
        self.assertIn('iifname "lo"', rules)
        self.assertIn("meta mark " + subject.MARK, rules)
        self.assertIn("ip saddr " + subject.CLIENT4, rules)
        self.assertIn("ip6 saddr " + subject.CLIENT6, rules)
        self.assertIn("meta skuid { 0, 61112 }", rules)
        self.assertIn("udp dport 18081", rules)
        self.assertIn("udp dport 18082", rules)
        self.assertIn(":18181", rules)
        self.assertIn(":18182", rules)
        self.assertNotIn("flush ruleset", rules)
        self.assertEqual(sum("counter " + name + " {" in rules for name in subject.PATH_COUNTERS), 10)
        arguments = subject.origin_arguments("/tmp/probe", "ipv4", loopback=True)
        self.assertEqual(arguments[arguments.index("--udp-port") + 1], "18181")
        self.assertEqual(arguments[arguments.index("--udp-port2") + 1], "18182")
        client = subject.client_arguments("/tmp/probe", subject.Case("ipv4", "udp-repeat"))
        self.assertEqual(client[client.index("--udp-port") + 1], "18081")

    def test_uid_wrapper_allows_only_fixture_roles_and_fixed_executables(self):
        probe = "/tmp/mihomo-rust-tproxy.Ab12cd/probe"
        for role, arguments in [("client", [probe, "client", "--case", "udp-repeat"]),
                                ("backend", ["/tmp/mihomo-rust-tproxy.Ab12cd/go", "-d", "/tmp/mihomo-rust-tproxy.Ab12cd/go-backend"])]:
            wrapped = subject.uid_arguments(probe, role, arguments)
            self.assertEqual(wrapped, [probe, "as-user", "--role", role, "--", *arguments])
        for role, arguments in [("root", [probe, "client"]), ("client", ["/bin/sh"]),
                                ("client", [probe, "origin"]), ("backend", [probe, "client"]),
                                ("backend", ["/tmp/mihomo-rust-tproxy.Ab12cd/go", "-d", "/etc"])]:
            with self.assertRaises(subject.InteropError):
                subject.uid_arguments(probe, role, arguments)

    def test_each_family_has_real_tcp_and_udp_boundaries(self):
        cases = subject.matrix()
        for family in ["ipv4", "ipv6"]:
            names = {case.name for case in cases if case.family == family}
            self.assertTrue({"tcp-bulk", "tcp-server-first", "tcp-half-close", "udp-empty", "udp-large", "udp-repeat", "udp-two-targets", "udp-two-clients"} <= names)
        self.assertTrue(all(case.family == "ipv4" for case in cases if case.fake))
        self.assertTrue({"fake-tcp", "fake-alias", "unknown-fake-tcp", "unknown-fake-udp"} <= {case.name for case in cases})
        self.assertEqual(len(cases), 20)
        self.assertEqual(sum(case.name == "fake-tcp" for case in cases), 1)

    def test_direct_and_proxy_configs_exercise_rules_select_and_real_dns(self):
        for lane in ["direct", "proxy"]:
            config = json.loads(subject.candidate_config(lane))
            self.assertEqual(config["tproxy-port"], subject.TPROXY_PORT)
            self.assertTrue(config["allow-lan"])
            self.assertTrue(config["ipv6"])
            self.assertEqual(config["dns"]["nameserver"], [subject.ORIGIN4])
            self.assertEqual(config["dns"]["enhanced-mode"], "fake-ip")
            self.assertEqual(config["proxy-groups"][0]["type"], "select")
            self.assertEqual(config["proxy-groups"][0]["proxies"], ["DIRECT" if lane == "direct" else "backend"])
            self.assertEqual(config["rules"][-1], "MATCH,REJECT")
            self.assertTrue(any(rule.startswith("SRC-IP-CIDR,") for rule in config["rules"]))
            self.assertTrue(any(rule.startswith("DOMAIN,one.tproxy.test,") for rule in config["rules"]))
            self.assertIn("IP-CIDR,198.18.0.0/16,REJECT,no-resolve", config["rules"])
            self.assertFalse(config.get("profile", {}).get("store-fake-ip", False))
        with self.assertRaises(subject.InteropError):
            subject.candidate_config("unknown")

    def test_backend_uses_only_local_synthetic_literal_targets(self):
        config = json.loads(subject.backend_config())
        self.assertEqual(config["socks-port"], subject.BACKEND_PORT)
        self.assertEqual(config["rules"], ["MATCH,DIRECT"])
        self.assertEqual(config.get("tproxy-port", 0), 0)
        self.assertNotIn("external-controller", config)
        self.assertEqual(config["dns"], {
            "enable": True, "listen": "", "ipv6": True,
            "enhanced-mode": "normal", "nameserver": [subject.ORIGIN4],
            "use-hosts": False, "use-system-hosts": False,
        })
        self.assertEqual(json.loads(subject.candidate_config("proxy"))["dns"]["enhanced-mode"], "fake-ip")

    def test_nft_rules_are_scoped_to_synthetic_ingress_and_addresses(self):
        rules = subject.nft_rules()
        self.assertIn('iifname "rc0"', rules)
        self.assertIn("tproxy", rules)
        self.assertIn("tcp", rules)
        self.assertIn("udp", rules)
        self.assertIn(subject.ORIGIN4, rules)
        self.assertIn(subject.ORIGIN6, rules)
        self.assertNotIn("output", rules.lower())
        self.assertNotIn("flush ruleset", rules)


class EvidenceContractTests(unittest.TestCase):
    def test_all_loopback_kernel_path_counters_must_increase_per_lane(self):
        before = {name: 0 for name in subject.PATH_COUNTERS}
        after = {name: 1 for name in subject.PATH_COUNTERS}
        output = json.dumps({"nftables": [{"counter": {"name": name, "table": "tproxy_fixture", "family": "inet", "packets": value}}
                                          for name, value in after.items()]})
        self.assertEqual(subject.parse_path_counters(output), after)
        subject.check_path_counters(before, after)
        for name in subject.PATH_COUNTERS:
            with self.assertRaises(subject.InteropError):
                subject.check_path_counters(before, dict(after, **{name: 0}))
        with self.assertRaises(subject.InteropError):
            subject.parse_path_counters('{"nftables":[]}')
        with self.assertRaises(subject.InteropError):
            subject.parse_path_counters(output.replace('"packets": 1', '"packets": true', 1))

    def test_one_fixed_success_record_is_required(self):
        value = {"status": "passed", "case": "udp-repeat", "family": "ipv4", "packets": 3}
        self.assertEqual(subject.parse_evidence(json.dumps(value), "udp-repeat", "ipv4"), value)
        for output in ["", "{}", json.dumps(dict(value, status="failed")), json.dumps(dict(value, case="other")), json.dumps(value) + "\n" + json.dumps(value), "x" * (subject.MAX_EVIDENCE_BYTES + 1)]:
            with self.assertRaises(subject.InteropError):
                subject.parse_evidence(output, "udp-repeat", "ipv4")

    def test_unknown_fake_must_not_reach_either_origin(self):
        subject.check_origin_log('{"event":"udp","unknown":false}\n')
        for output in ['{"event":"udp","unknown":true}\n', "x" * (subject.MAX_LOG_BYTES + 1), "not json\n"]:
            with self.assertRaises(subject.InteropError):
                subject.check_origin_log(output)

    def test_go_alias_observations_cannot_be_mistaken_for_strict_success(self):
        value = {"status": "observed", "case": "fake-alias", "family": "ipv4",
                 "first_source": "198.18.0.4:18081", "second_source": "198.18.0.4:18081"}
        with self.assertRaises(subject.InteropError):
            subject.parse_evidence(json.dumps(value), "fake-alias", "ipv4")
        self.assertEqual(subject.parse_evidence(json.dumps(value), "fake-alias", "ipv4", observe_alias=True), value)
        for key, replacement in [("first_source", "198.19.2.2:18081"), ("second_source", "198.18.0.4:9")]:
            with self.assertRaises(subject.InteropError):
                subject.parse_evidence(json.dumps(dict(value, **{key: replacement})), "fake-alias", "ipv4", observe_alias=True)

    def test_alias_observation_mode_is_never_enabled_for_rust(self):
        case = subject.Case("ipv4", "fake-alias", True)
        for label in ["go", "rust"]:
            args = subject.client_arguments("/tmp/probe", case, candidate=label)
            self.assertEqual(args[args.index("--alias-policy") + 1], "observe" if label == "go" else "strict")

    def test_actual_origin_source_proves_direct_versus_proxy_lane(self):
        for family in ["ipv4", "ipv6"]:
            for lane in ["direct", "proxy"]:
                source = (subject.RELAY_ORIGIN4 if lane == "direct" else subject.ORIGIN4) if family == "ipv4" else (subject.RELAY_ORIGIN6 if lane == "direct" else subject.ORIGIN6)
                events = ([{"event": "tcp", "source": source}] * (4 if family == "ipv4" else 3)
                          + [{"event": "udp", "source": source}] * (11 if family == "ipv4" else 9))
                subject.check_origin_lane(events, lane, family)
                events[-1] = {"event": "udp", "source": "192.0.2.1"}
                with self.assertRaises(subject.InteropError):
                    subject.check_origin_lane(events, lane, family)
                with self.assertRaises(subject.InteropError):
                    subject.check_origin_lane(events[:-1], lane, family)

    def test_probe_args_have_explicit_finite_limits(self):
        arguments = subject.origin_arguments("/tmp/probe", "ipv4")
        self.assertIn("--max-requests", arguments)
        self.assertIn("--duration-seconds", arguments)
        self.assertIn("--max-connections", arguments)
        self.assertEqual(arguments[arguments.index("--dns-port") + 1], "53")
        arguments = subject.origin_arguments("/tmp/probe", "ipv6")
        self.assertEqual(arguments[arguments.index("--dns-port") + 1], "0")

    def test_kernel_resource_samples_are_bounded_and_must_be_numeric(self):
        self.assertEqual(subject.kernel_number("Name:\tgo\nVmRSS:\t1234 kB\n", "VmRSS"), 1234)
        for text in ["", "VmRSS: unknown\n", "VmRSS: -1 kB\n", "x" * 65537]:
            with self.assertRaises(subject.InteropError):
                subject.kernel_number(text, "VmRSS")


if __name__ == "__main__":
    unittest.main()
