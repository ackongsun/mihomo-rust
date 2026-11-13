"""Unprivileged facility checks; these do not exercise a kernel TUN device."""
import importlib.util
import contextlib
import io
import ipaddress
import json
import os
from pathlib import Path
import select
import shlex
import signal
import socket
import sys
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from contextlib import ExitStack


SPEC = importlib.util.spec_from_file_location("tun_interop_under_test", Path(__file__).with_name("tun_interop.py"))
subject = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = subject
SPEC.loader.exec_module(subject)


class ConfigurationContractTests(unittest.TestCase):
    def test_cli_requires_a_private_timer_artifact(self):
        arguments = ["--ssh", "synthetic", "--go-binary", "/tmp/go", "--probe-binary", "/tmp/probe", "--go-only"]
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                subject.parse_arguments(arguments)
        parsed = subject.parse_arguments(arguments + ["--timeout-binary", "/tmp/timer"])
        self.assertEqual(parsed.timeout_binary, Path("/tmp/timer"))

    def test_rust_same_name_conflict_reaches_exclusive_device_creation(self):
        def changes(before, after, prefix=()):
            result = set()
            for key in before.keys() | after.keys():
                path = prefix + (key,)
                if isinstance(before.get(key), dict) and isinstance(after.get(key), dict):
                    result |= changes(before[key], after[key], path)
                elif before.get(key) != after.get(key):
                    result.add(path)
            return result
        for mtu in [1280, 9000]:
            for lane in ["direct", "proxy"]:
                for dns_lane in ["peer", "wildcard"]:
                    original = json.loads(subject.candidate_config(lane, dns_lane, mtu))
                    conflict = json.loads(subject.conflict_config(lane, dns_lane, mtu, "rust"))
                    self.assertEqual(changes(original, conflict), {("dns", "fake-ip-range"), ("ipv6",)})
                    self.assertIs(conflict["ipv6"], False)
                    self.assertEqual(conflict["tun"]["device"], original["tun"]["device"])
                    self.assertEqual(conflict["tun"]["mtu"], mtu)
                    self.assertNotIn("inet6-address", conflict["tun"])
                    old_network = ipaddress.ip_network(original["dns"]["fake-ip-range"], strict=False)
                    new_interface = ipaddress.ip_interface(conflict["dns"]["fake-ip-range"])
                    self.assertEqual(str(new_interface), "203.0.113.1/24")
                    self.assertFalse(old_network.overlaps(new_interface.network))
                    self.assertNotIn(ipaddress.ip_address(conflict["dns"]["nameserver"][0]), new_interface.network)
                    self.assertEqual(json.loads(subject.conflict_config(lane, dns_lane, mtu, "go")), original)

    def test_each_candidate_uses_full_tcp_udp_tun_without_route_automation(self):
        for lane in ["direct", "proxy"]:
            for dns_lane in ["peer", "wildcard"]:
                config = json.loads(subject.candidate_config(lane, dns_lane))
                tun = config["tun"]
                self.assertTrue(tun["enable"])
                self.assertEqual(tun["stack"], "mixed")
                self.assertEqual(tun["device"], subject.TUN_DEVICE)
                self.assertEqual(tun["mtu"], 9000)
                self.assertTrue(tun["disable-icmp-forwarding"])
                for option in ["auto-route", "auto-redirect", "auto-detect-interface", "strict-route", "gso"]:
                    self.assertIs(tun[option], False)
                self.assertEqual(tun["dns-hijack"], [] if dns_lane == "peer" else ["any:53"])
                self.assertTrue(config["ipv6"])
                self.assertEqual(config["dns"]["listen"], "")
                self.assertEqual(config["dns"]["nameserver"], [subject.shared.ORIGIN4])
                self.assertNotIn("tproxy-port", config)
                self.assertEqual(config["rules"][-1], "MATCH,REJECT")
                self.assertEqual(config["proxy-groups"][0]["proxies"], ["DIRECT" if lane == "direct" else "backend"])

    def test_unknown_lanes_are_rejected(self):
        for lane, dns_lane in [("unknown", "peer"), ("direct", "unknown")]:
            with self.assertRaises(subject.InteropError):
                subject.candidate_config(lane, dns_lane)

    def test_config_mtu_follows_both_supported_physical_boundaries(self):
        for mtu in [1280, 9000]:
            for lane in ["direct", "proxy"]:
                config = json.loads(subject.candidate_config(lane, "peer", mtu))
                self.assertEqual(config["tun"]["mtu"], mtu)
                self.assertEqual(config["tun"]["stack"], "mixed")
                self.assertEqual(config["tun"]["device"], subject.TUN_DEVICE)
                self.assertTrue(config["tun"]["disable-icmp-forwarding"])
                self.assertFalse(config["tun"]["auto-route"])
        for mtu in [True, 1279, 1500, 9001]:
            with self.assertRaises(subject.InteropError):
                subject.candidate_config("direct", "peer", mtu)

    def test_boundary_cli_requires_packet_helper_even_for_go_only(self):
        base = ["--ssh", "synthetic-host", "--go-binary", "/tmp/go", "--probe-binary", "/tmp/probe",
                "--timeout-binary", "/tmp/timer", "--go-only"]
        normal = subject.parse_arguments(base)
        self.assertEqual(normal.mtu, 9000)
        self.assertFalse(normal.boundary_only)
        with self.assertRaises(subject.InteropError):
            subject.parse_arguments(base + ["--boundary-only", "--mtu", "1280"])
        boundary = subject.parse_arguments(base + ["--boundary-only", "--mtu", "1280", "--packet-probe-binary", "/tmp/raw"])
        self.assertEqual(boundary.mtu, 1280)
        self.assertTrue(boundary.boundary_only)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                subject.parse_arguments(base + ["--mtu", "1500"])
        with self.assertRaises(subject.InteropError):
            subject.parse_arguments(["--ssh", "synthetic-host", "--go-binary", "/tmp/go", "--probe-binary", "/tmp/probe",
                                     "--timeout-binary", "/tmp/timer", "--rust-binary", "/tmp/rust"])

    def test_dns_targets_distinguish_peer_and_wildcard_in_both_families(self):
        self.assertEqual(subject.dns_address("ipv4", "peer"), "198.18.0.2:53")
        self.assertEqual(subject.dns_address("ipv6", "peer"), "[fdfe:dcba:9876::2]:53")
        self.assertEqual(subject.dns_address("ipv4", "wildcard"), "192.0.2.53:53")
        self.assertEqual(subject.dns_address("ipv6", "wildcard"), "[2001:db8:53::53]:53")


class NamespaceContractTests(unittest.TestCase):
    def test_loopback_origin_accept_local_is_limited_to_the_private_tun_for_both_candidates(self):
        for label in ["go", "rust"]:
            with self.subTest(candidate=label):
                device = Mock(deadline=time.monotonic() + 60, cleanup_ok=True)
                device.run.return_value = SimpleNamespace(stdout="net:[41]\n")
                namespace = SimpleNamespace(name="mh-tpx-12345678-r", parent=41, inode=42, device=device,
                                            run=Mock(return_value=SimpleNamespace(returncode=0, stdout="")), close=Mock())
                def register(namespace, arguments, log, owned, **options):
                    process = SimpleNamespace(stop=Mock())
                    owned.append(process)
                    return process
                with patch.object(subject.shared, "Namespace", return_value=namespace), \
                        patch.object(subject, "spawn", side_effect=register), patch.object(subject, "wait_origin"), \
                        patch.object(subject, "wait_ready"), patch.object(subject, "wait_tun"), \
                        patch.object(subject, "check_fib", side_effect=subject.InteropError("stop after interface setup")), \
                        patch.object(subject, "wait_namespace_empty"), patch.object(subject, "tun_snapshot", return_value=None):
                    with self.assertRaisesRegex(subject.InteropError, "stop after interface setup"):
                        subject.run_candidate(device, "/tmp/mihomo-rust-tproxy.Test123", label)
                commands = [call.args[0] for call in namespace.run.call_args_list]
                expected = ["sysctl", "-w", f"net.ipv4.conf.{subject.TUN_DEVICE}.accept_local=1"]
                self.assertEqual([command for command in commands if "accept_local" in " ".join(command)], [expected])
                position = commands.index(expected)
                self.assertEqual(commands[position - 1], ["sysctl", "-w", f"net.ipv4.conf.{subject.TUN_DEVICE}.rp_filter=0"])
                self.assertFalse(any("accept_local" in call.args[0] for call in device.run.call_args_list))
                namespace.close.assert_called_once()

    def test_required_tools_preflight_succeeds_without_a_system_timeout(self):
        script = subject.capability_script()
        loop = script[script.index("for tool in "):]
        tools = shlex.split(loop.splitlines()[0].split(" in ", 1)[1].split(";", 1)[0])
        self.assertNotIn("timeout", tools)
        with tempfile.TemporaryDirectory() as directory:
            for name in tools:
                executable = Path(directory) / name
                executable.write_text("#!/bin/sh\nexit 0\n")
                executable.chmod(0o700)
            result = subprocess.run(["/bin/sh", "-s"], input="set -eu\n" + loop + "printf '%s\\n' tools-passed\n",
                                    text=True, capture_output=True, env={"PATH": directory}, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "tools-passed\n")

    def test_tun_readiness_waits_for_complete_mtu_and_both_addresses(self):
        complete = {"mtu": 1280, "up": True, "addresses": [("inet", "198.18.0.1", 30), ("inet6", "fdfe:dcba:9876::1", 126)]}
        process = SimpleNamespace(alive=Mock(return_value=True))
        snapshots = [{"mtu": 1500, "addresses": []}, {"mtu": 1280, "up": True, "addresses": complete["addresses"][:1]},
                     dict(complete, up=False), complete]
        with patch.object(subject, "tun_snapshot", side_effect=snapshots) as read, patch.object(subject.time, "sleep"):
            self.assertEqual(subject.wait_tun(object(), True, process=process, mtu=1280), complete)
        self.assertEqual(read.call_count, 4)

    def test_tun_readiness_fails_immediately_when_owner_exits(self):
        process = SimpleNamespace(alive=Mock(side_effect=[True, False]))
        with patch.object(subject, "tun_snapshot", return_value={"mtu": 1280, "addresses": []}) as read, patch.object(subject.time, "sleep"):
            with self.assertRaisesRegex(subject.InteropError, "candidate exited"):
                subject.wait_tun(object(), True, process=process, mtu=1280)
        self.assertEqual(read.call_count, 1)

    def test_resolvectl_in_path_stops_before_other_capabilities_without_executing_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            resolver_called, uname_called = root / "resolver-called", root / "uname-called"
            for name, marker in [("resolvectl", resolver_called), ("uname", uname_called)]:
                stub = root / name
                stub.write_text(f"#!/bin/sh\nprintf called > '{marker}'\n")
                stub.chmod(0o700)
            result = subprocess.run(["/bin/sh", "-s"], input=subject.capability_script(),
                                    text=True, capture_output=True, env={"PATH": directory}, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertIn("resolvectl is available in inherited PATH", result.stderr)
            self.assertFalse(resolver_called.exists())
            self.assertFalse(uname_called.exists())

    def test_resolver_guard_allows_empty_path_without_accessing_real_services(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(["/bin/sh", "-s"],
                                    input="set -eu\n" + subject.resolver_guard_script() + "printf '%s\\n' guard-passed\n",
                                    text=True, capture_output=True, env={"PATH": directory}, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "guard-passed\n")
            self.assertEqual(result.stderr, "")

    def test_local_mode_rejects_non_linux_without_sudo_or_device_mutations(self):
        with patch.object(subject.sys, "platform", "darwin"):
            with self.assertRaises(subject.InteropError):
                subject.LocalDevice(60, Path("target/unused"))

    def test_base_topology_uses_only_loopback_and_uid_tables(self):
        commands = subject.base_commands()
        for family in ["-4", "-6"]:
            self.assertIn(["ip", family, "rule", "del", "priority", "0", "lookup", "local"], commands)
            self.assertIn(["ip", family, "rule", "add", "priority", "100", "lookup", "local"], commands)
            self.assertIn(["ip", family, "rule", "add", "priority", "20", "uidrange", "61111-61111", "lookup", subject.shared.CLIENT_TABLE], commands)
        text = json.dumps(commands)
        self.assertNotIn("veth", text)
        self.assertNotIn("nft", text)
        self.assertNotIn("tproxy", text)
        self.assertFalse(any("default" in command for command in commands))
        self.assertFalse(any(subject.TUN_DEVICE in command for command in commands))

    def test_only_client_table_routes_through_candidate_owned_tun(self):
        commands = subject.tun_route_commands()
        self.assertGreaterEqual(len(commands), 5)
        for command in commands:
            self.assertIn(subject.TUN_DEVICE, command)
            self.assertIn(subject.shared.CLIENT_TABLE, command)
            self.assertNotIn("local", command)
            self.assertNotIn("default", command)
            self.assertNotIn("replace", command)
            self.assertEqual(command[command.index("src") + 1], subject.shared.CLIENT4 if "-4" in command else subject.shared.CLIENT6)

    def test_shared_namespace_guard_refuses_parent_network_mutations(self):
        with self.assertRaises(subject.InteropError):
            subject.shared.namespace_script("mh-tpx-12345678-r", 41, 41, ["ip", "route", "add", "default"])
        script = subject.shared.namespace_script("mh-tpx-12345678-r", 41, 42, subject.tun_route_commands()[0])
        self.assertIn("net:[41]", script)
        self.assertIn("net:[42]", script)
        self.assertIn("ip netns exec", script)

    def test_tun_snapshot_does_not_depend_on_moving_packet_counters(self):
        document = [{"ifindex": 7, "ifname": subject.TUN_DEVICE, "mtu": 9000,
                     "stats64": {"rx": {"packets": 123}},
                     "addr_info": [{"family": "inet", "local": "198.18.0.1", "prefixlen": 30, "valid_life_time": 123}]}]
        first = subject.parse_tun_snapshot(json.dumps(document))
        document[0]["stats64"]["rx"]["packets"] += 10
        document[0]["addr_info"][0]["valid_life_time"] -= 1
        self.assertEqual(first, subject.parse_tun_snapshot(json.dumps(document)))
        document[0]["mtu"] = 1280
        self.assertNotEqual(first, subject.parse_tun_snapshot(json.dumps(document)))
        self.assertIsNone(subject.parse_tun_snapshot("[]"))
        with self.assertRaises(subject.InteropError):
            subject.parse_tun_snapshot(json.dumps(document * 2))

    def test_fib_must_inherit_or_match_the_selected_device_mtu(self):
        for mtu in [1280, 9000]:
            for record in [{"dev": subject.TUN_DEVICE}, {"dev": subject.TUN_DEVICE, "mtu": mtu},
                           {"dev": subject.TUN_DEVICE, "metrics": {"mtu": mtu}}]:
                subject.check_route_mtu(json.dumps([record]), mtu)
            for record in [{"dev": "lo"}, {"dev": subject.TUN_DEVICE, "mtu": 1500},
                           {"dev": subject.TUN_DEVICE, "metrics": {"mtu": True}}]:
                with self.assertRaises(subject.InteropError):
                    subject.check_route_mtu(json.dumps([record]), mtu)

    def test_process_start_time_parser_handles_comm_spaces_and_parentheses(self):
        fields = ["S"] + ["0"] * 18 + ["12345"] + ["0"] * 4
        self.assertEqual(subject.process_start_time("42 (a b) c) " + " ".join(fields)), "12345")
        for value in ["", "42 malformed", "42 (x) S", "42 (x) " + " ".join(["S"] + ["0"] * 19)]:
            with self.assertRaises(subject.InteropError):
                subject.process_start_time(value)

    def test_host_snapshot_drops_expiry_but_preserves_routes_and_rules(self):
        first = subject.canonical_network('{"dst":"default","expires":42,"table":100}')
        second = subject.canonical_network('{"dst":"default","expires":41,"table":100}')
        self.assertEqual(first, second)
        self.assertNotEqual(first, subject.canonical_network('{"dst":"default","table":101}'))

    def test_owner_write_failure_still_runs_inode_guarded_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            args = SimpleNamespace(evidence_dir=Path(directory) / "evidence", ssh="synthetic", timeout=60,
                                   go_only=True, rust_binary=None, packet_probe_binary=None, timeout_binary=Path("/tmp/timer"))
            device = Mock(deadline=time.monotonic() + 60, cleanup_ok=True)
            device.run.return_value = SimpleNamespace(stdout="/tmp/mihomo-rust-tproxy.Test123\n")
            device.write.side_effect = subject.InteropError("owner write failed")
            with patch.object(subject, "parse_arguments", return_value=args), patch.object(subject.shared, "Device", return_value=device), \
                    patch.object(subject, "host_network_snapshot", return_value=["synthetic"]), \
                    patch.object(subject, "directory_identity", return_value=77), \
                    patch.object(subject, "cleanup_directory") as cleanup, patch.object(subject, "emit"):
                with self.assertRaisesRegex(subject.InteropError, "owner write failed"):
                    subject.main()
            cleanup.assert_called_once()
            self.assertEqual(cleanup.call_args.args[1:3], ("/tmp/mihomo-rust-tproxy.Test123", 77))
            self.assertIs(cleanup.call_args.kwargs["owner_written"], False)

    def test_unestablished_or_foreign_directory_is_never_removed(self):
        directory = "/tmp/mihomo-rust-tproxy.Test123"
        for inode, metadata in [(None, "77 drwx------ 2 0 0 4096 Jan 1 00:00 " + directory),
                                (77, "78 drwx------ 2 0 0 4096 Jan 1 00:00 " + directory),
                                (77, "77 drwx------ 2 501 0 4096 Jan 1 00:00 " + directory),
                                (77, "77 drwxrwxrwx 2 0 0 4096 Jan 1 00:00 " + directory)]:
            device = Mock()
            device.run.return_value = SimpleNamespace(stdout=metadata)
            with self.assertRaises(subject.InteropError):
                subject.cleanup_directory(device, directory, inode, "token", owner_written=False)
            self.assertFalse(any("rm -rf" in call.args[0] for call in device.run.call_args_list))

    def test_root_owned_inode_can_be_removed_after_owner_write_failure(self):
        directory = "/tmp/mihomo-rust-tproxy.Test123"
        device = Mock()
        device.run.return_value = SimpleNamespace(stdout="77 drwx------ 2 0 0 4096 Jan 1 00:00 " + directory)
        subject.cleanup_directory(device, directory, 77, "token", owner_written=False)
        script = device.run.call_args.args[0]
        self.assertIn("pwd -P", script)
        self.assertIn("rm -rf", script)
        self.assertNotIn("/owner", script)


class TargetLifecycleTests(unittest.TestCase):
    def test_foreground_uses_uploaded_timer_and_preserves_shell_and_uid_identity(self):
        directory = "/tmp/mihomo-rust-tproxy.Test123"
        timer, probe = directory + "/timer", directory + "/probe"
        device = Mock()
        device.read_log.side_effect = ["synthetic-result\n", ""]
        namespace = SimpleNamespace(_tun_command_shell="/bin/busybox", _tun_timer=timer, device=device,
                                    run=Mock(return_value=SimpleNamespace(returncode=0, stdout="0\n")))
        process, processes, logs = SimpleNamespace(stop=Mock()), [], []
        captured = {}
        def register(namespace, arguments, log, owned, **options):
            captured.update(arguments=arguments, options=options)
            owned.append(process)
            return process
        with patch.object(subject, "spawn", side_effect=register):
            result = subject.foreground(namespace, [probe, "client", "--case", "tcp-bulk"],
                                        directory + "/case", processes, logs, timeout=30, role="client")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "synthetic-result\n")
        self.assertEqual(captured["arguments"][:2], ["/bin/sh", "-c"])
        self.assertEqual(captured["arguments"][4:8], [timer, "-k", "2", "30"])
        self.assertEqual(captured["arguments"][8:], [probe, "as-user", "--role", "client", "--", probe, "client", "--case", "tcp-bulk"])
        self.assertEqual(captured["options"]["expected_binary"], "/bin/busybox")
        self.assertEqual(namespace.run.call_count, 1)
        self.assertNotIn("command -v timeout", str(namespace.run.call_args))
        process.stop.assert_called_once()
        self.assertEqual(processes, [])

    def test_exit_status_is_published_atomically_after_complete_private_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            publishing, release = root / "publishing", root / "release"
            mover = root / "mv"
            mover.write_text(f"#!{sys.executable}\n" + f'''import os, pathlib, sys, time
source, destination = map(pathlib.Path, sys.argv[1:])
assert source.parent == destination.parent
pathlib.Path({str(publishing)!r}).write_text("ready")
deadline = time.monotonic() + 3
while not pathlib.Path({str(release)!r}).exists():
    if time.monotonic() >= deadline:
        raise SystemExit(1)
    time.sleep(0.01)
os.replace(source, destination)
''')
            mover.chmod(0o700)
            environment = dict(os.environ, PATH=directory + os.pathsep + os.environ.get("PATH", ""))
            process, helper_pid = self.start_supervisor(root, 1, environment=environment)
            try:
                # Separate the helper's deadline/reap from startup of the
                # Python mv stub; neither phase borrows the other's deadline.
                pending = root / "status.tmp"
                deadline = time.monotonic() + 3
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        if pending.read_text() == "124\n":
                            break
                    except FileNotFoundError:
                        pass
                    time.sleep(0.01)
                self.assertEqual(pending.read_text(), "124\n")
                ready = False
                deadline = time.monotonic() + 3
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        if publishing.read_text() == "ready":
                            ready = True
                            break
                    except FileNotFoundError:
                        pass
                    time.sleep(0.01)
                self.assertTrue(ready, "mv stub did not publish its complete ready record")
                self.assertTrue(publishing.exists())
                self.assertFalse((root / "status").exists())
                self.assertEqual((root / "status.tmp").read_text().strip(), "124")
                self.assertEqual((root / "status.tmp").stat().st_mode & 0o777, 0o600)
                release.touch()
                deadline = time.monotonic() + 2
                while not (root / "status").exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual((root / "status").read_text().strip(), "124")
                self.assertFalse((root / "status.tmp").exists())
                self.assertEqual((root / "status").stat().st_mode & 0o777, 0o600)
                self.assert_pid_gone(helper_pid)
            finally:
                release.touch()
                self.finish_supervisor(process)

    def test_fixture_timer_deadline_and_signal_exits_are_not_startup_failures(self):
        self.assertTrue({124, 137, 143} <= subject.TARGET_TIMEOUT_CODES)
        self.assertNotIn(1, subject.TARGET_TIMEOUT_CODES)

    def timeout_stub(self, root, *, fixture_hook="def fixture_hook(phase, child=None): pass"):
        timer = root / "timer"
        timer.write_text(f"#!{sys.executable}\n" + f'''import os, pathlib, signal, subprocess, sys
{fixture_hook}
child = None
stop_requested = False
def stop(signum, frame):
    global stop_requested
    stop_requested = True
    if child is None:
        return
    child.terminate()
    try:
        child.wait(timeout=2)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=2)
    raise SystemExit(128 + signum)
signal.signal(signal.SIGTERM, stop)
def create_child():
    created = subprocess.Popen(sys.argv[4:])
    fixture_hook("created-child", created)
    return created
fixture_hook("before-child")
child = create_child()
if stop_requested:
    stop(signal.SIGTERM, None)
fixture_hook("owned-child", child)
pidfile = pathlib.Path({str(root / "helper.pid")!r})
pending = pathlib.Path(str(pidfile) + ".tmp")
pending.write_text(str(child.pid))
os.replace(pending, pidfile)
try:
    raise SystemExit(child.wait(timeout=float(sys.argv[3])))
except subprocess.TimeoutExpired:
    child.kill()
    child.wait(timeout=2)
    raise SystemExit(124)
''')
        timer.chmod(0o700)
        return timer

    def timer_term_at_fixture_phase(self, phase):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ready_read, ready_write = os.pipe()
            release_read, release_write = os.pipe()
            process = None
            helper_pid = None
            helper_identity = None
            try:
                hook = f'''def fixture_hook(phase, child=None):
    if phase == "created-child":
        pathlib.Path({str(root / "fixture-created.pid")!r}).write_text(str(child.pid))
    if phase != {phase!r}:
        return
    import json, select
    os.write({ready_write}, (json.dumps({{"phase": phase, "helper_pid": child.pid if child else None}}) + "\\n").encode())
    if not select.select([{release_read}], [], [], 3)[0]:
        raise SystemExit("fixture phase was not released")
    if os.read({release_read}, 1) != b"x":
        raise SystemExit("fixture phase release closed")
    os.kill(os.getpid(), signal.SIGTERM)
'''
                timer = self.timeout_stub(root, fixture_hook=hook)
                helper = [sys.executable, "-c", "import time; time.sleep(30)", str(root / "private-helper")]
                process = subprocess.Popen([str(timer), "-k", "2", "20", *helper],
                                           pass_fds=(ready_write, release_read),
                                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                os.close(ready_write)
                ready_write = None
                os.close(release_read)
                release_read = None
                self.assertTrue(select.select([ready_read], [], [], 3)[0], "timer did not reach fixture phase")
                record = json.loads(os.read(ready_read, 4096))
                self.assertEqual(record["phase"], phase)
                helper_pid = record["helper_pid"]
                if helper_pid is not None:
                    helper_identity = self.fixture_process_identity(helper_pid)
                    self.assertIn(str(root / "private-helper"), helper_identity)
                self.assertFalse((root / "helper.pid").exists())
                os.write(release_write, b"x")
                self.assertEqual(process.wait(timeout=3), 143)
                if helper_pid is not None:
                    self.assert_pid_gone(helper_pid)
                published = root / "helper.pid"
                if published.exists():
                    self.assert_pid_gone(int(published.read_text()))
                created = root / "fixture-created.pid"
                if created.exists():
                    self.assert_pid_gone(int(created.read_text()))
            finally:
                for descriptor in (ready_read, ready_write, release_read, release_write):
                    if descriptor is not None:
                        os.close(descriptor)
                if process is not None:
                    self.finish_supervisor(process)
                    process.stderr.close()
                if helper_pid is None and (root / "fixture-created.pid").exists():
                    helper_pid = int((root / "fixture-created.pid").read_text())
                    observed = self.fixture_process_identity(helper_pid)
                    if str(root / "private-helper") in observed:
                        helper_identity = observed
                # Only the PID whose private argv and start identity were
                # observed at the barrier can be reclaimed after a red test.
                if helper_pid is not None and helper_identity:
                    if self.fixture_process_identity(helper_pid) == helper_identity:
                        os.kill(helper_pid, signal.SIGKILL)

    def fixture_process_identity(self, pid):
        result = subprocess.run(["ps", "-p", str(pid), "-o", "lstart=", "-o", "command="],
                                capture_output=True, text=True, timeout=1, check=False)
        return result.stdout.strip()

    def test_fixture_timer_term_before_child_creation_reaps_any_child(self):
        self.timer_term_at_fixture_phase("before-child")

    def test_fixture_timer_term_during_child_creation_reaps_unpublished_child(self):
        self.timer_term_at_fixture_phase("created-child")

    def test_fixture_timer_term_after_child_assignment_reaps_unpublished_child(self):
        self.timer_term_at_fixture_phase("owned-child")

    def start_supervisor(self, root, timeout, *, environment=None):
        pidfile = root / "helper.pid"
        helper = [sys.executable, "-c", "import time; time.sleep(30)", str(pidfile)]
        script = subject.target_command_script(str(root / "stdout"), str(root / "stderr"), str(root / "status"))
        started = time.monotonic()
        process = subprocess.Popen(["/bin/sh", "-c", script, "synthetic-owner", str(self.timeout_stub(root)), "-k", "2", str(timeout), *helper], env=environment)
        try:
            deadline = time.monotonic() + 3
            while not pidfile.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(pidfile.exists())
            return process, int(pidfile.read_text())
        except BaseException as error:
            before = self.fixture_startup_diagnostics(root, process, started)
            try:
                self.finish_supervisor(process)
            finally:
                after = self.fixture_startup_diagnostics(root, process, started, before["owned_pids"])
                details = json.dumps({"before_cleanup": before, "after_cleanup": after}, sort_keys=True)
                if isinstance(error, AssertionError):
                    error.args = (str(error) + "\nTUN fixture startup diagnostics: " + details,)
                else:
                    error.add_note("TUN fixture startup diagnostics: " + details)
            raise

    def fixture_bounded_command(self, arguments, *, limit=32768):
        process = subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        output = bytearray()
        deadline = time.monotonic() + 1
        try:
            while len(output) < limit:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                    break
                chunk = os.read(process.stdout.fileno(), min(4096, limit - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
            process.wait(timeout=1)
        return output.decode(errors="replace")

    def fixture_startup_diagnostics(self, root, process, started, owned_pids=None):
        result = {"elapsed_seconds": time.monotonic() - started, "poll": process.poll(),
                  "owned_pids": list(owned_pids or [process.pid]), "files": {}}
        for name in ("stdout", "stderr", "status", "status.tmp", "helper.pid", "helper.pid.tmp"):
            try:
                with (root / name).open("rb") as stream:
                    content = stream.read(4097)
                result["files"][name] = {"text": content[:4096].decode(errors="replace"),
                                         "truncated": len(content) > 4096}
            except OSError as error:
                result["files"][name] = {"error": type(error).__name__}
        try:
            # Discover only PID/PPID edges globally; include command text only
            # for this supervisor and its descendants, capped at 64 PIDs.
            edges = []
            for line in self.fixture_bounded_command(["ps", "-axo", "pid=,ppid="]).splitlines():
                fields = line.split()
                if len(fields) == 2 and all(field.isdecimal() for field in fields):
                    edges.append(tuple(map(int, fields)))
            owned = set(result["owned_pids"])
            for _ in range(64):
                children = {pid for pid, parent in edges if parent in owned}
                additions = sorted(children - owned)[:64 - len(owned)]
                if not additions:
                    break
                owned.update(additions)
            result["owned_pids"] = sorted(owned)
            result["owned_processes"] = self.fixture_bounded_command(
                ["ps", "-p", ",".join(map(str, sorted(owned))), "-o", "pid=,ppid=,stat=,etime=,lstart=,command="],
                limit=8192)
        except (OSError, subprocess.SubprocessError) as error:
            result["process_snapshot_error"] = type(error).__name__
        return result

    def test_fixture_startup_failure_preserves_bounded_evidence_before_directory_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            timer = root / "failed-timer"
            timer.write_text(f"#!{sys.executable}\n" + f'''import pathlib, sys
print("synthetic-startup-output" + "x" * 5000, flush=True)
print("synthetic-startup-error", file=sys.stderr, flush=True)
pathlib.Path({str(root / "helper.pid.tmp")!r}).write_text("incomplete-private-pid")
raise SystemExit(7)
''')
            timer.chmod(0o700)
            with patch.object(self, "timeout_stub", return_value=timer):
                with self.assertRaises(AssertionError) as raised:
                    self.start_supervisor(root, 20)
            diagnostic = json.loads(str(raised.exception).split("TUN fixture startup diagnostics: ", 1)[1])
            before, after = diagnostic["before_cleanup"], diagnostic["after_cleanup"]
            self.assertTrue(before["files"]["stdout"]["text"].startswith("synthetic-startup-output"))
            self.assertEqual(len(before["files"]["stdout"]["text"]), 4096)
            self.assertTrue(before["files"]["stdout"]["truncated"])
            self.assertEqual(before["files"]["stderr"]["text"], "synthetic-startup-error\n")
            self.assertEqual(before["files"]["helper.pid.tmp"]["text"], "incomplete-private-pid")
            self.assertEqual(before["files"]["status"]["text"], "7\n")
            self.assertIsNone(before["poll"])
            self.assertEqual(after["poll"], 143)
            self.assertGreaterEqual(before["elapsed_seconds"], 3)
            self.assertIn("owned_processes", before)
        self.assertIn("synthetic-startup-error", str(raised.exception))

    def assert_pid_gone(self, pid):
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def finish_supervisor(self, process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    def test_target_deadline_kills_helper_without_waiting_for_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process, pid = self.start_supervisor(root, 1)
            try:
                deadline = time.monotonic() + 3
                while not (root / "status").exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual((root / "status").read_text().strip(), "124")
                self.assert_pid_gone(pid)
                self.assertIsNone(process.poll())  # Identity handoff remains possible.
            finally:
                self.finish_supervisor(process)

    def test_supervisor_term_propagates_to_owned_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process, pid = self.start_supervisor(root, 20)
            try:
                process.terminate()
                self.assertEqual(process.wait(timeout=3), 143)
                self.assert_pid_gone(pid)
            finally:
                self.finish_supervisor(process)

    def test_supervisor_hold_supports_integer_only_sleep_and_reaps_it_on_term(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sleeping, fractional = root / "sleeping", root / "fractional"
            sleep = root / "sleep"
            sleep.write_text(f'''#!/bin/sh
case "$1" in *.*) printf rejected > '{fractional}'; exit 1 ;; esac
test "$1" = 1 || exit 1
printf '%s:%s\\n' "$$" "$1" > '{sleeping}.tmp'
mv '{sleeping}.tmp' '{sleeping}'
exec /bin/sleep "$1"
''')
            sleep.chmod(0o700)
            environment = dict(os.environ, PATH=directory + os.pathsep + os.environ.get("PATH", ""))
            process, helper_pid = self.start_supervisor(root, 1, environment=environment)
            try:
                # The helper deadline must finish before the hold child can
                # start. Observe that event before timing its startup phase.
                status = root / "status"
                deadline = time.monotonic() + 3
                while not status.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(status.exists(), "helper deadline did not publish status")
                self.assertEqual(status.read_text().strip(), "124")
                record = None
                deadline = time.monotonic() + 3
                while not fractional.exists() and process.poll() is None and time.monotonic() < deadline:
                    try:
                        value = sleeping.read_text()
                    except FileNotFoundError:
                        value = ""
                    parts = value.rstrip("\n").split(":")
                    if value.endswith("\n") and len(parts) == 2 and all(part.isdecimal() for part in parts):
                        record = parts
                        break
                    time.sleep(0.01)
                self.assertFalse(fractional.exists())
                self.assertIsNotNone(record, "hold child did not publish a complete sleep record")
                sleep_pid, argument = record
                self.assertEqual(argument, "1")
                self.assertIsNone(process.poll())
                self.assert_pid_gone(helper_pid)
                process.terminate()
                self.assertEqual(process.wait(timeout=3), 143)
                self.assert_pid_gone(int(sleep_pid))
            finally:
                self.finish_supervisor(process)

    def test_controller_deadline_retains_supervisor_for_outer_cleanup(self):
        processes, logs = [], []
        namespace = SimpleNamespace(_tun_command_shell="/bin/sh", _tun_timer="/tmp/mihomo-rust-tproxy.Test123/timer")
        namespace.run = Mock(side_effect=subject.InteropError("controller deadline"))
        process = SimpleNamespace(stop=Mock())
        def register(namespace, arguments, log, owned, **options):
            owned.append(process)
            return process
        with patch.object(subject, "spawn", side_effect=register):
            with self.assertRaisesRegex(subject.InteropError, "controller deadline"):
                subject.foreground(namespace, ["/tmp/probe", "client"], "/tmp/synthetic", processes, logs, timeout=1)
        self.assertEqual(processes, [process])
        self.assertEqual(len(logs), 3)

    def test_outer_cleanup_stops_registered_supervisor_after_controller_deadline(self):
        device = Mock(deadline=0, cleanup_ok=True)
        device.run.return_value = SimpleNamespace(stdout="net:[41]\n")
        namespace = SimpleNamespace(name="mh-tpx-12345678-r", parent=41, inode=42, device=device,
                                    _tun_command_shell="/bin/sh", _tun_timer="/tmp/mihomo-rust-tproxy.Test123/timer",
                                    run=Mock(side_effect=subject.InteropError("controller deadline")), close=Mock())
        registered = []
        def register(namespace, arguments, log, owned, **options):
            process = SimpleNamespace(stop=Mock())
            registered.append(process)
            owned.append(process)
            return process
        with patch.object(subject.shared, "Namespace", return_value=namespace), \
                patch.object(subject, "base_commands", return_value=[]), patch.object(subject, "spawn", side_effect=register), \
                patch.object(subject, "wait_origin"), patch.object(subject, "wait_namespace_empty") as empty, \
                patch.object(subject, "tun_snapshot", return_value=None):
            with self.assertRaisesRegex(subject.InteropError, "controller deadline"):
                subject.run_candidate(device, "/tmp/mihomo-rust-tproxy.Test123", "go")
        self.assertEqual(len(registered), 4)  # Two origins, backend, foreground supervisor.
        for process in registered:
            process.stop.assert_called_once()
        empty.assert_called_once_with(namespace)
        namespace.close.assert_called_once()

    def test_process_is_registerable_before_identity_io_and_rejects_pid_reuse(self):
        namespace = SimpleNamespace(run=Mock(), inode=202)
        process = subject.OwnedProcess(namespace, 42, "/tmp/probe", "/tmp/log", ["/tmp/probe", "client"])
        namespace.run.assert_not_called()
        def stat(start):
            return ("42 (probe) " + " ".join(["S"] + ["0"] * 18 + [str(start)]) + "\0/tmp/probe\0client\0").encode()
        namespace.run.side_effect = [SimpleNamespace(returncode=0, stdout=stat(100)),
                                     SimpleNamespace(returncode=0, stdout=stat(101))]
        self.assertTrue(process.alive())
        self.assertFalse(process.alive())
        self.assertEqual(namespace.run.call_count, 2)
        self.assertEqual(namespace.run.call_args.kwargs, {"check": False, "binary": True})
        self.assertEqual(process.started, "100")

    def test_namespace_drain_checks_from_parent_and_waits_for_target_watchdogs(self):
        device = Mock()
        device.run.side_effect = [SimpleNamespace(stdout="123\n"), SimpleNamespace(stdout="")]
        namespace = SimpleNamespace(name="mh-tpx-12345678-r", parent=41, inode=42, device=device)
        with patch.object(subject.time, "sleep"):
            subject.wait_namespace_empty(namespace)
        self.assertEqual(device.run.call_count, 2)
        script = device.run.call_args.args[0]
        self.assertIn("net:[41]", script)
        self.assertIn("net:[42]", script)
        self.assertEqual(script.splitlines()[-1], "ip netns pids mh-tpx-12345678-r")


class EvidenceContractTests(unittest.TestCase):
    def test_go_ipv6_fragment_kernel_writeback_is_a_negative_observation_only(self):
        payload = bytes((index * 17 + 3) % 251 for index in range(8192))
        record = {"event": "udp", "source": "fdfe:dcba:9876::1", "source_port": 41000,
                  "bytes": 8192, "hash": subject.payload_hash(payload), "unknown": False}
        for lane, expected in [("direct", subject.shared.RELAY_ORIGIN6), ("proxy", subject.shared.ORIGIN6)]:
            observation = subject.check_packet_origin([record], "udp-fragments", "ipv6", lane,
                                                       observed_failure=False, candidate="go")
            self.assertEqual(observation, {"outcome": "routing-bypass", "expected_source": expected,
                                           "actual_source": "fdfe:dcba:9876::1", "origin_packets": 1})
            with self.assertRaises(subject.InteropError):
                subject.check_packet_origin([record], "udp-fragments", "ipv6", lane,
                                            observed_failure=False, candidate="rust")
            routed = record | {"source": expected}
            self.assertIsNone(subject.check_packet_origin([routed], "udp-fragments", "ipv6", lane,
                                                         observed_failure=False, candidate="go"))

    def test_go_fragment_observation_rejects_other_sources_and_incomplete_payload_evidence(self):
        record = {"event": "udp", "source": "fdfe:dcba:9876::1", "source_port": 41000,
                  "bytes": 8192, "hash": subject.payload_hash(bytes((index * 17 + 3) % 251 for index in range(8192))),
                  "unknown": False}
        for replacement in [{"source": "fdfe:dcba:9876::3"}, {"source_port": True}, {"source_port": 0},
                            {"bytes": 8191}, {"hash": "0" * 16}, {"unknown": True}, {"status": "failed"}]:
            with self.assertRaises(subject.InteropError):
                subject.check_packet_origin([record | replacement], "udp-fragments", "ipv6", "direct",
                                            observed_failure=False, candidate="go")
        for records, family, failure in [([record, record], "ipv6", False), ([], "ipv6", False),
                                         ([record | {"source": "198.18.0.1"}], "ipv4", False),
                                         ([record], "ipv6", True)]:
            with self.assertRaises(subject.InteropError):
                subject.check_packet_origin(records, "udp-fragments", family, "direct",
                                            observed_failure=failure, candidate="go")

    def test_packet_runner_keeps_go_bypass_observed_and_excludes_reply_path_coverage(self):
        def run(candidate):
            records = {"ipv4": [], "ipv6": []}
            namespace = SimpleNamespace(run=Mock())
            emitted = []
            def foreground(_namespace, arguments, *_args, **_options):
                kind = arguments[1]
                family = "ipv6" if ":" in arguments[arguments.index("--source") + 1] else "ipv4"
                size = 8192 if kind == "udp-fragments" else 64
                digest = subject.payload_hash(bytes((index * 17 + 3) % 251 for index in range(size)))
                if kind == "udp-fragments":
                    source = subject.shared.RELAY_ORIGIN4 if family == "ipv4" else "fdfe:dcba:9876::1"
                    records[family].append({"event": "udp", "source": source, "source_port": 41000,
                                            "bytes": size, "hash": digest, "unknown": False})
                return subprocess.CompletedProcess(arguments, 0,
                                                   json.dumps({"event": kind + "-ok", "size": size,
                                                               "hash": "fnv1a64:" + digest}), "")
            with patch.object(subject, "foreground", side_effect=foreground), \
                    patch.object(subject, "read_records", side_effect=lambda _device, path: list(records[path])), \
                    patch.object(subject, "emit", side_effect=lambda **record: emitted.append(record)):
                coverage = subject.run_packet_cases(namespace, object(), "/tmp/packet-probe",
                                                    {family: family for family in records}, candidate,
                                                    "direct", "peer", [], [], "/tmp/case")
            return coverage, emitted
        covered, emitted = run("go")
        self.assertFalse(covered)
        self.assertEqual(len(emitted), 4)
        self.assertEqual(emitted[-1]["status"], "observed")
        self.assertEqual(emitted[-1]["category"], "go-baseline-observation")
        self.assertEqual(emitted[-1]["outcome"], "routing-bypass")
        with self.assertRaises(subject.InteropError):
            run("rust")

    def test_default_full_matrix_keeps_112_functional_attempts_per_candidate(self):
        self.assertEqual(subject.summary_counts(["go", "rust"], packet_probe=True, boundary_only=False), {
            "scope": "full", "cases_per_lane": 28, "functional_attempts": 224,
            "common_strict": 168, "rust_policy": 28, "go_baseline_observations": 32,
        })
        self.assertEqual(len(subject.matrix()), 24)

    def test_boundary_scope_adds_24_attempts_instead_of_replacing_full_scope(self):
        cases = subject.matrix(True)
        self.assertEqual([(case.family, case.name) for case in cases], [("ipv4", "tcp-bulk"), ("ipv6", "tcp-bulk")])
        self.assertEqual(subject.summary_counts(["go", "rust"], packet_probe=True, boundary_only=True), {
            "scope": "boundary-only", "cases_per_lane": 6, "functional_attempts": 48,
            "common_strict": 16, "rust_policy": 16, "go_baseline_observations": 20,
        })

    def test_over_mtu_reply_coverage_requires_successful_physical_boundary_run(self):
        unverified = subject.unverified_cases(True, {"go": {"over_mtu_replies_verified": False}, "rust": {"over_mtu_replies_verified": True}})
        self.assertIn("over-MTU-UDP-replies", unverified)
        completed = subject.unverified_cases(True, {"go": {"over_mtu_replies_verified": True}, "rust": {"over_mtu_replies_verified": True}})
        self.assertNotIn("over-MTU-UDP-replies", completed)
        self.assertIn("raw-fragment-overlap", completed)
        self.assertIn("IPv6-extension-headers", completed)

    def test_matrix_preserves_full_families_and_separates_go_observations(self):
        cases = subject.matrix()
        for family in ["ipv4", "ipv6"]:
            names = {case.name for case in cases if case.family == family}
            self.assertTrue({"tcp-bulk", "tcp-server-first", "tcp-half-close", "udp-large", "udp-repeat", "udp-two-targets", "udp-two-clients", "dns-udp", "dns-tcp", "udp-empty"} <= names)
        self.assertEqual(subject.category("go", "udp-empty"), "go-baseline-observation")
        self.assertEqual(subject.category("rust", "udp-empty"), "rust-policy")
        self.assertEqual(subject.category("go", "tcp-bulk"), "common-strict")
        self.assertEqual(subject.category("rust", "fake-alias"), "rust-policy")

    def test_known_go_empty_failure_is_observed_without_retry_or_fake_success(self):
        case = subject.shared.Case("ipv4", "udp-empty")
        result = subject.parse_result('{"status":"failed","reason":"client UDP reply missing"}', 1, case, "go")
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["case"], "udp-empty")
        with self.assertRaises(subject.InteropError):
            subject.parse_result('{"status":"failed","reason":"client UDP reply missing"}', 1, case, "rust")
        with self.assertRaises(subject.InteropError):
            subject.parse_result('{"status":"failed","reason":"wrong bytes"}', 1, case, "go")

    def test_success_requires_exact_case_family_bytes_and_packet_counts(self):
        case = subject.shared.Case("ipv4", "tcp-bulk")
        value = {"status": "passed", "case": case.name, "family": case.family, "bytes": 70001, "packets": 1}
        self.assertEqual(subject.parse_result(json.dumps(value), 0, case, "rust"), value)
        for replacement in [{"bytes": 70000}, {"packets": True}, {"family": "ipv6"}, {"status": "observed"}]:
            with self.assertRaises(subject.InteropError):
                subject.parse_result(json.dumps(dict(value, **replacement)), 0, case, "rust")
        with self.assertRaises(subject.InteropError):
            subject.parse_result(json.dumps(value), 1, case, "rust")

    def test_actual_origin_requires_exact_payload_hash_counts_and_lane_source(self):
        case = subject.shared.Case("ipv4", "udp-repeat")
        records = [{"event": event, "source": subject.shared.RELAY_ORIGIN4,
                    "source_port": 30001, "bytes": size, "hash": digest, "unknown": False}
                   for event, size, digest in subject.expected_origin(case)]
        subject.check_origin_case(records, case, "direct", observed_empty=False)
        for key, value in [("source", subject.shared.ORIGIN4), ("bytes", 999), ("hash", "0" * 16), ("source_port", 0), ("unknown", True)]:
            changed = [dict(record) for record in records]
            changed[0][key] = value
            with self.assertRaises(subject.InteropError):
                subject.check_origin_case(changed, case, "direct", observed_empty=False)
        with self.assertRaises(subject.InteropError):
            subject.check_origin_case(records + records[:1], case, "direct", observed_empty=False)

    def test_dns_cases_cannot_leak_to_application_origin(self):
        case = subject.shared.Case("ipv6", "dns-tcp")
        subject.check_origin_case([], case, "proxy", observed_empty=False)
        with self.assertRaises(subject.InteropError):
            subject.check_origin_case([{"event": "tcp"}], case, "proxy", observed_empty=False)

    def test_probe_arguments_keep_single_request_deadlines_and_dns_lane(self):
        for label in ["go", "rust"]:
            arguments = subject.client_arguments("/tmp/probe", subject.shared.Case("ipv6", "dns-tcp"), label, "wildcard")
            self.assertEqual(arguments[arguments.index("--dns-server") + 1], "[2001:db8:53::53]:53")
            self.assertEqual(arguments[arguments.index("--timeout-ms") + 1], "5000")
            self.assertNotIn("retry", " ".join(arguments))

    def test_packet_helper_success_has_exact_size_and_payload_digest(self):
        for kind, size in [("icmp", 64), ("udp-fragments", 8192)]:
            record = {"event": kind + "-ok", "size": size,
                      "hash": "fnv1a64:" + subject.payload_hash(bytes((index * 17 + 3) % 251 for index in range(size)))}
            self.assertEqual(subject.parse_packet_result(json.dumps(record), 0, kind, "rust")["status"], "passed")
            self.assertEqual(subject.parse_packet_result(json.dumps(record), 0, kind, "go")["status"], "observed")
            with self.assertRaises(subject.InteropError):
                subject.parse_packet_result(json.dumps(dict(record, size=0)), 0, kind, "rust")
            with self.assertRaises(subject.InteropError):
                subject.parse_packet_result(json.dumps(dict(record, hash="fnv1a64:" + "0" * 16)), 0, kind, "go")
            with self.assertRaises(subject.InteropError):
                subject.parse_packet_result(json.dumps(dict(record, size=float(size))), 0, kind, "rust")

    def test_only_actual_probe_failure_is_a_go_raw_observation(self):
        record = {"event": "probe-failed", "size": 0, "hash": ""}
        self.assertEqual(subject.parse_packet_result(json.dumps(record), 1, "icmp", "go")["outcome"], "probe-failed")
        with self.assertRaises(subject.InteropError):
            subject.parse_packet_result(json.dumps(record), 1, "icmp", "rust")
        for event in ["namespace-required", "invalid-arguments", "unsupported-platform"]:
            with self.assertRaises(subject.InteropError):
                subject.parse_packet_result(json.dumps(dict(record, event=event)), 1, "icmp", "go")

    def test_packet_arguments_bind_only_the_private_device_and_link_address(self):
        for family, source in [("ipv4", "198.18.0.1"), ("ipv6", "fdfe:dcba:9876::1")]:
            for kind in ["icmp", "udp-fragments"]:
                arguments = subject.packet_arguments("/tmp/packet-probe", kind, family)
                self.assertEqual(arguments[arguments.index("--device") + 1], subject.TUN_DEVICE)
                self.assertEqual(arguments[arguments.index("--source") + 1], source)
                self.assertEqual(arguments[arguments.index("--timeout-ms") + 1], "5000")
                self.assertEqual("--port" in arguments, kind == "udp-fragments")

    def test_raw_fragment_origin_requires_exact_pattern_and_source(self):
        record = {"event": "udp", "source": subject.shared.RELAY_ORIGIN6, "source_port": 12345,
                  "bytes": 8192, "hash": subject.payload_hash(bytes((index * 17 + 3) % 251 for index in range(8192))),
                  "unknown": False}
        subject.check_packet_origin([record], "udp-fragments", "ipv6", "direct", observed_failure=False)
        subject.check_packet_origin([], "udp-fragments", "ipv6", "direct", observed_failure=True)
        for bad in [dict(record, bytes=8191), dict(record, source=subject.shared.CLIENT6), dict(record, hash="0" * 16)]:
            with self.assertRaises(subject.InteropError):
                subject.check_packet_origin([bad], "udp-fragments", "ipv6", "direct", observed_failure=False)


class LaneOriginLifecycleTests(unittest.TestCase):
    def fixture(self, patches, *, failure=None, cleanup_failure=False):
        state = SimpleNamespace(clock=10.0, processes=[], ledgers={}, events=[], origins={},
                                backend=None, original=failure, calls=0)
        state.device = Mock(deadline=900, cleanup_ok=True)
        state.device.run.return_value = SimpleNamespace(stdout="net:[41]\n")
        state.namespace = SimpleNamespace(run=Mock(), close=Mock())
        patches.enter_context(patch.object(subject.time, "monotonic", side_effect=lambda: state.clock))
        patches.enter_context(patch.object(subject.shared, "Namespace", return_value=state.namespace))
        patches.enter_context(patch.object(subject, "emit"))
        for name in ["check_fib", "resources", "wait_namespace_empty", "wait_ready"]:
            patches.enter_context(patch.object(subject, name))
        for name in ["base_commands", "tun_route_commands"]:
            patches.enter_context(patch.object(subject, name, return_value=[]))
        case = subject.shared.Case("ipv6", "udp-large")
        patches.enter_context(patch.object(subject, "matrix", return_value=[case]))
        counters = iter(range(20))
        patches.enter_context(patch.object(subject, "tun_counters", side_effect=lambda _: {"rx": next(counters)}))
        def spawn(namespace, arguments, log, owned, **options):
            role = "origin" if arguments[1] == "origin" else "backend" if options.get("role") else "candidate"
            family = "ipv4" if role == "origin" and subject.shared.ORIGIN4 in arguments else "ipv6"
            if role == "origin":
                self.assertFalse(any(process.active and process.role == "origin" and process.family == family
                                     for process in state.processes), "old origin still owns this same family/port")
                self.assertEqual(arguments, subject.shared.origin_arguments(arguments[0], family))
                self.assertEqual(arguments[arguments.index("--duration-seconds") + 1], "600")
                self.assertNotIn(log, state.ledgers, "origin ledger must be unique per lane")
                state.ledgers[log] = [{"event": "ready"}]
            process = SimpleNamespace(role=role, family=family, log=log, active=True,
                                      pid=100 + len(state.processes), spawned_at=state.clock)
            process.alive = Mock(side_effect=lambda: process.active and
                                 (process.role != "origin" or state.clock - process.spawned_at < 600))
            def stop():
                state.events.append(("stop", process.role, process.log))
                process.active = False
                if cleanup_failure and process.role == "origin":
                    raise subject.InteropError("synthetic cleanup failure")
            process.stop = Mock(side_effect=stop)
            owned.append(process)
            state.processes.append(process)
            state.events.append(("spawn", role, log))
            if role == "origin":
                state.origins[family] = process
            elif role == "backend":
                self.assertIsNone(state.backend)
                state.backend = process
            return process
        patches.enter_context(patch.object(subject, "spawn", side_effect=spawn))
        def ready(device, log):
            self.assertTrue(next(process for process in state.processes if process.log == log).alive())
            state.events.append(("ready", "origin", log))
        patches.enter_context(patch.object(subject, "wait_origin", side_effect=ready))
        def wait_tun(namespace, expected, **options):
            state.events.append(("tun", expected, ""))
        patches.enter_context(patch.object(subject, "wait_tun", side_effect=wait_tun))
        def snapshot(namespace):
            return {"ifindex": 9} if any(process.active and process.role == "candidate"
                                        for process in state.processes) else None
        patches.enter_context(patch.object(subject, "tun_snapshot", side_effect=snapshot))
        patches.enter_context(patch.object(subject, "read_records", side_effect=lambda device, path: list(state.ledgers[path])))
        def foreground(namespace, arguments, stem, owned, logs, **options):
            if stem.endswith("-conflict"):
                self.assertEqual(options["timeout"], 8)
                return subprocess.CompletedProcess(arguments, 1, "", "synthetic conflict")
            self.assertEqual(options, {"timeout": 30, "role": "client"})
            self.assertTrue(state.backend.active)
            self.assertEqual(sum(process.active and process.role == "origin" for process in state.processes), 2)
            self.assertTrue(all(process.alive() for process in state.origins.values()))
            state.clock += 160  # Four independent lanes exceed one origin's 600s lifetime.
            state.calls += 1
            if failure is not None:
                raise failure
            self.assertTrue(all(process.alive() for process in state.origins.values()), "expired origin during lane")
            _, size, digest = subject.expected_origin(case)[0]
            state.ledgers[state.origins["ipv6"].log].append({
                "event": "udp", "source": subject.shared.ORIGIN6 if "-proxy-" in stem else subject.shared.RELAY_ORIGIN6,
                "source_port": 32123, "bytes": size, "hash": digest, "unknown": False})
            return subprocess.CompletedProcess(arguments, 0,
                                               json.dumps({"status": "passed", "case": case.name,
                                                           "family": case.family, "bytes": size, "packets": 1}), "")
        patches.enter_context(patch.object(subject, "foreground", side_effect=foreground))
        def packets(namespace, device, binary, logs, *args):
            self.assertEqual(set(logs.values()), {process.log for process in state.origins.values()})
            self.assertTrue(all(process.alive() for process in state.origins.values()))
            return True
        state.packets = patches.enter_context(patch.object(subject, "run_packet_cases", side_effect=packets))
        return state

    def test_each_lane_owns_fresh_origins_and_one_persistent_backend_with_strict_ledgers(self):
        with ExitStack() as patches:
            state = self.fixture(patches)
            result = subject.run_candidate(state.device, "/tmp/mihomo-rust-tproxy.Test123", "rust", packet_probe=True)
        self.assertEqual(state.calls, 4)
        self.assertGreater(state.clock, 600)
        self.assertEqual(len(state.ledgers), 8)
        self.assertEqual(state.packets.call_count, 4)
        self.assertEqual(result, {"over_mtu_replies_verified": False})
        for process in state.processes:
            process.stop.assert_called_once()
        self.assertFalse(any(process.active for process in state.processes))
        origins = [process for process in state.processes if process.role == "origin"]
        for lane, dns in [("direct", "peer"), ("direct", "wildcard"), ("proxy", "peer"), ("proxy", "wildcard")]:
            group = [process for process in origins if f"rust-{lane}-{dns}-origin-" in process.log]
            self.assertEqual(len(group), 2)
            for process in group:
                stopped = state.events.index(("stop", "origin", process.log))
                self.assertIn(("tun", False, ""), state.events[:stopped])
        state.namespace.close.assert_called_once()

    def test_functional_failure_is_not_retried_and_cleanup_stops_owned_lane_origins(self):
        original = subject.InteropError("original functional failure")
        with ExitStack() as patches:
            state = self.fixture(patches, failure=original)
            with self.assertRaises(subject.InteropError) as result:
                subject.run_candidate(state.device, "/tmp/mihomo-rust-tproxy.Test123", "rust")
        self.assertIs(result.exception, original)
        self.assertEqual(state.calls, 1)
        self.assertEqual(len(state.ledgers), 2)
        for process in state.processes:
            process.stop.assert_called_once()
        state.namespace.close.assert_called_once()

    def test_go_candidate_also_uses_four_independent_lane_origins(self):
        with ExitStack() as patches:
            state = self.fixture(patches)
            subject.run_candidate(state.device, "/tmp/mihomo-rust-tproxy.Test123", "go", packet_probe=True)
        self.assertEqual(state.calls, 4)
        self.assertEqual(len(state.ledgers), 8)
        self.assertTrue(all("/go-" in path for path in state.ledgers))
        for process in state.processes:
            process.stop.assert_called_once()

    def test_origin_cleanup_failure_cannot_replace_primary_functional_failure(self):
        original = subject.InteropError("original functional failure")
        with ExitStack() as patches:
            state = self.fixture(patches, failure=original, cleanup_failure=True)
            with self.assertRaises(subject.InteropError) as result:
                subject.run_candidate(state.device, "/tmp/mihomo-rust-tproxy.Test123", "rust")
        self.assertIs(result.exception, original)
        self.assertFalse(state.device.cleanup_ok)
        for process in state.processes:
            process.stop.assert_called_once()

    def test_origin_ready_failure_is_registered_for_cleanup_without_next_lane_or_retry(self):
        original = subject.InteropError("origin ready failed")
        with ExitStack() as patches:
            state = self.fixture(patches)
            patches.enter_context(patch.object(subject, "wait_origin", side_effect=original))
            with self.assertRaises(subject.InteropError) as result:
                subject.run_candidate(state.device, "/tmp/mihomo-rust-tproxy.Test123", "rust")
        self.assertIs(result.exception, original)
        self.assertEqual(state.calls, 0)
        self.assertEqual(len(state.ledgers), 1)
        self.assertEqual(len(state.processes), 1)
        state.processes[0].stop.assert_called_once()
        state.namespace.close.assert_called_once()

    def test_main_preserves_primary_failure_and_reports_failed_cleanup_without_removing_directory(self):
        for primary_failure in [True, False]:
            with self.subTest(primary_failure=primary_failure), tempfile.TemporaryDirectory() as root, ExitStack() as patches:
                args = SimpleNamespace(ssh="synthetic", timeout=900, evidence_dir=Path(root) / "evidence",
                                       go_only=True, rust_binary=None, go_binary=Path("/tmp/go"),
                                       probe_binary=Path("/tmp/probe"), timeout_binary=Path("/tmp/timer"),
                                       packet_probe_binary=None, mtu=9000, boundary_only=False)
                device = Mock(deadline=900, cleanup_ok=True)
                device.run.return_value = SimpleNamespace(stdout="/tmp/mihomo-rust-tproxy.Test123\n")
                original = subject.InteropError("original functional failure")
                def run(*args, **options):
                    if primary_failure:
                        device.cleanup_ok = False
                        raise original
                    device.cleanup_ok = False
                    return {"over_mtu_replies_verified": False}
                patches.enter_context(patch.object(subject, "parse_arguments", return_value=args))
                patches.enter_context(patch.object(subject.shared, "Device", return_value=device))
                patches.enter_context(patch.object(subject, "host_network_snapshot", return_value=["[]"]))
                patches.enter_context(patch.object(subject, "directory_identity", return_value=123))
                patches.enter_context(patch.object(subject, "run_candidate", side_effect=run))
                cleanup = patches.enter_context(patch.object(subject, "cleanup_directory"))
                emit = patches.enter_context(patch.object(subject, "emit"))
                with self.assertRaises(subject.InteropError) as result:
                    subject.main()
                if primary_failure:
                    self.assertIs(result.exception, original)
                else:
                    self.assertIn("cleanup", str(result.exception))
                self.assertFalse(device.cleanup_ok)
                cleanup.assert_not_called()
                evidence = [call.kwargs for call in emit.call_args_list
                            if call.kwargs.get("case") == "cleanup-incomplete-private-directory-preserved"]
                self.assertEqual(len(evidence), 1)
                self.assertEqual(evidence[0]["status"], "failed")
                self.assertEqual(evidence[0]["directory"], "/tmp/mihomo-rust-tproxy.Test123")
                self.assertIn("namespace cleanup did not complete", evidence[0]["reason"])

    def test_local_tcp_time_wait_rebind_and_existing_udp_peer_reach_new_origin(self):
        # Local facility behavior only; real Go SOCKS/kernel paths still require
        # the complete private device matrix after the fixture change.
        with socket.socket() as client, socket.socket(type=socket.SOCK_DGRAM) as peer:
            peer.bind(("127.0.0.1", 0))
            peer.settimeout(2)
            tcp = socket.socket()
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind(("127.0.0.1", 0))
            tcp.listen(1)
            address = tcp.getsockname()
            try:
                client.connect(address)
                accepted, _ = tcp.accept()
                with accepted:
                    accepted.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b"")
                client.close()
            finally:
                tcp.close()
            with socket.socket() as rebound:
                rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                rebound.bind(address)
                rebound.listen(1)
            udp_address = None
            for marker in [b"old-origin", b"new-origin"]:
                with socket.socket(type=socket.SOCK_DGRAM) as origin:
                    origin.bind(udp_address or ("127.0.0.1", 0))
                    origin.settimeout(2)
                    udp_address = origin.getsockname()
                    peer.sendto(marker, udp_address)
                    payload, source = origin.recvfrom(64)
                    self.assertEqual((payload, source), (marker, peer.getsockname()))
                    origin.sendto(payload, source)
                    self.assertEqual(peer.recvfrom(64), (marker, udp_address))


if __name__ == "__main__":
    unittest.main()
