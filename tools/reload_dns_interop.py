#!/usr/bin/env python3
"""Native Go/Rust DNS listener reload acceptance using synthetic loopback only.

Functional DNS queries are sent once, with distinct IDs/names; readiness probes
are labelled and excluded from strict counts. One owned, bounded HTTP submission
thread lets Go finish synchronous DNS shutdown while the caller releases held
old upstream answers. A visible API group means ApplyConfig has entered, never
that DNS listeners are active. Both implementations must drain old bindings
before acknowledging a migration. Incompatible live Fake-IP rejection is a
separate Rust policy, not a full Go reload-equivalence claim.
"""
from __future__ import annotations

import argparse
import copy
from contextlib import ExitStack, contextmanager
import http.client
import ipaddress
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import dns_interop as dns
import reload_http_interop as http
from controller_interop import ControllerCandidate, request
from reload_signal_interop import Origin, Suite, WorkflowFailure
from tcp_interop import binary_path, emit, exact, free_port, require

IO_TIMEOUT = 4.0
READY_TIMEOUT = 15.0
PROBE_TIMEOUT = .4
MAX_READY_ATTEMPTS = 128
MAX_WIRE = 2048
MAX_UPSTREAM_QUERIES = 512
COMMON_GROUPS = 6
_sequence = 0


def configuration(mixed, api, dns_port, upstream_port, disabled, stage):
    config = http.configuration(mixed, api, dns_port, disabled, "initial")
    config["proxy-groups"][0]["name"] = "dns-reload-" + stage
    config["ipv6"] = False
    config["dns"] = {"enable": True, "listen": f"127.0.0.1:{dns_port}",
                     "nameserver": [f"127.0.0.1:{upstream_port}"],
                     "use-hosts": False, "use-system-hosts": False, "ipv6": False}
    # All functional core checks use literal endpoints; DNS selection here is
    # verified through its own UDP/TCP clients rather than a proxy health loop.
    config["rules"] = ["MATCH,DIRECT"]
    return config


def changed(current, stage, *, dns_port=None, upstream_port=None, enabled=None):
    config = copy.deepcopy(current)
    config["proxy-groups"][0]["name"] = "dns-reload-" + stage
    if dns_port is not None:
        config["dns"]["listen"] = f"127.0.0.1:{dns_port}"
    if upstream_port is not None:
        config["dns"]["nameserver"] = [f"127.0.0.1:{upstream_port}"]
    if enabled is not None:
        config["dns"]["enable"] = enabled
    return config


def marker(config):
    return config["proxy-groups"][0]["name"]


def dns_port(config):
    listen = config["dns"]["listen"]
    return int(listen.rsplit(":", 1)[1]) if config["dns"]["enable"] and listen else 0


def reserve_dns_sockets(stack):
    for _ in range(32):
        tcp = socket.socket()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            udp.bind(("127.0.0.1", port))
        except OSError:
            tcp.close()
            udp.close()
            continue
        stack.enter_context(tcp)
        stack.enter_context(udp)
        return tcp, udp
    raise AssertionError("setup DNS port allocation exhausted")


def reserve_dns_port(stack):
    tcp, _udp = reserve_dns_sockets(stack)
    return tcp.getsockname()[1]


@contextmanager
def policy_socket_phase(kind, phase):
    try:
        yield
    except OSError as error:
        raise OSError(error.errno, f"DNS rollback {kind}:{phase}") from error


def available_dns_port():
    with ExitStack() as stack:
        return reserve_dns_port(stack)


def validate_answer(packet, name, identifier, expected=None):
    require(len(packet) <= MAX_WIRE, "DNS fixture response exceeded wire bound")
    parsed = dns.parse_dns(packet)
    require(parsed["id"] == identifier, "DNS reply identifier changed")
    require(parsed["questions"] == [(name, 1, 1)], "DNS reply question changed")
    require(parsed["flags"] & 0x8000 and parsed["rcode"] == 0, "DNS query did not succeed")
    require(len(parsed["answers"]) == 1 and parsed["answers"][0]["type"] == 1,
            "DNS answer type or count differs")
    address = parsed["answers"][0]["data"]
    if expected is not None:
        require(address == expected, "DNS answer came from the wrong runtime generation")
    return address


class PendingQuery:
    def __init__(self, stream, tcp, owned, port, name, identifier):
        self.stream, self.tcp, self.owned = stream, tcp, owned
        self.port, self.name, self.identifier = port, name, identifier
        self.deadline = time.monotonic() + IO_TIMEOUT

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.owned:
            self.stream.close()

    def read(self, expected=None):
        if self.tcp:
            length = int.from_bytes(dns.exact_deadline(self.stream, 2, self.deadline), "big")
            require(length <= MAX_WIRE, "DNS TCP fixture frame exceeds its bound")
            packet = dns.exact_deadline(self.stream, length, self.deadline)
        else:
            dns.arm_deadline(self.stream, self.deadline)
            packet, source = self.stream.recvfrom(MAX_WIRE + 1)
            require(source == ("127.0.0.1", self.port), "in-flight UDP reply lost its original source port")
        return validate_answer(packet, self.name, self.identifier, expected)


def start_query(port, name, identifier, *, tcp=False, stream=None):
    require(name.startswith(("functional-", "readiness-")), "DNS query lacks a fixture namespace")
    wire = dns.make_query(name, 1, identifier=identifier)
    require(len(wire) <= MAX_WIRE, "DNS request exceeds fixture wire bound")
    owned = stream is None
    try:
        if stream is None:
            if tcp:
                stream = socket.create_connection(("127.0.0.1", port), timeout=IO_TIMEOUT)
            else:
                stream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                stream.settimeout(IO_TIMEOUT)
                stream.connect(("127.0.0.1", port))
        if tcp:
            stream.sendall(struct.pack("!H", len(wire)) + wire)
        else:
            require(stream.send(wire) == len(wire), "short synthetic UDP query write")
        return PendingQuery(stream, tcp, owned, port, name, identifier)
    except BaseException:
        if owned and stream is not None:
            stream.close()
        raise


def identity(label):
    global _sequence
    _sequence += 1
    require(_sequence < 60_000, "DNS fixture request identity budget exhausted")
    return f"functional-{label}-{_sequence}.synthetic.test", _sequence


class LocalUpstream:
    """Caller-driven UDP origin: no background worker, queue or retry."""
    def __init__(self, address):
        self.address = str(ipaddress.IPv4Address(address))
        self.functional_count, self.probe_count = 0, 0
        self.seen = set()

    def __enter__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.socket.bind(("127.0.0.1", 0))
            self.socket.settimeout(IO_TIMEOUT)
            self.port = self.socket.getsockname()[1]
            return self
        except BaseException:
            self.socket.close()
            raise

    def __exit__(self, *_):
        self.socket.close()

    def receive(self, expected_name=None):
        packet, peer = self.socket.recvfrom(MAX_WIRE + 1)
        require(len(packet) <= MAX_WIRE and peer[0] == "127.0.0.1", "upstream request exceeds local fixture bounds")
        parsed = dns.parse_dns(packet)
        require(len(parsed["questions"]) == 1 and parsed["questions"][0][1:] == (1, 1),
                "unexpected upstream DNS question")
        name = parsed["questions"][0][0]
        require(expected_name is None or expected_name == name, "functional query reached an unexpected upstream")
        if name.startswith("readiness-"):
            self.probe_count += 1
        else:
            require(name.startswith("functional-"), "unexpected external DNS name")
            require(name not in self.seen, "upstream received a repeated functional query")
            self.seen.add(name)
            self.functional_count += 1
        require(self.functional_count + self.probe_count <= MAX_UPSTREAM_QUERIES,
                "synthetic upstream request budget exceeded")
        return packet, peer

    def reply(self, item):
        packet, peer = item
        name = dns.parse_dns(packet)["questions"][0][0]
        response = dns.reply(packet, answers=[dns.resource(name, 1, 0, ipaddress.ip_address(self.address).packed)])
        require(self.socket.sendto(response, peer) == len(response), "short synthetic upstream response")

    def assert_quiet(self):
        # Inspect queued fixture traffic without resending a functional query.
        # Late readiness traffic may finish; an extra functional request fails.
        for _ in range(32):
            readable, _, _ = select.select([self.socket], [], [], .02)
            if not readable:
                return
            item = self.receive()
            name = dns.parse_dns(item[0])["questions"][0][0]
            require(name.startswith("readiness-"), "unobserved or leaked functional upstream query remained queued")
            self.reply(item)
        raise AssertionError("upstream readiness drain exceeded its bound")


def functional(port, upstream, label, *, tcp=False, stream=None):
    name, identifier = identity(label)
    with start_query(port, name, identifier, tcp=tcp, stream=stream) as pending:
        upstream.reply(upstream.receive(name))
        return pending.read(upstream.address)


def wait_marker(candidate, config):
    deadline = time.monotonic() + READY_TIMEOUT
    for _ in range(MAX_READY_ATTEMPTS):
        candidate.assert_alive()
        if time.monotonic() >= deadline:
            break
        response = request(candidate.api, "GET", "/proxies")
        if response.status == 200 and marker(config) in response.json().get("proxies", {}):
            emit("APPLY_ENTERED", stage=marker(config), executor_ack=False, counted_as_strict_pass=False)
            return
        time.sleep(.02)
    raise AssertionError("reload API marker readiness exceeded its bound")


def probe_dns(port, upstream, stage, attempt):
    name = f"readiness-{stage}-{attempt}.synthetic.test"
    identifier = 60_000 + attempt
    try:
        with start_query(port, name, identifier) as pending:
            deadline = time.monotonic() + PROBE_TIMEOUT
            while time.monotonic() < deadline:
                readable, _, _ = select.select([pending.stream, upstream.socket], [], [],
                                                max(0, deadline - time.monotonic()))
                if upstream.socket in readable:
                    item = upstream.receive()
                    received_name = dns.parse_dns(item[0])["questions"][0][0]
                    require(received_name.startswith("readiness-"), "readiness consumed a functional upstream request")
                    upstream.reply(item)
                if pending.stream in readable:
                    pending.read(upstream.address)
                    return True
    except OSError:
        return False
    return False


def ready_dns(candidate, config, upstream):
    wait_marker(candidate, config)
    deadline = time.monotonic() + READY_TIMEOUT
    for attempt in range(MAX_READY_ATTEMPTS):
        candidate.assert_alive()
        if time.monotonic() >= deadline:
            break
        if probe_dns(dns_port(config), upstream, marker(config), attempt):
            # UDP starts independently from TCP in Go. Observe TCP admission too;
            # real TCP DNS queries below remain one-shot functional traffic.
            try:
                with socket.create_connection(("127.0.0.1", dns_port(config)), timeout=PROBE_TIMEOUT):
                    emit("READINESS", stage=marker(config), probes=attempt + 1,
                         counted_as_strict_pass=False, functional_queries_retried=False)
                    return
            except OSError:
                pass
        time.sleep(.02)
    raise AssertionError("DNS socket plus exact-nonce readiness exceeded its bound")


class AsyncPut:
    """Exactly one non-daemon HTTP submitter, joined before fixture teardown."""
    def __init__(self, action):
        self.action, self.done = action, threading.Event()
        self.value, self.error = None, None

    def __enter__(self):
        def submit():
            try:
                self.value = self.action()
            except BaseException as error:
                self.error = error
            finally:
                self.done.set()
        self.thread = threading.Thread(target=submit, name="dns-reload-http-submit", daemon=False)
        self.thread.start()
        return self

    def result(self):
        require(self.done.wait(IO_TIMEOUT + 1), "HTTP reload submitter exceeded its bounded IO deadline")
        if self.error is not None:
            raise self.error
        return self.value

    def __exit__(self, *_):
        self.thread.join(IO_TIMEOUT + 2)
        require(not self.thread.is_alive(), "DNS reload HTTP submitter was not joined")


def release_after_marker(candidate, config, upstream, pending, *, entered=None):
    wait_marker(candidate, config)
    if entered is not None:
        entered()
    for item in pending:
        upstream.reply(item)


def assert_pending_receipt(transaction, engine):
    acknowledged = transaction.done.wait(.05)
    emit("OBSERVATION", engine=engine, case="apply-entered-with-old-queries-held",
         receipt_already_available=acknowledged, counted_as_strict_pass=False)
    require(not acknowledged, "DNS migration acknowledged before admitted old queries drained")


def assert_closed(stream):
    stream.settimeout(IO_TIMEOUT)
    try:
        require(stream.recv(1) == b"", "retired DNS TCP session accepted another query phase")
    except ConnectionResetError:
        pass


def inactive_dns(port):
    # The receipt promises completed retirement. A bind failure here is a real
    # contract failure, never a reason to poll until the failure disappears.
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind(("127.0.0.1", port))
        tcp.listen(1)
        udp.bind(("127.0.0.1", port))
    emit("READINESS", disabled_dns_port=port, counted_as_strict_pass=False, query_sent=False,
         old_port_reusable_immediately_after_ack=True)


def assert_bind_failure(response, actual, current):
    require(response.status == 503, "occupied DNS binding was not a 503 transaction failure")
    http.assert_view(actual, current)


class DnsCandidate(http.HttpCandidate):
    def __exit__(self, *error):
        try:
            ControllerCandidate.__exit__(self, *error)
        finally:
            logs = self.logs()
            require(http.redact(logs) == logs, "candidate logs disclosed synthetic credentials")


def authenticate_denied(candidate, config):
    user, password = http.credentials(config)
    with socket.create_connection(("127.0.0.1", candidate.tunnel_port), timeout=IO_TIMEOUT) as stream:
        stream.sendall(b"\x05\x01\x02")
        require(exact(stream, 2) == b"\x05\x02", "authentication method changed after rejected reload")
        user, password = user.encode(), password.encode()
        stream.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
        require(exact(stream, 2) == b"\x01\x01", "rejected reload changed core authentication")


def rust_policies(suite, candidate, current, upstream, stack):
    origin = stack.enter_context(Origin())
    rejected_identity = http.configuration(current["mixed-port"], candidate.api, dns_port(current),
                                           candidate.disabled_port, "payload")
    for kind in ("tcp", "udp"):
        def occupied(kind=kind):
            with ExitStack() as owned:
                with policy_socket_phase(kind, "setup"):
                    tcp, udp = reserve_dns_sockets(owned)
                    reservation, released = (tcp, udp) if kind == "tcp" else (udp, tcp)
                    address = reservation.getsockname()
                    if kind == "tcp":
                        reservation.listen(1)
                    released.close()
                attempted = changed(current, "busy-" + kind, dns_port=address[1])
                attempted["authentication"] = rejected_identity["authentication"]
                attempted["rules"] = ["MATCH,REJECT"]
                with policy_socket_phase(kind, "submit"):
                    response = http.put(candidate, payload=attempted, force="true", expected=503)
                # Capture the released protocol immediately after the failed
                # transaction, before issuing more functional client requests.
                with policy_socket_phase(kind, "partial-rebind"):
                    other = socket.SOCK_DGRAM if kind == "tcp" else socket.SOCK_STREAM
                    partial = owned.enter_context(socket.socket(socket.AF_INET, other))
                    partial.bind(address)
                    if other == socket.SOCK_STREAM:
                        partial.listen(1)
                with policy_socket_phase(kind, "view"):
                    assert_bind_failure(response, http.view(candidate), current)
                with policy_socket_phase(kind, "auth"):
                    authenticate_denied(candidate, rejected_identity)
                with policy_socket_phase(kind, "core"):
                    http.functional(origin, candidate, current, "dns-bind-rollback-" + kind)
                with policy_socket_phase(kind, "old-dns-udp"):
                    functional(dns_port(current), upstream, "busy-" + kind + "-udp")
                with policy_socket_phase(kind, "old-dns-tcp"):
                    functional(dns_port(current), upstream, "busy-" + kind + "-tcp", tcp=True)
        suite.policy.case("rust/" + kind + "-bind-503-retains-auth-route-and-both-dns-protocols", occupied)

    def fake_pool():
        fake = changed(current, "fake-pool")
        fake["dns"].update({"enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16"})
        http.put(candidate, payload=fake, force="false")
        wait_marker(candidate, fake)
        name, identifier = identity("retained-fake-pool")
        with start_query(dns_port(fake), name, identifier) as pending:
            allocated = pending.read()
        require(ipaddress.ip_address(allocated) in ipaddress.ip_network("198.18.0.0/16"), "Fake-IP was not synthesized")
        for change in ({"fake-ip-range": "198.19.0.1/16"}, {"enable": False}, {"enhanced-mode": None}):
            attempted = changed(fake, "incompatible-fake-pool")
            attempted["dns"].update(change)
            attempted["authentication"] = rejected_identity["authentication"]
            attempted["rules"] = ["MATCH,REJECT"]
            http.put(candidate, payload=attempted, force="true", expected=503)
            authenticate_denied(candidate, rejected_identity)
            http.functional(origin, candidate, fake, "fake-pool-rejection-retains-core")
            for tcp in (False, True):
                # Reusing this name intentionally checks live mapping retention;
                # normal upstream-generation requests always use distinct names.
                identifier += 1
                with start_query(dns_port(fake), name, identifier, tcp=tcp) as pending:
                    pending.read(allocated)
    suite.policy.case("rust/live-fake-pool-incompatible-range-mode-disable-503", fake_pool)


def run_engine(suite, engine, binary, directory):
    candidate = None
    try:
        with ExitStack() as stack:
            first = stack.enter_context(LocalUpstream("192.0.2.11"))
            second = stack.enter_context(LocalUpstream("192.0.2.12"))
            disabled = stack.enter_context(socket.socket())
            disabled.bind(("127.0.0.1", 0))
            initial = configuration(free_port(), free_port(), available_dns_port(), first.port,
                                    disabled.getsockname()[1], "initial")
            candidate = stack.enter_context(DnsCandidate(engine, binary, initial, directory,
                                                         dns_port(initial), disabled.getsockname()[1]))
            candidate.tunnel_port = initial["mixed-port"]
            ready_dns(candidate, initial, first)
            current = changed(initial, "same-bind", upstream_port=second.port)

            def same_address():
                old = stack.enter_context(socket.create_connection(("127.0.0.1", dns_port(initial)), timeout=IO_TIMEOUT))
                functional(dns_port(initial), first, "initial-tcp", tcp=True, stream=old)
                functional(dns_port(initial), first, "initial-udp")
                name, identifier = identity("same-bind-admitted-old-tcp")
                with start_query(dns_port(initial), name, identifier, tcp=True, stream=old) as pending:
                    held = first.receive(name)
                    # Same-address service updates do not retire this socket.
                    # The PUT must finish while its admitted old query is held.
                    http.put(candidate, payload=current, force="false")
                    first.reply(held)
                    pending.read(first.address)
                ready_dns(candidate, current, second)
                functional(dns_port(current), second, "same-bind-old-tcp-new-generation", tcp=True, stream=old)
                functional(dns_port(current), second, "same-bind-new-udp-generation")
                return old
            old = suite.common(engine, "same-address-old-tcp-next-query-uses-new-dns-generation", same_address)

            moved = changed(current, "migrate-false", dns_port=available_dns_port(), upstream_port=first.port)

            def migrate_pending():
                name_udp, id_udp = identity("admitted-old-udp")
                name_tcp, id_tcp = identity("admitted-old-tcp")
                with ExitStack() as requests:
                    pending_udp = requests.enter_context(start_query(dns_port(current), name_udp, id_udp))
                    udp_item = second.receive(name_udp)
                    pending_tcp = requests.enter_context(start_query(dns_port(current), name_tcp, id_tcp, tcp=True, stream=old))
                    tcp_item = second.receive(name_tcp)
                    idle = stack.enter_context(socket.create_connection(("127.0.0.1", dns_port(current)), timeout=IO_TIMEOUT))
                    partial = stack.enter_context(socket.create_connection(("127.0.0.1", dns_port(current)), timeout=IO_TIMEOUT))
                    partial.sendall(b"\0")
                    reservation = stack.enter_context(socket.socket())
                    reservation.bind(("127.0.0.1", 0))
                    submitted = copy.deepcopy(moved)
                    submitted.update({"mixed-port": reservation.getsockname()[1], "allow-lan": True,
                                      "bind-address": "127.0.0.2"})
                    with AsyncPut(lambda: http.put(candidate, payload=submitted, force="false")) as transaction:
                        # Go waits for old queries inside Shutdown. Never await
                        # its PUT receipt before releasing these held answers.
                        release_after_marker(candidate, moved, second, [udp_item, tcp_item],
                                             entered=lambda: assert_pending_receipt(transaction, engine))
                        pending_udp.read(second.address)
                        pending_tcp.read(second.address)
                        require(transaction.result().status == 204, "DNS migration HTTP receipt failed")
                        inactive_dns(dns_port(current))
                assert_closed(old)
                assert_closed(idle)
                assert_closed(partial)
                ready_dns(candidate, moved, first)
                http.assert_view(http.view(candidate), initial)
                functional(dns_port(moved), first, "moved-new-udp")
                functional(dns_port(moved), first, "moved-new-tcp", tcp=True)
            suite.common(engine, "force-false-dns-migration-drains-old-queries-preserves-traditional-bindings", migrate_pending)
            current = moved

            def force_true_move():
                updated = changed(current, "migrate-true", dns_port=available_dns_port(), upstream_port=second.port)
                http.put(candidate, payload=updated, force="true")
                ready_dns(candidate, updated, second)
                functional(dns_port(updated), second, "force-true-new-udp")
                functional(dns_port(updated), second, "force-true-new-tcp", tcp=True)
                inactive_dns(dns_port(current))
                return updated
            current = suite.common(engine, "force-true-dns-listener-migration-both-protocols", force_true_move)

            for disabled_listen, force, stage in [("", "false", "empty"), ("127.0.0.1:0", "true", "zero")]:
                def listener_cycle(disabled_listen=disabled_listen, force=force, stage=stage):
                    disabled_config = changed(current, "disabled-" + stage)
                    disabled_config["dns"]["listen"] = disabled_listen
                    http.put(candidate, payload=disabled_config, force=force)
                    wait_marker(candidate, disabled_config)
                    inactive_dns(dns_port(current))
                    updated = changed(current, "reenabled-" + stage)
                    http.put(candidate, payload=updated, force=force)
                    ready_dns(candidate, updated, second)
                    functional(dns_port(updated), second, stage + "-reenabled-udp")
                    functional(dns_port(updated), second, stage + "-reenabled-tcp", tcp=True)
                    return updated
                current = suite.common(engine, "listen-" + stage + "-disables-and-reenables-dns", listener_cycle)

            def runtime_cycle():
                disabled_config = changed(current, "runtime-disabled", enabled=False)
                name_udp, id_udp = identity("disable-admitted-old-udp")
                name_tcp, id_tcp = identity("disable-admitted-old-tcp")
                with ExitStack() as requests:
                    pending_udp = requests.enter_context(start_query(dns_port(current), name_udp, id_udp))
                    udp_item = second.receive(name_udp)
                    pending_tcp = requests.enter_context(start_query(dns_port(current), name_tcp, id_tcp, tcp=True))
                    tcp_item = second.receive(name_tcp)
                    with AsyncPut(lambda: http.put(candidate, payload=disabled_config, force="false")) as transaction:
                        release_after_marker(candidate, disabled_config, second, [udp_item, tcp_item],
                                             entered=lambda: assert_pending_receipt(transaction, engine))
                        pending_udp.read(second.address)
                        pending_tcp.read(second.address)
                        assert_closed(pending_tcp.stream)
                        require(transaction.result().status == 204, "DNS disable HTTP receipt failed")
                inactive_dns(dns_port(current))
                updated = changed(current, "runtime-reenabled", enabled=True)
                http.put(candidate, payload=updated, force="false")
                ready_dns(candidate, updated, second)
                functional(dns_port(updated), second, "runtime-reenabled-udp")
                functional(dns_port(updated), second, "runtime-reenabled-tcp", tcp=True)
                return updated
            current = suite.common(engine, "normal-dns-runtime-enable-false-then-true", runtime_cycle)
            if engine == "rust":
                rust_policies(suite, candidate, current, second, stack)
            first.assert_quiet()
            second.assert_quiet()
            emit("LEDGER", engine=engine, functional_upstream_requests=first.functional_count + second.functional_count,
                 readiness_upstream_requests=first.probe_count + second.probe_count, functional_retries=0)
    except WorkflowFailure:
        if candidate is not None:
            emit("DIAGNOSTIC", engine=engine, log_tail=http.redact(candidate.logs())[-4096:])
    except (AssertionError, OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError, RuntimeError) as error:
        suite.strict.failed += 1
        emit("FAIL", case=engine + "/fixture-or-candidate-lifecycle", error=http.redact(str(error)))
        if candidate is not None:
            emit("DIAGNOSTIC", engine=engine, log_tail=http.redact(candidate.logs())[-4096:])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", "--rust-bin", required=True, type=binary_path)
    parser.add_argument("--go-binary", "--go-bin", required=True, type=binary_path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    suite = Suite()
    emit("SCOPE", endpoints="synthetic loopback DNS/controller/core origins only", subscriptions=False,
         functional_query_retries=0, maximum_owned_worker_threads=1, readiness_not_strict=True,
         api_marker_is_dns_activation=False, full_go_reload_equivalence=False,
         go_shutdown="release held upstream replies after API Apply-entered marker, before waiting for PUT204",
         ack_contract="old DNS sockets retired and immediately reusable after PUT204",
         rust_policies="TCP/UDP bind 503 rollback; live Fake-IP incompatibility 503; transparent guard in Rust unit only")
    with tempfile.TemporaryDirectory(prefix="mihomo-dns-reload-interop-") as temporary:
        for engine, binary in [("go", args.go_binary), ("rust", args.rust_binary)]:
            run_engine(suite, engine, binary, Path(temporary) / engine)
    common = set(suite.results.get("go", {})) & set(suite.results.get("rust", {}))
    paired = sum(all(suite.results[engine][name] for engine in ("go", "rust")) for name in common)
    if paired != COMMON_GROUPS:
        suite.strict.failed += 1
        emit("FAIL", case="dns-reload-common-group-completeness", expected=COMMON_GROUPS, passed=paired)
    summary = {"planned_common_groups": COMMON_GROUPS, "common_strict_groups": paired,
               "strict_passed": suite.strict.passed, "strict_failed": suite.strict.failed,
               "policy_passed": suite.policy.passed, "policy_failed": suite.policy.failed,
               "results": suite.results, "functional_query_retries": 0, "full_go_reload_equivalence": False}
    emit("SUMMARY", **summary)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return int(bool(suite.strict.failed or suite.policy.failed))


if __name__ == "__main__":
    sys.exit(main())
