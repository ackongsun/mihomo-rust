#!/usr/bin/env python3
"""Synthetic native DNS fallback contract, separate from production DNS.

Reuse dns_interop's checked DNS codec and bounded UDP/TCP select loop. Two
loopback DNS upstreams return distinguishable whole messages; an independent
local HTTP reject sentinel prevents resource URLs from contacting the network.
All candidate state belongs to temporary directories and owned subprocesses.

Each functional query is sent once, within one absolute five-second deadline;
TCP length/body operations and UDP TC -> TCP retain that original deadline.
Main/fallback ordering uses condition barriers, never a sleep or a second
functional request. Lazy counts are checked again after candidate shutdown and
upstream joins, so zero does not mean merely "not observed yet". Upstream trace,
TCP peers, request/response buffers, startup output and reports are bounded.

Special presentation-key coverage uses ASCII wire labels (punctuation, space,
backslash and NUL), which the existing codec can preserve. Its explicit raw
non-ASCII rejection remains; Unicode pattern compilation and raw non-ASCII DNS
wire are separate coverage and must not be inferred from these cases.

The native runner never builds binaries, changes shared fixtures or reads user
configuration. Device interception and raw non-ASCII wire coverage are separate.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from contextvars import ContextVar
from dataclasses import dataclass, replace
import errno
import ipaddress
import json
import os
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import tempfile
import threading
import time

import dns_interop as dns
from controller_interop import fixture_environment
from external_ui_interop import Sentinel
from geoip_interop import FIXTURES, RouteSink
from ss_interop import PayloadOrigin
from tcp_interop import binary_path, free_port, request_tunnel, require

REFERENCE_COMMIT = "ac017cdd246ce8bd547653d927e7bf77d7ee73d5"
QUERY_TIMEOUT = 5.0
OUTPUT_LIMIT = 65536
TRACE_LIMIT = 4096
MAX_PACKET = dns.MAX_PACKET
_RUN_DEADLINE = ContextVar("dns_fallback_deadline", default=None)

_SAFE_FAILURE_REASONS = {
    "synthetic role tunnel was rejected",
    "synthetic role payload differs",
    "synthetic role response did not reach EOF",
    "internal role DNS request path differs",
    "DNS exact main/fallback request path differs",
    "DNS selected whole-message content differs",
    "DNS upstream question type or class differs",
    "candidate output owner failed or exceeded its budget",
    "candidate exited before requested TERM",
    "candidate did not exit successfully after TERM",
    "candidate required forced termination",
    "candidate unexpectedly created or removed a GeoIP database",
}


class CaseFailure(AssertionError):
    def __init__(self, evidence):
        super().__init__("synthetic DNS fallback case failed")
        self.evidence = evidence


def failure_event(label, key, phase, error, counts, **details):
    reason = "synthetic fixture operation failed"
    if isinstance(error, TimeoutError):
        reason = "original operation deadline exceeded"
    elif error.args and isinstance(error.args[0], str) and error.args[0] in _SAFE_FAILURE_REASONS:
        reason = error.args[0]
    return {"event": "case-failure", "candidate": label, "case": key,
            "phase": phase, "reason": reason, "error_kind": type(error).__name__,
            "counts": counts, **details}


@dataclass(frozen=True)
class ReplyPlan:
    ips: tuple[str, ...] = ("127.0.0.1",)
    rcode: int = 0
    cname_only: bool = False
    truncate_udp: bool = False
    marker: bytes = b"main-whole-message"


@dataclass(frozen=True)
class Case:
    name: str
    query_name: str
    qtype: int = 1
    lazy: bool = True
    main: ReplyPlan = ReplyPlan()
    fallback: ReplyPlan = ReplyPlan(ips=("127.0.0.2",), marker=b"fallback-whole-message")
    cidrs: tuple[str, ...] = ("192.0.2.0/24", "2001:db8::/32")
    domains: tuple[str, ...] = ()
    expected_source: str = "main"
    expected_main: tuple[str, ...] = ("udp",)
    expected_fallback: tuple[str, ...] = ()
    barrier: str = "none"
    role: str = "dns"
    explicit_role: bool = False
    geoip: bool = False
    geoip_code: str = "CN"
    database: str | None = None


class ExchangeTrace:
    """Bounded condition-owned events and explicitly released response gates."""

    def __init__(self):
        self.records = []
        self.condition = threading.Condition()
        self.released = set()

    def record(self, role, name, transport, qtype=None, identifier=None, *, qclass=None):
        require(role in {"main", "fallback"} and transport in {"udp", "tcp"}, "invalid DNS trace action")
        require(qtype is None or type(qtype) is int and 0 < qtype <= 65535, "invalid DNS trace question type")
        require(identifier is None or type(identifier) is int and 0 <= identifier <= 65535, "invalid DNS trace identifier")
        require(qclass is None or type(qclass) is int and 0 <= qclass <= 65535, "invalid DNS trace question class")
        with self.condition:
            require(len(self.records) < TRACE_LIMIT, "DNS trace exceeds its event budget")
            self.records.append((role, name.lower().rstrip("."), transport, qtype, identifier, qclass))
            self.condition.notify_all()

    def counts(self, name):
        with self.condition:
            return {role: tuple(transport for recorded_role, recorded_name, transport, _qtype, _identifier, _qclass in self.records
                                if recorded_role == role and recorded_name == name.lower().rstrip("."))
                    for role in ["main", "fallback"]}

    def events(self, name, *, include_class=False):
        events = []
        with self.condition:
            for role, recorded_name, transport, qtype, identifier, qclass in self.records:
                if recorded_name == name.lower().rstrip("."):
                    events.append({"role": role, "transport": transport, "qtype": qtype, "id": identifier})
                    if include_class:
                        events[-1]["qclass"] = qclass
                    if len(events) == 64:
                        break
        return events

    def wait_counts(self, name, expected, deadline):
        with self.condition:
            while True:
                actual = self.counts(name)
                if actual == expected:
                    return actual
                require(all(actual[role] == expected[role][:len(actual[role])] for role in actual),
                        "DNS request trace exceeded its exact contract")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("DNS count barrier deadline exceeded")
                self.condition.wait(remaining)

    def release(self, gate):
        with self.condition:
            require(len(self.released) < TRACE_LIMIT, "DNS response gates exceed their budget")
            self.released.add(gate)
            self.condition.notify_all()

    def wait_release(self, gate, deadline):
        with self.condition:
            while gate not in self.released:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("DNS response gate deadline exceeded")
                self.condition.wait(remaining)


class ObservedUdp:
    """Observe actual response send completion without replacing the select loop."""

    def __init__(self, stream, owner):
        self.stream, self.owner = stream, owner

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def sendto(self, response, peer):
        count = self.stream.sendto(response, peer)
        require(count == len(response), "synthetic UDP response was only partially sent")
        if self.owner.role == "fallback" and self.owner.barrier == "fallback-before-main":
            name = dns.parse_dns(response)["questions"][0][0]
            self.owner.trace.release("fallback-sent:" + name)
        return count


class ScriptedUpstream(dns.Upstream):
    """Reuse Upstream.serve; override only response plans and pair admission."""

    def __init__(self, role, plans, trace):
        self.role, self.plans, self.trace = role, plans, trace
        self.barrier, self.deadline = "none", None
        self.closed = False

    def __enter__(self):
        # TCP:0 alone does not reserve UDP. Retry only setup collisions, while
        # holding the first reservation; no functional query is retried.
        for _ in range(32):
            try:
                self.listener = socket.socket()
                self.listener.bind(("127.0.0.1", 0))
                self.listener.listen(16)
                self.listener.setblocking(False)
                self.port = self.listener.getsockname()[1]
                self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self.udp.bind(("127.0.0.1", self.port))
                self.udp.setblocking(False)
                break
            except OSError as error:
                for endpoint in [getattr(self, "listener", None), getattr(self, "udp", None)]:
                    if endpoint is not None:
                        endpoint.close()
                if error.errno != errno.EADDRINUSE:
                    raise
        else:
            raise AssertionError("could not reserve synthetic UDP/TCP upstream ports")
        self.udp = ObservedUdp(self.udp, self)
        self.stopped, self.lock, self.records, self.error = threading.Event(), threading.Lock(), [], None
        self.worker = threading.Thread(target=self.serve, name="dns-fallback-" + self.role)
        self.worker.start()
        return self

    def __exit__(self, kind, *_):
        if self.closed:
            return
        self.closed = True
        try:
            super().__exit__(kind, None, None)
        except BaseException:
            if kind is None:
                raise
            print('{"status":"failed","scope":"dns-fallback-upstream-cleanup"}', flush=True)

    def answer(self, request, transport):
        parsed = dns.parse_dns(request)
        require(len(parsed["questions"]) == 1, "upstream requires one synthetic question")
        name = parsed["questions"][0][0]
        plan = self.plans.get(name)
        require(plan is not None, "unexpected synthetic DNS upstream question")
        self.trace.record(self.role, name, transport, parsed["questions"][0][1], parsed["id"],
                          qclass=parsed["questions"][0][2])
        if self.role == "main" and self.barrier != "none":
            require(self.deadline is not None, "missing original DNS barrier deadline")
            if self.barrier == "fallback-before-main":
                self.trace.wait_release("fallback-sent:" + name, self.deadline)
            else:
                self.trace.wait_counts(name, {"main": ("udp",), "fallback": ("udp",)}, self.deadline)
        return render_reply(request, plan, transport)


def cases():
    def case(name, **options):
        return Case(name, name + ".fallback.synthetic.test", **options)

    rejected = ReplyPlan(ips=("192.0.2.1",))
    values = [
        case("main-lazy"),
        case("main-speculative", lazy=False, expected_fallback=("udp",), barrier="both-arrived"),
        case("fallback-first-main-wins", lazy=False, expected_fallback=("udp",), barrier="fallback-before-main"),
        case("one-ip-rejected", main=ReplyPlan(ips=("127.0.0.1", "192.0.2.1")), expected_source="fallback", expected_fallback=("udp",)),
        case("one-ipv6-rejected", qtype=28, main=ReplyPlan(ips=("::1", "2001:db8::1")), fallback=ReplyPlan(ips=("::2",), marker=b"fallback-whole-message"), expected_source="fallback", expected_fallback=("udp",)),
        case("main-nxdomain", main=ReplyPlan(ips=(), rcode=3), expected_source="fallback", expected_fallback=("udp",)),
        case("main-nodata", main=ReplyPlan(ips=()), expected_source="fallback", expected_fallback=("udp",)),
        case("main-cname-only", qtype=5, main=ReplyPlan(ips=(), cname_only=True), expected_source="fallback", expected_fallback=("udp",)),
        case("main-servfail", main=ReplyPlan(ips=(), rcode=2), expected_source="fallback", expected_fallback=("udp",)),
        case("main-refused", main=ReplyPlan(ips=(), rcode=5), expected_source="fallback", expected_fallback=("udp",)),
        case("forced-domain", expected_source="fallback", expected_main=(), expected_fallback=("udp",)),
        case("forced-domain-speculative", lazy=False, expected_source="fallback", expected_main=(), expected_fallback=("udp",)),
        case("txt-not-fallback", qtype=16),
        case("https-not-fallback", qtype=65),
        case("main-tc-tcp", main=ReplyPlan(truncate_udp=True), expected_main=("udp", "tcp")),
        case("fallback-tc-tcp", main=rejected, fallback=ReplyPlan(ips=("127.0.0.2",), truncate_udp=True, marker=b"fallback-whole-message"), expected_source="fallback", expected_fallback=("udp", "tcp")),
        case("fallback-not-refiltered", main=rejected, fallback=ReplyPlan(ips=("192.0.2.9",), marker=b"fallback-whole-message"), expected_source="fallback", expected_fallback=("udp",)),
        Case("root-name", "."),
    ]
    values = [replace(value, domains=(value.query_name,)) if value.name.startswith(("forced-domain", "txt-not", "https-not")) else value for value in values]
    for label, raw, key in [
        ("punctuation", "a/b:c", "a/b:c"),
        ("leading-hyphen", "-leading", "-leading"),
        ("space", "space key", r"space\ key"),
        ("backslash", "back\\slash", r"back\\slash"),
        ("nul", "nul\0label", r"nul\000label"),
    ]:
        values.append(Case("key-" + label, raw + ".fallback.synthetic.test",
                           domains=(key + ".fallback.synthetic.test",), expected_source="fallback",
                           expected_main=(), expected_fallback=("udp",)))
    for role in ["direct", "proxy"]:
        values.append(case(role + "-inherits-main", role=role, main=ReplyPlan(ips=("127.0.0.2",)),
                           fallback=ReplyPlan(ips=("127.0.0.1",), marker=b"fallback-whole-message"),
                           cidrs=("127.0.0.2/32",), expected_source="fallback", expected_fallback=("udp",)))
        values.append(case(role + "-explicit-equals-main", role=role, explicit_role=True,
                           cidrs=("127.0.0.1/32",)))
    # These addresses are DNS metadata only. The committed Meta fixture maps
    # 192.0.2.1 to bb and 2001:db8::7 to zz; 198.51.100.1 has no record.
    for name, addresses, code, source, cidrs, database in [
        ("known-tag", ("192.0.2.1",), "bb", "main", (), "meta.mmdb"),
        ("other-tag", ("2001:db8::7",), "bb", "fallback", (), "meta.mmdb"),
        ("unknown-address", ("198.51.100.1",), "zz", "fallback", (), "meta.mmdb"),
        ("lan-exempt", ("10.1.2.3",), "bb", "main", (), "meta.mmdb"),
        ("cidr-overrides-lan", ("10.1.2.3",), "bb", "fallback", ("10.0.0.0/8",), "meta.mmdb"),
        ("code-lan-public", ("192.0.2.1",), "LAN", "fallback", (), None),
        ("code-lan-private", ("10.1.2.3",), "LAN", "main", (), None),
    ]:
        ipv6 = ipaddress.ip_address(addresses[0]).version == 6
        values.append(case("geoip-" + name, qtype=28 if ipv6 else 1,
                           main=ReplyPlan(ips=addresses), geoip=True, geoip_code=code, database=database,
                           cidrs=cidrs, expected_source=source,
                           fallback=ReplyPlan(ips=("::2",) if ipv6 else ("127.0.0.2",), marker=b"fallback-whole-message"),
                           expected_fallback=("udp",) if source == "fallback" else ()))
    return values


def configuration(mixed_port, dns_port, main_port, fallback_port, reject_port, case):
    require(all(type(port) is int and 0 < port <= 65535 for port in [mixed_port, dns_port, main_port, fallback_port, reject_port]),
            "invalid synthetic listener port")
    main = [f"127.0.0.1:{main_port}"]
    options = {"enable": True, "listen": f"127.0.0.1:{dns_port}", "enhanced-mode": "normal",
               "nameserver": main, "fallback": [f"127.0.0.1:{fallback_port}"],
               "fallback-filter": {"geoip": case.geoip, "geoip-code": case.geoip_code,
                                   "ipcidr": list(case.cidrs), "domain": list(case.domains)},
               "fallback-lazy-query": case.lazy, "ipv6": case.role == "dns",
               "use-hosts": False, "use-system-hosts": False}
    if case.explicit_role:
        options["direct-nameserver" if case.role == "direct" else "proxy-server-nameserver"] = list(main)
    return {"mixed-port": mixed_port, "allow-lan": False, "bind-address": "127.0.0.1", "mode": "rule", "ipv6": case.role == "dns",
            "log-level": "silent", "dns": options, "find-process-mode": "off", "ntp": {"enable": False},
            "geo-auto-update": False, "geox-url": {key: f"http://127.0.0.1:{reject_port}/disabled" for key in ["geo-ip", "geo-site", "mmdb", "asn"]},
            "profile": {"store-selected": False, "store-fake-ip": False},
            "rules": ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,REJECT"]}


def render_reply(request, plan, transport):
    parsed = dns.parse_dns(request)
    require(len(parsed["questions"]) == 1 and len(plan.ips) <= 16 and len(plan.marker) <= 128,
            "invalid synthetic DNS reply plan")
    name, qtype, _ = parsed["questions"][0]
    if plan.truncate_udp and transport == "udp":
        return dns.reply(request, tc=True)
    answers = []
    ttl = 17 if plan.marker == b"main-whole-message" else 43
    if plan.rcode == 0:
        if plan.cname_only or qtype == 5:
            answers.append(dns.resource(name, 5, ttl, dns.encode_name("canonical.synthetic.test")))
        if not plan.cname_only and qtype in (1, 28, 5):
            for text in plan.ips:
                address = ipaddress.ip_address(text)
                answers.append(dns.resource(name, 1 if address.version == 4 else 28, ttl, address.packed))
        elif not plan.cname_only and qtype == 16:
            answers.append(dns.resource(name, 16, ttl, bytes([len(plan.marker)]) + plan.marker))
        elif not plan.cname_only and qtype == 65:
            answers.append(dns.resource(name, 65, ttl, b"\0\x01\0"))
    marker = bytes([len(plan.marker)]) + plan.marker
    return dns.reply(request, answers=answers,
                     authority=[dns.resource("authority.synthetic.test", 16, ttl, marker)],
                     additional=[dns.resource("additional.synthetic.test", 16, ttl, marker)]) if plan.rcode == 0 else dns.reply(request, rcode=plan.rcode)


def query_packet(port, packet, *, tcp=False, deadline=None):
    """A thin absolute-deadline adapter around the existing DNS codec."""
    require(type(port) is int and 0 < port <= 65535 and 12 <= len(packet) <= MAX_PACKET,
            "invalid synthetic DNS query endpoint or size")
    request = dns.parse_dns(packet)
    deadline = min(deadline if deadline is not None else bounded_deadline(QUERY_TIMEOUT), bounded_deadline(QUERY_TIMEOUT))
    if deadline <= time.monotonic():
        raise TimeoutError("DNS query original deadline exceeded")
    if tcp:
        with DeadlineSocket(deadline) as stream:
            stream.connect(("127.0.0.1", port))
            stream.sendall(struct.pack("!H", len(packet)) + packet)
            size = struct.unpack("!H", dns.exact_deadline(stream, 2, deadline))[0]
            response = dns.exact_deadline(stream, size, deadline)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
            dns.arm_deadline(stream, deadline)
            stream.connect(("127.0.0.1", port))
            require(stream.send(packet) == len(packet), "synthetic DNS datagram write was partial")
            dns.arm_deadline(stream, deadline)
            response = stream.recv(MAX_PACKET + 1)
    result = dns.parse_dns(response)
    if time.monotonic() > deadline:
        raise TimeoutError("DNS query original deadline exceeded")
    require(result["id"] == request["id"] and result["questions"] == request["questions"]
            and result["flags"] & 0x8000, "DNS response identity or question changed")
    return result


def normalize_response(response):
    """Compare whole DNS sections while excluding per-request IDs."""
    return {key: value for key, value in response.items() if key not in {"id", "wire_size"}}


def check_case(case, response, counts):
    require(counts == {"main": case.expected_main, "fallback": case.expected_fallback},
            "DNS exact main/fallback request path differs")
    plan = case.main if case.expected_source == "main" else case.fallback
    expected = dns.parse_dns(render_reply(dns.make_query(case.query_name, case.qtype), plan, "tcp"))
    for key in ["questions", "answers", "authority", "additional", "rcode"]:
        require(response[key] == expected[key], "DNS selected whole-message content differs")


def validate_query_types(case, events):
    expected_type = case.qtype if case.role == "dns" else 1
    typed = {"main": [], "fallback": []}
    for event in events:
        role, transport = event.get("role"), event.get("transport")
        qtype, qclass = event.get("qtype"), event.get("qclass")
        require(role in typed and transport in {"udp", "tcp"}
                and type(qtype) is int and qtype == expected_type
                and type(qclass) is int and qclass == 1,
                "DNS upstream question type or class differs")
        typed[role].append({"transport": transport, "qtype": qtype, "qclass": qclass})
    return typed


def parse_arguments(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-binary", type=Path, required=True)
    parser.add_argument("--rust-binary", type=Path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--case", dest="case_names", action="append", choices=[case.name for case in cases()],
                        help="run only this synthetic case; may be repeated")
    args = parser.parse_args(arguments)
    if not args.go_only and args.rust_binary is None:
        parser.error("comparison requires --rust-binary; use --go-only for the reference")
    if args.go_only and args.rust_binary is not None:
        parser.error("--go-only does not accept --rust-binary")
    if not 60 <= args.timeout <= 1800:
        parser.error("timeout must be between 60 and 1800 seconds")
    return args


def read_bounded_output(stream, maximum=OUTPUT_LIMIT):
    require(type(maximum) is int and 0 < maximum <= OUTPUT_LIMIT, "invalid child output budget")
    output = bytearray()
    while True:
        chunk = stream.read(min(4096, maximum - len(output) + 1))
        if not chunk:
            return bytes(output)
        require(len(output) + len(chunk) <= maximum, "candidate output exceeds its byte budget")
        output.extend(chunk)


def stop_owned(process):
    require(process.poll() is None, "candidate exited before requested TERM")
    process.terminate()
    forced = False
    try:
        code = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        forced = True
        process.kill()
        code = process.wait(timeout=5)
    require(not forced, "candidate required forced termination")
    require(code == 0, "candidate did not exit successfully after TERM")
    return {"term_sent": True, "exit_code": code}


def write_report(path, report):
    if path is not None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as output:
            json.dump(report, output, sort_keys=True, indent=2, default=json_bytes)
            output.write("\n")


def install_database(directory, database):
    """Copy only the committed synthetic fixture, under the existing 64MiB cap."""
    if database is None:
        return False
    require(database == "meta.mmdb", "only the committed synthetic Meta database is allowed")
    count = 0
    with (FIXTURES / database).open("rb") as source, (Path(directory) / "Country.mmdb").open("xb") as output:
        while True:
            data = source.read(min(65536, 64 * 1024 * 1024 - count + 1))
            if not data:
                break
            count += len(data)
            require(count <= 64 * 1024 * 1024, "synthetic MMDB exceeds its byte budget")
            output.write(data)
    require(count > 0, "synthetic MMDB is empty")
    return True


def json_bytes(value):
    if isinstance(value, bytes):
        return {"hex": value.hex()}
    raise TypeError("unsupported synthetic evidence value")


def bounded_deadline(seconds):
    now = time.monotonic()
    deadline = now + seconds
    if _RUN_DEADLINE.get() is not None:
        deadline = min(deadline, _RUN_DEADLINE.get())
    if deadline <= now:
        raise TimeoutError("DNS fallback fixture overall deadline exceeded")
    return deadline


class DeadlineSocket(socket.socket):
    def __init__(self, deadline):
        super().__init__(socket.AF_INET, socket.SOCK_STREAM)
        self.deadline = deadline

    def connect(self, address):
        require(ipaddress.ip_address(address[0]).is_loopback, "fixture socket must remain loopback")
        dns.arm_deadline(self, self.deadline)
        return super().connect(address)

    def recv(self, size, flags=0):
        dns.arm_deadline(self, self.deadline)
        return super().recv(size, flags)

    def recv_into(self, buffer, nbytes=0, flags=0):
        dns.arm_deadline(self, self.deadline)
        return super().recv_into(buffer, nbytes, flags)

    def sendall(self, data, flags=0):
        dns.arm_deadline(self, self.deadline)
        return super().sendall(data, flags)


class OutputOwner:
    """One bounded pipe reader writes a bounded private readiness file."""

    def __init__(self, stream, path):
        self.stream, self.path = stream, path
        self.stop, self.done, self.error = threading.Event(), threading.Event(), None
        self.worker = threading.Thread(target=self.pump, name="dns-fallback-output-owner")
        self.worker.start()

    def pump(self):
        count = 0
        try:
            with self.path.open("wb", buffering=0) as output, selectors.DefaultSelector() as selector:
                selector.register(self.stream, selectors.EVENT_READ)
                while not self.stop.is_set():
                    if not selector.select(.05):
                        continue
                    chunk = os.read(self.stream.fileno(), min(4096, OUTPUT_LIMIT - count + 1))
                    if not chunk:
                        return
                    count += len(chunk)
                    require(count <= OUTPUT_LIMIT, "candidate output exceeds its byte budget")
                    output.write(chunk)
        except BaseException:
            self.error = "candidate output owner failed or exceeded its budget"
        finally:
            self.done.set()

    def check(self):
        require(self.error is None, "candidate output owner failed or exceeded its budget")

    def finish(self):
        if not self.done.wait(2):
            self.stop.set()
        self.worker.join(2)
        self.stream.close()
        require(not self.worker.is_alive(), "candidate output owner did not stop")
        self.check()


class FallbackCandidate(dns.DnsCandidate):
    """Narrow lifecycle override; existing shared fixture files stay untouched."""

    def __init__(self, label, binary, directory, config, database=None):
        self.label, self.binary, self.directory_path, self.options = label, Path(binary), Path(directory), config
        self.process, self.output_owner, self.exit_evidence = None, None, None
        self.database, self.mmdb_installed = database, False

    def __enter__(self):
        self.directory_path.mkdir(parents=True)
        config = dict(self.options)
        if self.label == "go":
            config["log-level"] = "info"
        (self.directory_path / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
        self.ready_file = self.directory_path / "candidate-startup.log"
        try:
            self.mmdb_installed = install_database(self.directory_path, self.database)
            self.process = subprocess.Popen([str(self.binary), "-d", str(self.directory_path)],
                cwd=self.directory_path, env=fixture_environment(), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
            self.output_owner = OutputOwner(self.process.stdout, self.ready_file)
            deadline = bounded_deadline(15)
            mixed = self.options["mixed-port"]
            dns_port = int(self.options["dns"]["listen"].rsplit(":", 1)[1])
            while time.monotonic() < deadline:
                require(self.process.poll() is None, "candidate exited before DNS readiness")
                self.output_owner.check()
                try:
                    with DeadlineSocket(min(deadline, time.monotonic() + .1)) as mixed_socket:
                        mixed_socket.connect(("127.0.0.1", mixed))
                    with DeadlineSocket(min(deadline, time.monotonic() + .1)) as dns_socket:
                        dns_socket.connect(("127.0.0.1", dns_port))
                    if self.label != "go":
                        return self
                    try:
                        with self.ready_file.open("rb") as stream:
                            ready = read_bounded_output(stream)
                    except FileNotFoundError:
                        ready = b""
                    if b"DNS server(UDP) listening at:" in ready:
                        return self
                except OSError:
                    pass
                # Only readiness polling waits; functional ordering uses gates.
                threading.Event().wait(min(.02, max(0, deadline - time.monotonic())))
            raise TimeoutError("candidate DNS readiness deadline exceeded")
        except BaseException:
            self.close(suppress_failure=True)
            raise

    def close(self, suppress_failure=False):
        failure = None
        try:
            if self.process is not None:
                self.exit_evidence = stop_owned(self.process)
        except BaseException as error:
            failure = error
        finally:
            if self.output_owner is not None:
                try:
                    self.output_owner.finish()
                except BaseException as error:
                    if failure is None:
                        failure = error
            elif self.process is not None and self.process.stdout is not None:
                self.process.stdout.close()
            self.process, self.output_owner = None, None
        if failure is not None and not suppress_failure:
            raise failure

    def __exit__(self, kind, *_):
        self.close(suppress_failure=kind is not None)


def completed_origin_accept_count(origin):
    """Only a positive counter after verified payload/EOF is meaningful here."""
    counter = getattr(origin, "count", None)
    if callable(counter):
        try:
            value = counter()
        except Exception:
            return None
        if type(value) is int and value > 0:
            return value
    return None


def role_request(case, mixed_port, origin, deadline, mark=None):
    if mark is None:
        mark = lambda *_args, **_kwargs: None
    payload = b"synthetic-fallback-role"
    with DeadlineSocket(deadline) as stream:
        mark("role-connect")
        stream.connect(("127.0.0.1", mixed_port))
        target = case.query_name if case.role == "direct" else "127.0.0.1"
        port = origin.port if case.role == "direct" else 443
        frame = struct.pack("!I", len(payload)) + payload if case.role == "direct" else b""
        mark("role-handshake")
        result = request_tunnel(stream, "socks5", target, port, frame)
        mark("role-handshake-reply", socks_reply_status=result.get("status"))
        require(result["accepted"], "synthetic role tunnel was rejected")
        expected = b"echo:" + payload if case.role == "direct" else origin.marker
        mark("role-payload")
        require(dns.exact_deadline(stream, len(expected), deadline) == expected,
                "synthetic role payload differs")
        mark("role-eof")
        require(stream.recv(1) == b"", "synthetic role response did not reach EOF")
        mark("role-complete", origin_accepts=completed_origin_accept_count(origin))
    return {"payload_verified": True, "role": case.role, "explicit_role": case.explicit_role}


def _run_case(binary, label, directory, case, client_tcp, trace, mark):
    with ExitStack() as fixtures:
        mark("fixture-setup")
        reject = fixtures.enter_context(Sentinel())
        main_upstream = fixtures.enter_context(ScriptedUpstream("main", {case.query_name: case.main}, trace))
        fallback_upstream = fixtures.enter_context(ScriptedUpstream("fallback", {case.query_name: case.fallback}, trace))
        mixed_port, dns_port = free_port(), free_port()
        options = configuration(mixed_port, dns_port, main_upstream.port, fallback_upstream.port, reject.port, case)
        origin = None
        if case.role == "direct":
            origin = fixtures.enter_context(PayloadOrigin())
            options["rules"] = ["DOMAIN," + case.query_name + ",DIRECT", "MATCH,REJECT"]
        elif case.role == "proxy":
            origin = fixtures.enter_context(RouteSink(b"synthetic-fallback-proxy"))
            options["proxies"] = [{"name": "synthetic-proxy", "type": "socks5", "server": case.query_name, "port": origin.port}]
            options["rules"] = ["MATCH,synthetic-proxy"]
        candidate = FallbackCandidate(label, binary, directory, options, case.database)
        mark("candidate-readiness")
        with candidate:
            deadline = bounded_deadline(QUERY_TIMEOUT)
            for upstream in [main_upstream, fallback_upstream]:
                upstream.barrier, upstream.deadline = case.barrier, deadline
            if case.role == "dns":
                mark("dns-query")
                response = query_packet(dns_port, dns.make_query(case.query_name, case.qtype), tcp=client_tcp, deadline=deadline)
                evidence = {"response": normalize_response(response)}
            else:
                response = None
                evidence = role_request(case, mixed_port, origin, deadline, mark)
            mark("output-and-sentinel")
            candidate.output_owner.check()
            reject.lazy()
            mark("candidate-shutdown")
        # Stop/join both actual upstream owners before proving zero/one counts.
        # ExitStack callbacks remain idempotent through this explicit close.
        mark("upstream-shutdown", lifecycle=candidate.exit_evidence)
        for upstream in [main_upstream, fallback_upstream]:
            upstream.__exit__(None, None, None)
        counts = trace.counts(case.query_name)
        mark("request-path-check")
        if response is not None:
            mark("response-check")
            check_case(case, response, counts)
        else:
            require(counts == {"main": case.expected_main, "fallback": case.expected_fallback},
                    "internal role DNS request path differs")
        mark("question-type-class-check")
        typed_requests = validate_query_types(case, trace.events(case.query_name, include_class=True))
        mark("resource-check")
        reject.lazy()
        database_present = any((Path(directory) / name).exists() for name in ["Country.mmdb", "geoip.db", "geoip.metadb"])
        require(database_present == candidate.mmdb_installed, "candidate unexpectedly created or removed a GeoIP database")
        mark("fixture-shutdown")
        return {**evidence, "counts": counts, "typed_requests": typed_requests, "lifecycle": candidate.exit_evidence,
                "reject_sentinel": {"accepts": 0, "requests": 0},
                "geoip": {"enabled": case.geoip, "code": case.geoip_code,
                          "synthetic_mmdb_installed": candidate.mmdb_installed, "database_present": database_present}}


def case_key(case, client_tcp):
    return case.name + ("-tcp" if client_tcp else "-udp") if case.role == "dns" else case.name


def run_case(binary, label, directory, case, client_tcp):
    trace = ExchangeTrace()
    key = case_key(case, client_tcp)
    progress = {"phase": "fixture-setup"}

    def mark(phase, **details):
        progress.update(details)
        progress["phase"] = phase

    print(json.dumps({"event": "case-start", "candidate": label, "case": key,
                      "role": case.role}, sort_keys=True), flush=True)
    try:
        return _run_case(binary, label, directory, case, client_tcp, trace, mark)
    except Exception as error:
        details = failure_event(label, key, progress.pop("phase"), error, trace.counts(case.query_name),
                                queries=trace.events(case.query_name, include_class=True), **progress)
        print(json.dumps(details, sort_keys=True), flush=True)
        raise CaseFailure(details) from None


def main(arguments=None):
    args = parse_arguments(arguments)
    binaries = [("go", binary_path(args.go_binary))]
    if not args.go_only:
        binaries.append(("rust", binary_path(args.rust_binary)))
    report = {"scope": "dns-fallback-native", "reference_commit": REFERENCE_COMMIT,
              "go_only": args.go_only, "query_deadline_seconds": QUERY_TIMEOUT, "candidates": {},
              "complete_matrix": not bool(args.case_names), "selected_cases": args.case_names or [],
              "internal_role_family_scope": {"top_level_ipv6": False, "dns_ipv6": False, "family": "IPv4",
                  "go_default_dual_stack_covered": False},
              "dns_service_family_scope": {"top_level_ipv6": True, "dns_ipv6": True, "families": ["IPv4", "IPv6"]}}
    token = _RUN_DEADLINE.set(time.monotonic() + args.timeout)
    try:
        with tempfile.TemporaryDirectory(prefix="mihomo-dns-fallback-") as temporary:
            for label, binary in binaries:
                records = {}
                report["candidates"][label] = records
                for case in cases():
                    if args.case_names and case.name not in args.case_names:
                        continue
                    for tcp in ([False, True] if case.role == "dns" else [False]):
                        key = case_key(case, tcp)
                        value = run_case(binary, label, Path(temporary) / label / key, case, tcp)
                        records[key] = value
                        print(json.dumps({"event": "case", "candidate": label, "case": key, "status": "passed",
                                          "counts": value["counts"]}, sort_keys=True), flush=True)
        if args.go_only:
            report["counts"] = {"go-baseline-observations": len(report["candidates"]["go"])}
        else:
            reference, actual = report["candidates"]["go"], report["candidates"]["rust"]
            require(reference == actual, "DNS fallback native Go/Rust evidence differs")
            report["counts"] = {"common-strict": len(reference)}
        report["status"] = "passed"
        write_report(args.output, report)
        print(json.dumps({"status": "passed", "scope": report["scope"], "counts": report["counts"]}, sort_keys=True), flush=True)
        return report
    except BaseException as error:
        report["status"] = "failed"
        report["completed_case_counts"] = {label: len(records) for label, records in report["candidates"].items()}
        report.pop("counts", None)
        if isinstance(error, CaseFailure):
            report["failure"] = error.evidence
        else:
            report["failure"] = {"phase": "comparison-or-report", "reason": "synthetic fixture operation failed",
                                 "error_kind": type(error).__name__}
        try:
            write_report(args.output, report)
        except (OSError, ValueError):
            print('{"event":"report-failure","reason":"could not preserve failed-run evidence"}', flush=True)
        raise
    finally:
        _RUN_DEADLINE.reset(token)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Raw config, URLs, query names and child diagnostics never enter errors.
        print('{"status":"failed","scope":"dns-fallback-native"}', flush=True)
        raise SystemExit(1)
