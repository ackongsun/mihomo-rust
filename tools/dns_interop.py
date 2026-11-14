#!/usr/bin/env python3
"""DNS/Fake-IP acceptance using only synthetic loopback UDP/TCP upstreams.

The small checked wire reader is fixture code, not a production DNS codec.
Queries have a fixed two-second deadline and are never retransmitted by the
client. Upstream TC -> TCP fallback is a separately asserted protocol action.
Go and Rust persistence use separate temporary directories and their own file
formats; no production configuration, database or node is accessed.
"""
from __future__ import annotations

import argparse
import contextlib
import errno
import ipaddress
import json
import os
from pathlib import Path
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import udp_interop as udp
from geoip_interop import RouteSink
from ss_interop import PayloadOrigin, safe_configuration, tcp_exchange
from tcp_interop import (
    Candidate, Checks, START_TIMEOUT, binary_path, connect, emit, exact,
    free_port, remaining, request_tunnel, require,
)

DNS_TIMEOUT = 2.0
MAX_PACKET = 65535
_sequence = 0


def unique(kind):
    global _sequence
    _sequence += 1
    return f"{kind}-{_sequence}.synthetic.test"


def encode_name(name):
    name = name.rstrip(".")
    if not name:
        return b"\0"
    labels = [label.encode("ascii") for label in name.split(".")]
    require(all(0 < len(label) <= 63 for label in labels), "invalid synthetic DNS label")
    encoded = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    require(len(encoded) <= 255, "synthetic DNS name exceeds its bound")
    return encoded


def read_name(packet, offset):
    labels, end, seen = [], None, set()
    for _ in range(128):
        require(offset < len(packet) and offset not in seen, "invalid DNS name pointer")
        seen.add(offset)
        length = packet[offset]
        if length & 0xc0 == 0xc0:
            require(offset + 1 < len(packet), "truncated DNS pointer")
            if end is None:
                end = offset + 2
            offset = ((length & 0x3f) << 8) | packet[offset + 1]
            continue
        require(length & 0xc0 == 0, "unsupported DNS label encoding")
        offset += 1
        if not length:
            result = ".".join(labels) or "."
            require(len(result) <= 253, "expanded DNS name exceeds its bound")
            return result, offset if end is None else end
        require(offset + length <= len(packet), "truncated DNS label")
        try:
            labels.append(packet[offset:offset + length].decode("ascii"))
        except UnicodeError as error:
            raise AssertionError("non-ASCII synthetic DNS name") from error
        offset += length
    raise AssertionError("DNS name work budget exhausted")


def make_query(name, qtype, *, rd=True, cd=False, udp_size=None, do=False, identifier=None):
    identifier = secrets.randbits(16) if identifier is None else identifier
    flags = (0x100 if rd else 0) | (0x10 if cd else 0)
    packet = struct.pack("!6H", identifier, flags, 1, 0, 0, int(udp_size is not None))
    packet += encode_name(name) + struct.pack("!HH", qtype, 1)
    if udp_size is not None:
        packet += resource(".", 41, 0x8000 if do else 0, b"", klass=udp_size)
    return packet


def resource(name, rtype, ttl, data, *, klass=1):
    return encode_name(name) + struct.pack("!HHIH", rtype, klass, ttl, len(data)) + data


def parse_dns(packet):
    require(12 <= len(packet) <= MAX_PACKET, "invalid DNS packet length")
    identifier, flags, qd, an, ns, ar = struct.unpack_from("!6H", packet)
    require(qd <= 8 and an + ns + ar <= 512, "DNS count budget exceeded")
    result = {"id": identifier, "flags": flags, "rcode": flags & 15, "questions": []}
    offset = 12
    for _ in range(qd):
        name, offset = read_name(packet, offset)
        require(offset + 4 <= len(packet), "truncated DNS question")
        qtype, klass = struct.unpack_from("!HH", packet, offset)
        result["questions"].append((name, qtype, klass))
        offset += 4
    for section, count in (("answers", an), ("authority", ns), ("additional", ar)):
        records = []
        for _ in range(count):
            name, offset = read_name(packet, offset)
            require(offset + 10 <= len(packet), "truncated DNS RR header")
            rtype, klass, ttl, size = struct.unpack_from("!HHIH", packet, offset)
            offset += 10
            end = offset + size
            require(end <= len(packet), "truncated DNS RDATA")
            data = packet[offset:end]
            if rtype in (1, 28):
                require(size == (4 if rtype == 1 else 16), "invalid DNS address length")
                data = str(ipaddress.ip_address(data))
            elif rtype in (5, 12):
                data, consumed = read_name(packet, offset)
                require(consumed == end, "invalid DNS name RDATA length")
            elif rtype == 16:
                chunks, cursor = [], offset
                while cursor < end:
                    length = packet[cursor]
                    cursor += 1
                    require(cursor + length <= end, "truncated DNS TXT string")
                    chunks.append(packet[cursor:cursor + length])
                    cursor += length
                data = chunks
            elif rtype == 6:
                mname, cursor = read_name(packet, offset)
                rname, cursor = read_name(packet, cursor)
                require(cursor + 20 == end, "invalid DNS SOA length")
                values = struct.unpack_from("!5I", packet, cursor)
                data = dict(zip(("serial", "refresh", "retry", "expire", "minimum"), values))
                data.update(mname=mname, rname=rname)
            records.append({"name": name, "type": rtype, "class": klass, "ttl": ttl, "data": data})
            offset = end
        result[section] = records
    require(offset == len(packet), "trailing DNS wire data")
    return result


def reply(query, *, answers=(), authority=(), additional=(), rcode=0, tc=False, ra=True):
    parsed = parse_dns(query)
    require(len(parsed["questions"]) == 1, "fixture requires one DNS question")
    name, qtype, klass = parsed["questions"][0]
    flags = 0x8000 | (parsed["flags"] & (0x100 | 0x10)) | rcode
    flags |= (0x80 if ra else 0) | (0x200 if tc else 0)
    return (struct.pack("!6H", parsed["id"], flags, 1, len(answers), len(authority), len(additional))
            + encode_name(name) + struct.pack("!HH", qtype, klass)
            + b"".join(answers) + b"".join(authority) + b"".join(additional))


def query(port, name, qtype, *, tcp=False, **options):
    request = make_query(name, qtype, **options)
    deadline = time.monotonic() + DNS_TIMEOUT
    if tcp:
        with socket.create_connection(("127.0.0.1", port), timeout=DNS_TIMEOUT) as stream:
            arm_deadline(stream, deadline)
            stream.sendall(struct.pack("!H", len(request)) + request)
            size = struct.unpack("!H", exact_deadline(stream, 2, deadline))[0]
            response = exact_deadline(stream, size, deadline)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
            stream.settimeout(DNS_TIMEOUT)
            stream.connect(("127.0.0.1", port))
            stream.send(request)
            arm_deadline(stream, deadline)
            response = stream.recv(MAX_PACKET)
    parsed = parse_dns(response)
    require(parsed["id"] == struct.unpack_from("!H", request)[0], "DNS response ID changed")
    require(parsed["questions"] == [(name.rstrip(".") or ".", qtype, 1)], "DNS response question changed")
    require(parsed["flags"] & 0x8000, "DNS response QR missing")
    parsed["wire_size"] = len(response)
    return parsed


def arm_deadline(stream, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise socket.timeout("DNS query deadline expired")
    stream.settimeout(remaining)


def exact_deadline(stream, length, deadline):
    result = bytearray()
    require(length <= MAX_PACKET, "DNS TCP frame exceeds its bound")
    while len(result) < length:
        arm_deadline(stream, deadline)
        data = stream.recv(length - len(result))
        require(bool(data), "DNS TCP response ended inside a frame")
        result.extend(data)
    return bytes(result)


class Upstream:
    """One owned select loop, at most 16 TCP peers and bounded pending data."""

    def __enter__(self):
        last_collision = None
        for _ in range(32):
            listener, udp = None, None
            stage = "tcp-create"
            try:
                listener = socket.socket()
                stage = "tcp-bind"
                listener.bind(("127.0.0.1", 0))
                stage = "tcp-listen"
                listener.listen(16)
                stage = "tcp-configure"
                listener.setblocking(False)
                stage = "tcp-address"
                port = listener.getsockname()[1]
                stage = "udp-create"
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                stage = "udp-bind"
                udp.bind(("127.0.0.1", port))
                stage = "udp-configure"
                udp.setblocking(False)
            except BaseException as error:
                for endpoint in (udp, listener):
                    if endpoint is not None:
                        with contextlib.suppress(OSError):
                            endpoint.close()
                if isinstance(error, OSError):
                    if error.errno == errno.EADDRINUSE and stage in ("tcp-bind", "udp-bind"):
                        last_collision = error
                        continue
                    raise OSError(error.errno, f"DNS upstream setup {stage}") from error
                if isinstance(error, Exception):
                    raise RuntimeError(f"DNS upstream setup {stage}") from error
                raise
            break
        else:
            raise OSError(errno.EADDRINUSE, "DNS upstream setup port-allocation exhausted") from last_collision
        self.listener, self.udp, self.port = listener, udp, port
        worker, stopped = None, None
        stage = "worker-state"
        try:
            stopped = threading.Event()
            self.stopped, self.lock, self.records, self.error = stopped, threading.Lock(), [], None
            stage = "worker-create"
            worker = threading.Thread(target=self.serve, name="dns-synthetic-upstream")
            self.worker = worker
            stage = "worker-start"
            worker.start()
        except BaseException as error:
            try:
                if stopped is not None:
                    stopped.set()
                if worker is not None and worker.is_alive():
                    worker.join(2)
            finally:
                for endpoint in (udp, listener):
                    with contextlib.suppress(OSError):
                        endpoint.close()
            if isinstance(error, OSError):
                raise OSError(error.errno, f"DNS upstream setup {stage}") from error
            if isinstance(error, Exception):
                raise RuntimeError(f"DNS upstream setup {stage}") from error
            raise
        return self

    def count(self, name, transport=None):
        with self.lock:
            return sum(record[0].lower() == name.lower().rstrip(".") and (transport is None or record[1] == transport) for record in self.records)

    def answer(self, request, transport):
        parsed = parse_dns(request)
        name, qtype, _ = parsed["questions"][0]
        with self.lock:
            require(len(self.records) < 4096, "upstream fixture record budget exceeded")
            self.records.append((name, transport))
        if name.startswith("truncated-") and transport == "udp":
            return reply(request, tc=True)
        if name.startswith("nxdomain-"):
            soa = encode_name("ns.synthetic.test") + encode_name("hostmaster.synthetic.test") + struct.pack("!5I", 1, 60, 60, 3600, 30)
            return reply(request, rcode=3, authority=[resource("synthetic.test", 6, 30, soa)])
        if name.startswith("nodata-"):
            return reply(request)
        if name.startswith("failure-"):
            return reply(request, rcode=2)
        if name.startswith("large-"):
            if transport == "udp":
                # Remain below the platform UDP and Go's 4096-byte receive
                # budgets; the complete answer is obtained over TCP.
                return reply(request, tc=True)
            return reply(request, answers=[resource(name, 16, 60, bytes([200]) + bytes([65 + i % 26]) * 200) for i in range(60)])
        if name.startswith("chain-"):
            return reply(request, answers=[resource(name, 5, 60, encode_name("canonical.synthetic.test")),
                                           resource("canonical.synthetic.test", 1, 60, b"\x7f\0\0\1")])
        if qtype == 1:
            data = ipaddress.ip_address("127.0.0.1").packed
        elif qtype == 28:
            if name == "flow.synthetic.test":
                return reply(request)
            data = ipaddress.ip_address("::1").packed
        elif qtype in (5, 12):
            data = encode_name("canonical.synthetic.test" if qtype == 5 else "ptr.synthetic.test")
        elif qtype == 16:
            data = b"\x09synthetic"
        elif qtype in (64, 65):
            data = b"\x00\x01\x00"
        else:
            data = b"opaque-synthetic"
        return reply(request, answers=[resource(name, qtype, 60, data)])

    def serve(self):
        peers = {}
        try:
            while not self.stopped.is_set():
                reads = [self.listener, self.udp] + [p for p, state in peers.items() if len(state[0]) < MAX_PACKET + 2 and not state[1]]
                writes = [p for p, state in peers.items() if state[1]]
                readable, writable, _ = select.select(reads, writes, [], .05)
                for endpoint in readable:
                    if endpoint is self.listener:
                        peer, _ = self.listener.accept()
                        if len(peers) == 16:
                            peer.close()
                        else:
                            peer.setblocking(False)
                            peers[peer] = [bytearray(), bytearray()]
                    elif endpoint is self.udp:
                        request, peer = self.udp.recvfrom(MAX_PACKET)
                        self.udp.sendto(self.answer(request, "udp"), peer)
                    else:
                        state = peers[endpoint]
                        try:
                            data = endpoint.recv(min(16384, MAX_PACKET + 2 - len(state[0])))
                        except ConnectionResetError:
                            data = b""
                        if not data:
                            endpoint.close()
                            del peers[endpoint]
                            continue
                        state[0].extend(data)
                        if len(state[0]) >= 2:
                            size = struct.unpack_from("!H", state[0])[0]
                            if len(state[0]) >= size + 2:
                                response = self.answer(bytes(state[0][2:size + 2]), "tcp")
                                del state[0][:size + 2]
                                require(not state[0], "fixture client unexpectedly pipelined before response")
                                state[1].extend(struct.pack("!H", len(response)) + response)
                for endpoint in writable:
                    if endpoint not in peers:
                        continue
                    pending = peers[endpoint][1]
                    try:
                        count = endpoint.send(pending[:16384])
                    except (BrokenPipeError, ConnectionResetError):
                        endpoint.close()
                        del peers[endpoint]
                        continue
                    require(count > 0, "upstream fixture short write made no progress")
                    del pending[:count]
        except BaseException as error:
            if not self.stopped.is_set():
                self.error = f"{type(error).__name__}:{getattr(error, 'errno', None)}"
        finally:
            for peer in peers:
                peer.close()

    def __exit__(self, *_):
        self.stopped.set()
        self.worker.join(2)
        self.listener.close()
        self.udp.close()
        require(not self.worker.is_alive() and self.error is None, f"DNS upstream fixture failed: {self.error}")


class _Directory:
    def __init__(self, directory):
        self.name = str(directory)

    def cleanup(self):
        pass  # The enclosing TemporaryDirectory owns the restart lifetime.


class DnsCandidate(Candidate):
    def __init__(self, *args, dns_port, directory, **kwargs):
        super().__init__(*args, **kwargs)
        self.dns_port, self.run_directory = dns_port, directory

    def __enter__(self):
        self.directory = _Directory(self.run_directory)
        try:
            is_go = self.name.startswith("go")
            config = self.config.replace("log-level: silent", "log-level: info") if is_go else self.config
            (self.run_directory / "config.yaml").write_text(config, encoding="utf-8")
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith(("CLASH_", "MIHOMO_"))
                           and key.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
            environment["NO_PROXY"] = "*"
            self.startup_log = self.run_directory / "fixture-startup.log"
            self.output = self.startup_log.open("wb")
            self.process = subprocess.Popen([str(self.binary), "-d", str(self.run_directory)],
                                            cwd=self.run_directory, env=environment,
                                            stdin=subprocess.DEVNULL, stdout=self.output, stderr=self.output)
            deadline = time.monotonic() + START_TIMEOUT
            while time.monotonic() < deadline:
                require(self.process.poll() is None, f"{self.name} exited before DNS readiness")
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=.1), socket.create_connection(("127.0.0.1", self.dns_port), timeout=.1):
                        # A bind probe could steal Go's UDP port during its
                        # asynchronous startup. Observe its existing readiness
                        # logs instead; Rust binds both sockets before mixed.
                        if not is_go or "DNS server(UDP) listening at:" in self.startup_log.read_text(errors="replace"):
                            return self
                except OSError:
                    pass
                time.sleep(.02)
            raise AssertionError(f"{self.name} did not bind DNS TCP and UDP")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *arguments):
        try:
            super().__exit__(*arguments)
        finally:
            output = getattr(self, "output", None)
            if output is not None:
                output.close()


def configuration(mixed, dns_port, upstream, disabled, *, fake=False, ipv6=True, filters=None, mode="blacklist", persist=False, proxies=None, rules=("MATCH,REJECT",)):
    dns = {"enable": True, "listen": f"127.0.0.1:{dns_port}", "enhanced-mode": "fake-ip" if fake else "normal",
           "nameserver": [f"127.0.0.1:{upstream.port}"], "ipv6": ipv6,
           "use-hosts": False, "use-system-hosts": False}
    if fake:
        dns.update({"fake-ip-range": "198.18.0.1/16", "fake-ip-ttl": 1,
                    "fake-ip-filter-mode": mode, "fake-ip-filter": filters or []})
    config = safe_configuration(mixed, disabled, rules=rules)
    config = config.replace("dns: {enable: false}", "dns: " + json.dumps(dns))
    config = config.replace("profile: {store-selected: false, store-fake-ip: false}", "profile: " + json.dumps({"store-selected": False, "store-fake-ip": persist}))
    config += "ipv6: true\n"
    if proxies:
        config += "proxies: " + json.dumps(proxies) + "\n"
    return config


def assert_answer(response, rtype, data):
    require(response["rcode"] == 0, "DNS success response changed RCODE")
    require(response["flags"] & 0x400 and response["flags"] & 0x80, "DNS AA/RA flags missing")
    require(len(response["answers"]) == 1 and response["answers"][0]["type"] == rtype, "DNS answer type/count changed")
    require(response["answers"][0]["data"] == data, "DNS answer data changed")


def normal_case(port, qtype, expected, *, tcp=False):
    response = query(port, unique("normal"), qtype, tcp=tcp, rd=False, cd=True)
    assert_answer(response, qtype, expected)
    require(not response["flags"] & 0x100 and response["flags"] & 0x10, "DNS RD/CD flags changed")


def negative_case(port, kind, *, tcp=False):
    response = query(port, unique(kind), 1, tcp=tcp)
    require(response["rcode"] == (3 if kind == "nxdomain" else 0), "DNS negative RCODE changed")
    require(not response["answers"], "negative DNS response unexpectedly gained answers")
    if kind == "nxdomain":
        require(len(response["authority"]) == 1 and response["authority"][0]["type"] == 6, "NXDOMAIN lost its SOA")
        require(response["authority"][0]["data"]["minimum"] == 30, "NXDOMAIN SOA changed")


def edns_case(port, *, tcp=False):
    response = query(port, unique("edns"), 1, tcp=tcp, udp_size=1232, do=True)
    assert_answer(response, 1, "127.0.0.1")
    opts = [record for record in response["additional"] if record["type"] == 41]
    require(len(opts) == 1 and opts[0]["ttl"] & 0x8000, "EDNS OPT/DO response missing")
    require(opts[0]["class"] == 1232, "normal DNS OPT payload size changed")


def failure_opt_case(port):
    response = query(port, unique("failure"), 1, udp_size=4096, do=True)
    require(response["rcode"] == 2 and not response["answers"], "all-upstream failure must become SERVFAIL")
    require(not any(record["type"] == 41 for record in response["additional"]), "handler-error SERVFAIL unexpectedly inherited success-path EDNS OPT")


def large_case(port, *, tcp=False, udp_size=None):
    response = query(port, unique("large"), 16, tcp=tcp, udp_size=udp_size)
    require(response["rcode"] == 0, "large DNS response failed")
    if tcp:
        require(not response["flags"] & 0x200 and len(response["answers"]) == 60, "TCP DNS response was truncated")
    else:
        require(response["flags"] & 0x200 and len(response["answers"]) < 60, "oversized UDP DNS answer omitted TC")
        require(response["wire_size"] <= max(512, udp_size or 512), "DNS UDP response exceeds request budget")


def upstream_truncation_case(port, upstream):
    name = unique("truncated")
    assert_answer(query(port, name, 1), 1, "127.0.0.1")
    require(upstream.count(name, "udp") == 1 and upstream.count(name, "tcp") == 1, "upstream TC did not use one UDP attempt followed by TCP")


def cname_chain_case(port):
    response = query(port, unique("chain"), 1)
    require([record["type"] for record in response["answers"]] == [5, 1], "normal DNS lost its CNAME chain")
    require([record["data"] for record in response["answers"]] == ["canonical.synthetic.test", "127.0.0.1"], "CNAME chain answer changed")


def fragmented_tcp_case(port):
    first_id = secrets.randbits(16)
    requests = [make_query(unique("pipeline"), qtype, identifier=(first_id + index) % 65536)
                for index, qtype in enumerate((1, 16))]
    expected = {struct.unpack_from("!H", request)[0]: parse_dns(request)["questions"] for request in requests}
    wire = b"".join(struct.pack("!H", len(request)) + request for request in requests)
    deadline = time.monotonic() + DNS_TIMEOUT
    with socket.create_connection(("127.0.0.1", port), timeout=DNS_TIMEOUT) as stream:
        for fragment in (wire[:1], wire[1:5], wire[5:]):
            arm_deadline(stream, deadline)
            stream.sendall(fragment)
        stream.shutdown(socket.SHUT_WR)
        for _ in requests:
            size = struct.unpack("!H", exact_deadline(stream, 2, deadline))[0]
            response = parse_dns(exact_deadline(stream, size, deadline))
            require(response["id"] in expected and response["questions"] == expected.pop(response["id"]), "pipelined DNS TCP response lost its question/ID")
        require(not expected, "pipelined DNS response omitted a query")


def fake_reverse_ptr_case(port, upstream):
    name = "4.0.18.198.in-addr.arpa"
    before = upstream.count(name)
    assert_answer(query(port, name, 12), 12, "ptr.synthetic.test")
    require(upstream.count(name) == before + 1, "fake address PTR must use real upstream, not synthesize a pool hostname")


def fake_edns_case(port, upstream):
    name = unique("fakeedns")
    response = query(port, name, 1, udp_size=4096, do=True)
    require(response["rcode"] == 0 and len(response["answers"]) == 1, "fake EDNS A answer missing")
    require(response["answers"][0]["ttl"] == 1 and response["answers"][0]["type"] == 1, "fake EDNS query lost its fake answer")
    require(ipaddress.ip_address(response["answers"][0]["data"]) in ipaddress.ip_network("198.18.0.0/16"), "fake EDNS query returned a real address")
    opts = [record for record in response["additional"] if record["type"] == 41]
    require(len(opts) == 1 and opts[0]["ttl"] & 0x8000 and opts[0]["class"] == 4096 and upstream.count(name) == 0,
            "fake A request-copy must preserve the client's existing OPT payload size and DO locally")


def fake_empty_opt_case(port, upstream, qtype):
    name = unique("fakeemptyopt")
    response = query(port, name, qtype, udp_size=4096, do=True)
    require(response["rcode"] == 0 and not response["answers"], "fake empty response changed its result")
    opts = [record for record in response["additional"] if record["type"] == 41]
    require(len(opts) == 1 and opts[0]["class"] == 1232 and opts[0]["ttl"] & 0x8000,
            "new successful empty response must gain service OPT1232+DO")
    require(upstream.count(name) == 0, "fake empty response unexpectedly used upstream")


def fake_address(port, name):
    response = query(port, name, 1)
    require(response["rcode"] == 0 and len(response["answers"]) == 1, "fake A answer missing")
    answer = response["answers"][0]
    require(answer["type"] == 1 and ipaddress.ip_address(answer["data"]) in ipaddress.ip_network("198.18.0.0/16"), "A answer is not in the synthetic fake range")
    require(answer["ttl"] == 1, "fake IP response TTL is not one second")
    require(response["flags"] & 0x400 and response["flags"] & 0x80, "fake DNS AA/RA flags missing")
    return answer["data"]


def fake_first_case(port, upstream):
    name = unique("first")
    address = fake_address(port, name)
    require(address == "198.18.0.4", "first fake IP must reserve network/gateway/next two addresses")
    require(fake_address(port, name.upper() + ".") == address, "fake IP changed with DNS case/trailing dot")
    time.sleep(1.05)
    require(fake_address(port, name) == address, "fake mapping expired with the DNS answer TTL")
    require(upstream.count(name) == 0, "unfiltered fake A unexpectedly reached upstream")


def fake_empty_case(port, upstream, qtype):
    name = unique("fakeempty")
    response = query(port, name, qtype)
    require(response["rcode"] == 0 and not response["answers"], "fake AAAA/HTTPS/SVCB should be NOERROR with empty answers")
    require(upstream.count(name) == 0, "fake empty answer unexpectedly used upstream")


def fake_other_case(port, upstream, qtype, expected):
    name = unique("fakeother")
    assert_answer(query(port, name, qtype), qtype, expected)
    require(upstream.count(name) == 1, "non-address fake-mode query did not use real upstream")


def filtered_case(port, name, should_fake):
    if should_fake:
        fake_address(port, name)
    else:
        assert_answer(query(port, name, 1), 1, "127.0.0.1")


def fake_tcp_case(mixed, dns_port, origin):
    name = "flow.synthetic.test"
    address = fake_address(dns_port, name)
    tcp_exchange(mixed, origin, host=address)


def fake_udp_case(mixed, dns_port, origin):
    address = fake_address(dns_port, "flow.synthetic.test")
    payload = b"fake-udp-origin-echo"
    with udp.Association(mixed) as association:
        association.send(udp.datagram(address, origin.port, payload))
        response = association.receive()
        require(response == (address, origin.port, payload), "fake UDP reply must restore the original fake IP and port")


def unknown_fake_case(mixed, *, use_udp):
    address = "198.18.255.250"  # Never allocated in this bounded suite.
    if use_udp:
        with udp.Association(mixed) as association:
            association.send(udp.datagram(address, 54321, b"must-not-route-to-guard"))
            require(association.receive(silence=True) is None, "unknown fake IP bypassed missing-mapping rejection")
    else:
        with connect(mixed) as stream:
            result = request_tunnel(stream, "socks5", address, 54321, b"", half_close=False)
            if result["accepted"]:
                require(remaining(stream, allow_reset=True) == b"", "unknown fake IP reached the guard endpoint")


def persistence_cases(checks, name, binary, upstream, disabled, root):
    mixed, dns_port = free_port(), free_port()
    config = configuration(mixed, dns_port, upstream, disabled, fake=True, persist=True)
    directory = root / (name + "-persistence")
    directory.mkdir()
    first_name, second_name = unique("persist"), unique("persist")
    original = None
    with DnsCandidate(name, binary, mixed, config, dns_port=dns_port, directory=directory):
        original = checks.case(f"{name}/persistence/first-address", lambda: fake_address(dns_port, first_name))
        second = checks.case(f"{name}/persistence/second-address", lambda: fake_address(dns_port, second_name))
    with DnsCandidate(name, binary, mixed, config, dns_port=dns_port, directory=directory):
        def restored():
            require(original is not None and second is not None, "initial persistent allocation failed")
            require(fake_address(dns_port, first_name) == original and fake_address(dns_port, second_name) == second,
                    "persistent fake mapping changed after process restart")
            require(fake_address(dns_port, unique("persist")) == "198.18.0.6", "persistent pool cursor did not advance beyond restored addresses")
        checks.case(f"{name}/persistence/restart-mappings-and-cursor", restored)


def run_suite(checks, binaries, go, disabled):
    with tempfile.TemporaryDirectory(prefix="mihomo-dns-interop-") as temp, Upstream() as upstream, PayloadOrigin() as tcp_origin, udp.EchoEndpoint() as udp_origin, RouteSink(b"UNKNOWN-FAKE-MUST-NOT-REACH") as guard:
        root = Path(temp)
        # The backend resolves synthetic target domains only through our local
        # upstream. It never sees an unnormalized fake target from a failed
        # frontend: all unmatched traffic goes to the metadata-only guard.
        backend_mixed, backend_dns = free_port(), free_port()
        backend_directory = root / "go-backend"
        backend_directory.mkdir()
        backend_config = configuration(backend_mixed, backend_dns, upstream, disabled, rules=("MATCH,DIRECT",))
        with DnsCandidate("go-local-backend", go, backend_mixed, backend_config, dns_port=backend_dns, directory=backend_directory):
            proxies = [{"name": "local-node", "type": "socks5", "server": "127.0.0.1", "port": backend_mixed, "udp": True},
                       {"name": "guard", "type": "socks5", "server": "127.0.0.1", "port": guard.port, "udp": True}]
            for name, binary in binaries.items():
                for ipv6 in [False, True]:
                    mixed, dns_port = free_port(), free_port()
                    directory = root / f"{name}-normal-{ipv6}"
                    directory.mkdir()
                    config = configuration(mixed, dns_port, upstream, disabled, ipv6=ipv6)
                    with DnsCandidate(name, binary, mixed, config, dns_port=dns_port, directory=directory):
                        label = f"{name}/normal-ipv6-{ipv6}"
                        for tcp in [False, True]:
                            for qtype, expected in [(1, "127.0.0.1"), (5, "canonical.synthetic.test"), (16, [b"synthetic"]), (12, "ptr.synthetic.test"), (65280, b"opaque-synthetic")]:
                                checks.case(f"{label}/{'tcp' if tcp else 'udp'}/type-{qtype}", lambda t=qtype, e=expected, c=tcp: normal_case(dns_port, t, e, tcp=c))
                            if ipv6:
                                checks.case(f"{label}/{'tcp' if tcp else 'udp'}/AAAA", lambda c=tcp: normal_case(dns_port, 28, "::1", tcp=c))
                            else:
                                def disabled_aaaa(c=tcp):
                                    host = unique("disabled6")
                                    response = query(dns_port, host, 28, tcp=c)
                                    require(response["rcode"] == 0 and not response["answers"] and upstream.count(host) == 0, "disabled IPv6 must return empty AAAA without upstream")
                                checks.case(f"{label}/{'tcp' if tcp else 'udp'}/AAAA-empty", disabled_aaaa)
                            for kind in ["nxdomain", "nodata"]:
                                checks.case(f"{label}/{'tcp' if tcp else 'udp'}/{kind}", lambda k=kind, c=tcp: negative_case(dns_port, k, tcp=c))
                            checks.case(f"{label}/{'tcp' if tcp else 'udp'}/EDNS-DO", lambda c=tcp: edns_case(dns_port, tcp=c))
                        checks.case(label + "/udp-512-truncated", lambda: large_case(dns_port))
                        checks.case(label + "/udp-edns-128-clamped-512", lambda: large_case(dns_port, udp_size=128))
                        checks.case(label + "/udp-edns-1232-truncated", lambda: large_case(dns_port, udp_size=1232))
                        checks.case(label + "/tcp-large-complete", lambda: large_case(dns_port, tcp=True))
                        checks.case(label + "/upstream-udp-TC-to-tcp", lambda: upstream_truncation_case(dns_port, upstream))
                        checks.case(label + "/cname-chain-preserved", lambda: cname_chain_case(dns_port))
                        checks.case(label + "/tcp-fragmented-length-and-pipelined-queries", lambda: fragmented_tcp_case(dns_port))
                        checks.case(label + "/all-upstream-error-SERVFAIL-no-OPT", lambda: failure_opt_case(dns_port))
                        host = unique("cache-observation")
                        before = upstream.count(host)
                        query(dns_port, host, 1)
                        query(dns_port, host, 1)
                        emit("OBSERVATION", case=label + "/default-normal-cache", upstream_queries=upstream.count(host) - before,
                             counted_as_strict_pass=False, expected_policies="Go default LRU4096/stale; Rust initial cache0")

                mixed, dns_port = free_port(), free_port()
                directory = root / (name + "-fake")
                directory.mkdir()
                config = configuration(mixed, dns_port, upstream, disabled, fake=True, proxies=proxies,
                                       rules=("DOMAIN,flow.synthetic.test,local-node", "MATCH,guard"))
                with DnsCandidate(name, binary, mixed, config, dns_port=dns_port, directory=directory):
                    checks.case(name + "/fake/first-reservations-case-TTL", lambda: fake_first_case(dns_port, upstream))
                    for qtype in [28, 64, 65]:
                        checks.case(f"{name}/fake/empty-type-{qtype}", lambda t=qtype: fake_empty_case(dns_port, upstream, t))
                        checks.case(f"{name}/fake/empty-OPT1232-type-{qtype}", lambda t=qtype: fake_empty_opt_case(dns_port, upstream, t))
                    for qtype, expected in [(5, "canonical.synthetic.test"), (16, [b"synthetic"]), (12, "ptr.synthetic.test"), (65280, b"opaque-synthetic")]:
                        checks.case(f"{name}/fake/upstream-type-{qtype}", lambda t=qtype, e=expected: fake_other_case(dns_port, upstream, t, e))
                    checks.case(name + "/fake/allocated-address-PTR-uses-upstream", lambda: fake_reverse_ptr_case(dns_port, upstream))
                    checks.case(name + "/fake/EDNS-DO-local-answer", lambda: fake_edns_case(dns_port, upstream))
                    checks.case(name + "/fake/tcp-domain-rule-origin", lambda: fake_tcp_case(mixed, dns_port, tcp_origin))
                    checks.case(name + "/fake/udp-origin-and-fake-response-header", lambda: fake_udp_case(mixed, dns_port, udp_origin))
                    checks.case(name + "/fake/unknown-tcp-failclosed", lambda: unknown_fake_case(mixed, use_udp=False))
                    checks.case(name + "/fake/unknown-udp-failclosed", lambda: unknown_fake_case(mixed, use_udp=True))

                patterns = ["exact.synthetic.test", "*.one.synthetic.test", ".sub.synthetic.test", "+.root.synthetic.test"]
                filter_cases = [("exact.synthetic.test", True), ("x.exact.synthetic.test", False),
                                ("one.synthetic.test", False), ("x.one.synthetic.test", True), ("x.y.one.synthetic.test", False),
                                ("sub.synthetic.test", False), ("x.sub.synthetic.test", True), ("x.y.sub.synthetic.test", True),
                                ("root.synthetic.test", True), ("x.root.synthetic.test", True)]
                for mode in ["blacklist", "whitelist"]:
                    mixed, dns_port = free_port(), free_port()
                    directory = root / f"{name}-filter-{mode}"
                    directory.mkdir()
                    config = configuration(mixed, dns_port, upstream, disabled, fake=True, filters=patterns, mode=mode)
                    with DnsCandidate(name, binary, mixed, config, dns_port=dns_port, directory=directory):
                        for index, (host, matches) in enumerate(filter_cases):
                            checks.case(f"{name}/fake-filter-{mode}/pattern-{index}", lambda h=host, f=matches == (mode == "whitelist"): filtered_case(dns_port, h, f))
                mixed, dns_port = free_port(), free_port()
                directory = root / f"{name}-filter-bare-star"
                directory.mkdir()
                config = configuration(mixed, dns_port, upstream, disabled, fake=True, filters=["*"])
                with DnsCandidate(name, binary, mixed, config, dns_port=dns_port, directory=directory):
                    for index, host in enumerate(["singlelabel", "two.labels", "many.deep.labels"]):
                        checks.case(f"{name}/fake-filter-bare-star/label-depth-{index+1}", lambda h=host, f=index > 0: filtered_case(dns_port, h, f))
                persistence_cases(checks, name, binary, upstream, disabled, root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    args = parser.parse_args()
    if args.go_only == (args.rust_binary is not None):
        parser.error("supply --rust-binary, or --go-only without a Rust binary")
    binaries = {"go": args.go_binary}
    if args.rust_binary is not None:
        binaries["rust"] = args.rust_binary
    checks = Checks()
    emit("SCOPE", real_nodes=False, dns_upstreams="literal loopback UDP/TCP only", request_retries=0,
         query_timeout_seconds=DNS_TIMEOUT, system_hosts=False, go_only=args.go_only,
         fake_udp_header="must retain original fake address", persistence="independent format per candidate",
         normal_cache="observation; Go4096/stale versus Rust initial0")
    try:
        with socket.socket() as disabled:
            disabled.bind(("127.0.0.1", 0))
            run_suite(checks, binaries, args.go_binary, disabled.getsockname()[1])
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="dns-fixture-or-candidate-lifecycle", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed, go_only=args.go_only)
    return int(bool(checks.failed))


if __name__ == "__main__":
    sys.exit(main())
