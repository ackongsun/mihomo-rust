#!/usr/bin/env python3
"""Custom hosts acceptance against prebuilt Rust and fixed Go cores.

Every DNS endpoint, proxy and application target is owned loopback. Functional
requests are never retried. Only separately named DNS readiness probes may
repeat. Go uses the existing native post-up barrier. No build, download, real
configuration, subscription or router is accessed.
"""
from __future__ import annotations

import argparse
import ast
import copy
from contextlib import ExitStack, contextmanager
import hashlib
import ipaddress
import json
from pathlib import Path
import select
import socket
import struct
import time

import dns_interop as dns
import udp_interop as udp
from controller_interop import TOKEN, request as api_request
from go_loopback import GoLoopbackBridge
from reload_http_interop import put
from tcp_interop import Candidate, binary_path, free_port, request_tunnel, require

IO_SECONDS = 4.0
MAX_BODY = 8192
PAYLOAD = b"owned-hosts-upload\x00\xff"
TAIL = b"owned-hosts-tail-after-fin\x00\xfe"
ROOT = Path(__file__).resolve().parent.parent
GO_REVISION = "ac017cdd246ce8bd547653d927e7bf77d7ee73d5"


def digest(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def ledger(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def remaining(deadline):
    value = deadline - time.monotonic()
    require(value > 0, "owned hosts action deadline expired")
    return value


def read_exact(stream, count, deadline):
    require(0 <= count <= MAX_BODY, "owned payload exceeds read budget")
    result = bytearray()
    while len(result) < count:
        stream.settimeout(remaining(deadline))
        chunk = stream.recv(count - len(result))
        require(bool(chunk), "owned payload truncated")
        result.extend(chunk)
    return bytes(result)


def read_eof(stream, deadline):
    result = bytearray()
    while True:
        stream.settimeout(remaining(deadline))
        chunk = stream.recv(min(4096, MAX_BODY + 1 - len(result)))
        if not chunk:
            return bytes(result)
        result.extend(chunk)
        require(len(result) <= MAX_BODY, "owned payload exceeded EOF budget")


def read_head(stream, deadline):
    result = bytearray()
    while not result.endswith(b"\r\n\r\n"):
        require(len(result) < MAX_BODY, "owned HTTP head exceeds limit")
        result.extend(read_exact(stream, 1, deadline))
    return bytes(result)


class DeadlineStream:
    def __init__(self, stream, deadline):
        self.stream, self.deadline = stream, deadline

    def recv(self, count):
        self.stream.settimeout(remaining(self.deadline))
        return self.stream.recv(count)

    def sendall(self, data):
        self.stream.settimeout(remaining(self.deadline))
        self.stream.sendall(data)

    def shutdown(self, how):
        self.stream.shutdown(how)


class LocalDns(dns.Upstream):
    """Reuse the bounded server, adding qtype/ID to its actual request ledger."""

    def answer(self, packet, transport):
        parsed = dns.parse_dns(packet)
        require(len(parsed["questions"]) == 1, "owned DNS expects one question")
        name, qtype, _ = parsed["questions"][0]
        with self.lock:
            require(len(self.records) < 4096, "owned DNS ledger exceeded limit")
            self.records.append((name, transport, qtype, parsed["id"]))
        if qtype == 1:
            data = ipaddress.ip_address("127.0.0.1").packed
        elif qtype == 28:
            # Ordinary fallback is deliberately single-family. Go may race
            # both returned families, leaving a valid zero-byte losing TCP
            # attempt in the other target backlog. Hosts IPv6 overrides are
            # exercised independently and still use the real owned ::1 target.
            return dns.reply(packet)
        elif qtype == 16:
            data = b"\x0eowned-upstream"
        else:
            return dns.reply(packet)
        return dns.reply(packet, answers=[dns.resource(name, qtype, 0, data)])

    def snapshot(self):
        with self.lock:
            return list(self.records)


class Targets:
    """Own both address families at one TCP/UDP port before launching a core."""

    def __init__(self, stack):
        self.tcp, self.udp = {}, {}
        for host, family in (("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)):
            listener = socket.socket(family, socket.SOCK_STREAM)
            stack.callback(listener.close)
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind((host, 0 if not self.tcp else self.port))
            listener.listen(8)
            if not self.tcp:
                self.port = listener.getsockname()[1]
            self.tcp[host] = listener
            endpoint = socket.socket(family, socket.SOCK_DGRAM)
            stack.callback(endpoint.close)
            if family == socket.AF_INET6:
                endpoint.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            endpoint.bind((host, self.port))
            self.udp[host] = endpoint

    def accept(self, expected, deadline):
        ready, _, _ = select.select(list(self.tcp.values()), [], [], remaining(deadline))
        require(bool(ready), "actual hosts target accepted no TCP connection")
        require(len(ready) == 1, "unexpected duplicate target connections")
        listener = ready[0]
        host = next(host for host, value in self.tcp.items() if value is listener)
        require(host in expected, f"actual TCP target {host} differs from hosts mapping")
        stream, peer = listener.accept()
        require(ipaddress.ip_address(peer[0]).is_loopback, "target peer escaped loopback")
        return stream, host

    def quiet(self):
        ready, _, _ = select.select([*self.tcp.values(), *self.udp.values()], [], [], .05)
        observed = [("tcp" if endpoint in self.tcp.values() else "udp", endpoint.getsockname())
                    for endpoint in ready]
        require(not ready, f"unrequested or duplicate flow reached an owned target: {observed}")


class HostsCandidate(Candidate):
    def __init__(self, engine, binary, config):
        super().__init__("hosts-" + engine, binary, config["mixed-port"], json.dumps(config),
                         go_ready=engine == "go")
        self.api = int(config["external-controller"].rsplit(":", 1)[1])
        self.dns_port = int(config["dns"]["listen"].rsplit(":", 1)[1])
        self.document = config

    def assert_alive(self):
        require(self.process.poll() is None, "hosts candidate exited before action")


def distinct_ports(count):
    values = []
    for _ in range(32):
        value = free_port()
        if value not in values:
            values.append(value)
        if len(values) == count:
            return values
    raise AssertionError("distinct fixture port allocation exhausted")


def configuration(upstream, hosts, *, dns_hosts=True, fake=False, rules=None, proxies=None):
    mixed, api, dns_port = distinct_ports(3)
    options = {"enable": True, "listen": f"127.0.0.1:{dns_port}",
               "enhanced-mode": "fake-ip" if fake else "normal", "ipv6": False,
               "nameserver": [f"127.0.0.1:{upstream.port}"],
               "default-nameserver": [f"127.0.0.1:{upstream.port}"],
               "use-hosts": dns_hosts, "use-system-hosts": False}
    if fake:
        options.update({"fake-ip-range": "198.18.0.1/16", "fake-ip-filter": [],
                        "fake-ip-filter-mode": "blacklist"})
    return {"mixed-port": mixed, "external-controller": f"127.0.0.1:{api}", "secret": TOKEN,
            "allow-lan": False, "bind-address": "127.0.0.1", "mode": "rule",
            "log-level": "silent", "geo-auto-update": False, "ipv6": True,
            "profile": {"store-selected": False, "store-fake-ip": False},
            "hosts": hosts, "dns": options, "rules": rules or ["MATCH,DIRECT"],
            "proxies": proxies or []}


@contextmanager
def session(engine, binary, config, result):
    candidate = HostsCandidate(engine, binary, config)
    row = {"config": ledger(json.dumps(config, sort_keys=True).encode()),
           "go_native_post_up": engine == "go", "core_returncode": None, "readiness": []}
    result["processes"].append(row)
    try:
        with candidate:
            deadline = time.monotonic() + 15
            for attempt in range(16):
                candidate.assert_alive()
                name = f"ready-{len(result['processes'])}-{attempt}.hosts.synthetic.test"
                evidence = {"name": name, "counted_as_functional": False, "passed": False}
                row["readiness"].append(evidence)
                try:
                    value = dns.query(candidate.dns_port, name, 1, identifier=0xF000 + attempt)
                    require(value["rcode"] == 0, "DNS readiness answer failed")
                    require(time.monotonic() < deadline, "DNS readiness exceeded absolute deadline")
                    evidence["passed"] = True
                    break
                except OSError as error:
                    evidence["error"] = type(error).__name__
                    require(time.monotonic() < deadline, "DNS readiness expired")
            else:
                raise AssertionError("DNS readiness attempt budget exhausted")
            with GoLoopbackBridge(candidate.port) as bridge:
                candidate.tunnel_port = bridge.port
                yield candidate
    finally:
        if hasattr(candidate, "process"):
            row["core_returncode"] = candidate.process.returncode


def assert_dns(response, name, qtype, expected, *, cname=None, local=True):
    """Strict content check used by native cases and fixture negative tests."""
    require(response["rcode"] == 0 and response["flags"] & 0x8000, "DNS response failed")
    require(response["questions"] == [(name.rstrip("."), qtype, 1)], "original DNS question changed")
    answers = response["answers"]
    cnames = [r for r in answers if r["type"] == 5]
    require([(r["name"], r["data"]) for r in cnames]
            == ([] if cname is None else [(name.rstrip("."), cname)]), "DNS alias owner or target changed")
    require(all(r["class"] == 1 for r in cnames), "DNS CNAME class changed")
    addresses = [r for r in answers if r["type"] == qtype and qtype in (1, 28)]
    require(len(addresses) == len(expected), "DNS IP answer count changed")
    require(sorted(r["data"] for r in addresses) == sorted(expected), "DNS IP answer set changed")
    require(len(answers) == len(addresses) + len(cnames), "unexpected DNS answer records")
    expected_owner = name.rstrip(".") if cname is None else cname
    require(all(r["name"] == expected_owner and r["class"] == 1 for r in addresses),
            "DNS address owner/class changed")
    if local:
        require(response["flags"] & 0x400 and response["flags"] & 0x80, "hosts AA/RA flags missing")
        require(all(r["ttl"] == 10 for r in answers), "hosts TTL differs from fixed Go")


def query(candidate, result, name, qtype, expected, *, tcp=False, cname=None, local=True):
    response = dns.query(candidate.dns_port, name, qtype, tcp=tcp)
    row = {"kind": "dns-tcp" if tcp else "dns-udp", "name": name, "qtype": qtype,
           "response": response, "functional_retries": 0}
    result["actions"].append(row)
    assert_dns(response, name, qtype, expected, cname=cname, local=local)
    return response


def assert_no_lookup(upstream, before):
    require(upstream.snapshot() == before, "custom hosts leaked a DNS query to owned upstream")


def tunnel(candidate, targets, result, name, *, protocol="socks5", expected=("127.0.0.1",), hold=False):
    deadline = time.monotonic() + IO_SECONDS
    client = socket.create_connection(("127.0.0.1", candidate.tunnel_port), timeout=remaining(deadline))
    upstream = None
    transferred = False
    try:
        reply = request_tunnel(DeadlineStream(client, deadline), protocol, name, targets.port, PAYLOAD,
                               half_close=False)
        require(reply["accepted"], "actual domain tunnel rejected")
        upstream, actual = targets.accept(expected, deadline)
        require(read_exact(upstream, len(PAYLOAD), deadline) == PAYLOAD, "early payload changed")
        row = {"kind": protocol, "name": name, "target": actual, "upload": ledger(PAYLOAD),
               "functional_retries": 0, "closed": False}
        result["actions"].append(row)
        if hold:
            transferred = True
            return client, upstream, row
        finish_tunnel(client, upstream, row)
    finally:
        if not transferred:
            client.close()
            if upstream is not None:
                upstream.close()


def finish_tunnel(client, upstream, row):
    deadline = time.monotonic() + IO_SECONDS
    client.shutdown(socket.SHUT_WR)
    require(read_eof(upstream, deadline) == b"", "tunnel EOF/upload boundary changed")
    upstream.settimeout(remaining(deadline))
    upstream.sendall(TAIL)
    upstream.shutdown(socket.SHUT_WR)
    require(read_eof(client, deadline) == TAIL, "tunnel tail after FIN changed")
    row.update(closed=True, download=ledger(TAIL), terminal="eof")


def datagram(candidate, targets, result, name, *, expected=("127.0.0.1",)):
    deadline = time.monotonic() + IO_SECONDS
    with udp.Association(candidate.tunnel_port) as association:
        association.send(udp.datagram(name, targets.port, PAYLOAD))
        ready, _, _ = select.select(list(targets.udp.values()), [], [], remaining(deadline))
        require(len(ready) == 1, "owned UDP target missing or duplicated")
        endpoint = ready[0]
        actual = next(host for host, value in targets.udp.items() if value is endpoint)
        require(actual in expected, "actual UDP destination differs from hosts mapping")
        endpoint.settimeout(remaining(deadline))
        received, peer = endpoint.recvfrom(MAX_BODY + 1)
        require(received == PAYLOAD and ipaddress.ip_address(peer[0]).is_loopback, "UDP payload/peer changed")
        endpoint.sendto(TAIL + received, peer)
        reply = association.receive()
        require(reply == (actual, targets.port, TAIL + PAYLOAD), "UDP reply endpoint or payload changed")
        result["actions"].append({"kind": "socks5-udp", "name": name, "target": actual,
                                  "upload": ledger(received), "download": ledger(reply[2]),
                                  "functional_retries": 0})


def exact_multi(engine, binary, upstream, targets, result):
    hosts = {"override.hosts.test": "127.0.0.2", "localhost": "::1",
             "multi.hosts.test": ["127.0.0.1", "127.0.0.2", "::1"],
             "single-list.hosts.test": ["127.0.0.2"]}
    with session(engine, binary, configuration(upstream, hosts), result) as candidate:
        before = upstream.snapshot()
        for tcp in (False, True):
            query(candidate, result, "override.hosts.test", 1, ["127.0.0.2"], tcp=tcp)
            query(candidate, result, "OvErRiDe.HoStS.TeSt.", 1, ["127.0.0.2"], tcp=tcp)
            query(candidate, result, "localhost", 28, ["::1"], tcp=tcp)
            query(candidate, result, "multi.hosts.test", 1, ["127.0.0.1", "127.0.0.2"], tcp=tcp)
            query(candidate, result, "multi.hosts.test", 28, ["::1"], tcp=tcp)
            query(candidate, result, "single-list.hosts.test", 1, ["127.0.0.2"], tcp=tcp)
            query(candidate, result, "single-list.hosts.test", 28, [], tcp=tcp)
        assert_no_lookup(upstream, before)


def aliases(engine, binary, upstream, targets, result):
    hosts = {"first.hosts.test": "second.hosts.test", "second.hosts.test": ["final.hosts.test"],
             "final.hosts.test": "127.0.0.1"}
    for tag in ("udp", "tcp"):
        hosts[f"dangling-{tag}.hosts.test"] = f"middle-{tag}.hosts.test"
        hosts[f"middle-{tag}.hosts.test"] = f"canonical-{tag}.upstream.test"
    with session(engine, binary, configuration(upstream, hosts), result) as candidate:
        before = upstream.snapshot()
        for tcp in (False, True):
            query(candidate, result, "first.hosts.test", 1, ["127.0.0.1"], tcp=tcp)
            query(candidate, result, "first.hosts.test", 5, [], tcp=tcp, cname="second.hosts.test")
        assert_no_lookup(upstream, before)
        for tag, tcp in (("udp", False), ("tcp", True)):
            original, canonical = f"dangling-{tag}.hosts.test", f"canonical-{tag}.upstream.test"
            offset = len(upstream.snapshot())
            query(candidate, result, original, 1, ["127.0.0.1"], tcp=tcp, cname=canonical, local=False)
            rows = upstream.snapshot()[offset:]
            require([(r[0], r[2]) for r in rows] == [(canonical, 1)],
                    "dangling DNS alias did not query final canonical exactly once")


def wildcards(engine, binary, upstream, targets, result):
    hosts = {"*.star.hosts.test": "127.0.0.2", ".dot.hosts.test": "127.0.0.2",
             "+.plus.hosts.test": "127.0.0.2", "a.*.middle.hosts.test": "127.0.0.2",
             "exact.plus.hosts.test": "127.0.0.1"}
    checks = [("one.star.hosts.test", True), ("star.hosts.test", False),
              ("deep.one.star.hosts.test", False), ("one.dot.hosts.test", True),
              ("deep.one.dot.hosts.test", True), ("dot.hosts.test", False),
              ("plus.hosts.test", True), ("deep.one.plus.hosts.test", True),
              ("a.b.middle.hosts.test", True), ("a.b.c.middle.hosts.test", False)]
    with session(engine, binary, configuration(upstream, hosts), result) as candidate:
        for index, (name, hit) in enumerate(checks):
            offset = len(upstream.snapshot())
            query(candidate, result, name, 1, ["127.0.0.2" if hit else "127.0.0.1"],
                  tcp=bool(index % 2), local=hit)
            require(len(upstream.snapshot()) - offset == int(not hit), "wildcard hit/miss DNS routing changed")
        before = upstream.snapshot()
        query(candidate, result, "exact.plus.hosts.test", 1, ["127.0.0.1"])
        assert_no_lookup(upstream, before)


def switches_and_flows(engine, binary, upstream, targets, result):
    hosts = {"data.hosts.test": "127.0.0.1", "data-alias.hosts.test": "data.hosts.test",
             "dns-disabled.hosts.test": "127.0.0.2"}
    with session(engine, binary, configuration(upstream, hosts, dns_hosts=False), result) as candidate:
        offset = len(upstream.snapshot())
        query(candidate, result, "dns-disabled.hosts.test", 1, ["127.0.0.1"], local=False)
        require(len(upstream.snapshot()) == offset + 1, "use-hosts:false did not reach DNS upstream")
        before = upstream.snapshot()
        tunnel(candidate, targets, result, "data-alias.hosts.test")
        tunnel(candidate, targets, result, "data.hosts.test", protocol="http")
        datagram(candidate, targets, result, "data-alias.hosts.test")
        assert_no_lookup(upstream, before)
        targets.quiet()


def routing(engine, binary, upstream, targets, result):
    hosts = {"start.hosts.test": "middle.hosts.test", "middle.hosts.test": "end.hosts.test",
             "end.hosts.test": "127.0.0.1"}
    for label, rules in (("first-alias-once", ["DOMAIN,middle.hosts.test,DIRECT", "MATCH,REJECT"]),
                         ("full-ip-hint", ["IP-CIDR,127.0.0.1/32,DIRECT,no-resolve", "MATCH,REJECT"])):
        with session(engine, binary, configuration(upstream, hosts, rules=rules), result) as candidate:
            before = upstream.snapshot()
            tunnel(candidate, targets, result, "start.hosts.test")
            datagram(candidate, targets, result, "start.hosts.test")
            assert_no_lookup(upstream, before)
            result["actions"].append({"kind": "routing-contract", "contract": label})
            targets.quiet()


def proxy_ip_target(engine, binary, upstream, targets, result):
    with socket.socket() as proxy:
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(2)
        nodes = [{"name": "via", "type": "http", "server": "proxy.hosts.test",
                  "port": proxy.getsockname()[1]}]
        hosts = {"proxy.hosts.test": "127.0.0.1", "proxy-target.hosts.test": "127.0.0.1"}
        config = configuration(upstream, hosts, rules=["MATCH,via"], proxies=nodes)
        with session(engine, binary, config, result) as candidate:
            before = upstream.snapshot()
            deadline = time.monotonic() + IO_SECONDS
            with socket.create_connection(("127.0.0.1", candidate.tunnel_port), timeout=IO_SECONDS) as client:
                # CONNECT acknowledges before outbound establishment in both cores.
                reply = request_tunnel(DeadlineStream(client, deadline), "http", "proxy-target.hosts.test",
                                       targets.port, PAYLOAD, half_close=False)
                require(reply["accepted"], "HTTP front did not acknowledge CONNECT")
                proxy.settimeout(remaining(deadline))
                backend, _ = proxy.accept()
                with backend:
                    head = read_head(backend, deadline)
                    require(head.split(b"\r\n", 1)[0]
                            == f"CONNECT 127.0.0.1:{targets.port} HTTP/1.1".encode(),
                            "TCP outbound proxy did not receive custom hosts IP target")
                    backend.sendall(b"HTTP/1.1 200 Owned\r\n\r\n")
                    require(read_exact(backend, len(PAYLOAD), deadline) == PAYLOAD, "proxied payload changed")
                    row = {"kind": "http-outbound-IP-target", "proxy_connect_head": ledger(head),
                           "upload": ledger(PAYLOAD), "functional_retries": 0}
                    finish_tunnel(client, backend, row)
                    result["actions"].append(row)
            assert_no_lookup(upstream, before)
            targets.quiet()


def reload_hosts(engine, binary, upstream, targets, result):
    hosts = {"reload.hosts.test": "127.0.0.1"}
    config = configuration(upstream, hosts)
    with session(engine, binary, config, result) as candidate, ExitStack() as held:
        query(candidate, result, "reload.hosts.test", 1, ["127.0.0.1"])
        client, backend, old = tunnel(candidate, targets, result, "reload.hosts.test", hold=True)
        held.callback(client.close)
        held.callback(backend.close)
        changed = copy.deepcopy(config)
        changed["hosts"]["reload.hosts.test"] = "::1"
        put(candidate, payload=changed)
        result["actions"].append({"kind": "put-hosts", "status": 204, "functional_retries": 0})
        for tcp in (False, True):
            query(candidate, result, "reload.hosts.test", 28, ["::1"], tcp=tcp)
            query(candidate, result, "reload.hosts.test", 1, [], tcp=tcp)
        tunnel(candidate, targets, result, "reload.hosts.test", expected=("::1",))
        tunnel(candidate, targets, result, "reload.hosts.test", protocol="http", expected=("::1",))
        datagram(candidate, targets, result, "reload.hosts.test", expected=("::1",))
        post_reload = b"still-old-generation"
        client.sendall(post_reload)
        require(read_exact(backend, len(post_reload), time.monotonic() + IO_SECONDS) == post_reload,
                "existing tunnel moved or lost bytes after hosts reload")
        old["post_reload_upload"] = ledger(post_reload)
        finish_tunnel(client, backend, old)
        # Reject a malformed value rather than weakening it into a usable host.
        invalid = copy.deepcopy(changed)
        invalid["hosts"]["reload.hosts.test"] = []
        put(candidate, payload=invalid, expected=400)
        query(candidate, result, "reload.hosts.test", 28, ["::1"])
        tunnel(candidate, targets, result, "reload.hosts.test", expected=("::1",))
        removed = copy.deepcopy(changed)
        removed["hosts"] = {}
        put(candidate, payload=removed)
        offset = len(upstream.snapshot())
        query(candidate, result, "reload.hosts.test", 1, ["127.0.0.1"], local=False)
        require(len(upstream.snapshot()) == offset + 1, "removed hosts entry did not restore upstream lookup")
        tunnel(candidate, targets, result, "reload.hosts.test", expected=("127.0.0.1", "::1"))
        targets.quiet()


def fake_hosts(engine, binary, upstream, targets, result):
    hosts = {"fake-custom.hosts.test": "127.0.0.1", "fake-v6.hosts.test": "::1",
             "fake-alias.hosts.test": "fake-custom.hosts.test"}
    with session(engine, binary, configuration(upstream, hosts, fake=True), result) as candidate:
        before = upstream.snapshot()
        for tcp in (False, True):
            query(candidate, result, "fake-custom.hosts.test", 1, ["127.0.0.1"], tcp=tcp)
            query(candidate, result, "fake-v6.hosts.test", 28, ["::1"], tcp=tcp)
            query(candidate, result, "fake-alias.hosts.test", 1, ["127.0.0.1"], tcp=tcp)
        assert_no_lookup(upstream, before)
        tunnel(candidate, targets, result, "fake-alias.hosts.test")
        assert_no_lookup(upstream, before)
        name = "fake-miss.upstream.test"
        response = dns.query(candidate.dns_port, name, 1)
        require(response["rcode"] == 0 and len(response["answers"]) == 1, "Fake-IP miss response changed")
        address = response["answers"][0]["data"]
        require(ipaddress.ip_address(address) in ipaddress.ip_network("198.18.0.0/16"),
                "hosts miss did not retain Fake-IP allocation")
        result["actions"].append({"kind": "fake-miss-allocation", "response": response})
        assert_no_lookup(upstream, before)
        tunnel(candidate, targets, result, address, expected=("127.0.0.1", "::1"))
        require(upstream.count(name) > 0, "Fake-IP actual flow omitted owned upstream resolution")
        targets.quiet()


def dangling_internal(engine, binary, upstream, targets, result):
    require(engine == "rust", "dangling internal canonical fix is a Rust policy")
    hosts = {"node-alias.hosts.test": "node-mid.hosts.test",
             "node-mid.hosts.test": "node-canonical.upstream.test"}
    config = configuration(upstream, hosts)
    with session(engine, binary, config, result) as candidate:
        before = len(upstream.snapshot())
        tunnel(candidate, targets, result, "node-alias.hosts.test", expected=("127.0.0.1", "::1"))
        rows = upstream.snapshot()[before:]
        require(rows and all(r[0] == "node-canonical.upstream.test" for r in rows),
                "internal dangling alias failed to resolve final canonical name")
        require(any(r[2] == 1 for r in rows), "internal canonical A request absent")
        targets.quiet()


CASES = (("exact-multi-and-dns-ipv6-disabled", exact_multi),
         ("local-and-dangling-alias-dns", aliases),
         ("go-trie-wildcards-and-exact-priority", wildcards),
         ("dns-use-hosts-switch-and-real-flows", switches_and_flows),
         ("first-alias-and-full-ip-routing-hints", routing),
         ("tcp-outbound-proxy-receives-hosts-ip", proxy_ip_target),
         ("hosts-reload-invalid-last-good-and-removal", reload_hosts),
         ("fake-ip-independent-hosts-path", fake_hosts))


def source_dependencies():
    """Record the complete local helper import graph, not just direct imports."""
    pending, found = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop()
        if path in found:
            continue
        found.add(path)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            modules = ([item.name for item in node.names] if isinstance(node, ast.Import)
                       else [node.module] if isinstance(node, ast.ImportFrom) and node.level == 0 else [])
            for module in modules:
                if module and "." not in module:
                    dependency = ROOT / "tools" / (module + ".py")
                    if dependency.is_file():
                        pending.append(dependency)
    return sorted(found)


def run_case(engine, binary, label, action, *, policy=False):
    row = {"engine": engine, "case": label, "classification": "rust-policy" if policy else "common",
           "passed": False, "failure": None, "functional_retries": 0,
           "processes": [], "actions": [], "upstream_queries": []}
    started = time.monotonic()
    try:
        with ExitStack() as stack:
            targets = Targets(stack)
            upstream = stack.enter_context(LocalDns())
            try:
                action(engine, binary, upstream, targets, row)
            finally:
                row["upstream_queries"] = [dict(name=n, transport=t, qtype=q, identifier=i,
                                                 readiness=n.startswith("ready-"))
                                            for n, t, q, i in upstream.snapshot()]
        require(row["processes"] and all(p["core_returncode"] == 0 for p in row["processes"]),
                "candidate cleanup did not observe every TERM exit0")
        row["passed"] = True
    except Exception as error:
        row["failure"] = {"type": type(error).__name__, "message": str(error)[:512]}
    row["elapsed_seconds"] = time.monotonic() - started
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", required=True, type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    sources = [*source_dependencies(), args.rust_binary, args.go_binary]
    identities = {str(p): dict(bytes=p.stat().st_size, sha256=digest(p)) for p in sources}
    report = {"schema_version": 1, "reference_commit": GO_REVISION, "inputs_before": identities,
              "scope": "Eight common process groups plus one independent Rust dangling-internal policy",
              "limitations": "No real nodes, router, transparent interception, all malformed-config bounds, performance or full reload equivalence",
              "functional_retries": 0, "cases": [], "failures": []}
    with args.output.open("x", encoding="utf-8") as output:
        try:
            for engine, binary in (("rust", args.rust_binary), ("go", args.go_binary)):
                for label, action in CASES:
                    row = run_case(engine, binary, label, action)
                    report["cases"].append(row)
                    print(json.dumps({"kind": "PASS" if row["passed"] else "FAIL", "engine": engine,
                                      "case": label, "failure": row["failure"]}), flush=True)
            report["cases"].append(run_case("rust", args.rust_binary, "dangling-internal-canonical",
                                             dangling_internal, policy=True))
            report["inputs_after"] = {str(p): dict(bytes=p.stat().st_size, sha256=digest(p)) for p in sources}
            require(report["inputs_after"] == identities, "acceptance input changed during execution")
        except Exception as error:
            report["failures"].append({"type": type(error).__name__, "message": str(error)[:512]})
        finally:
            report["common_passed"] = sum(c["passed"] and c["classification"] == "common" for c in report["cases"])
            report["policy_passed"] = sum(c["passed"] and c["classification"] == "rust-policy" for c in report["cases"])
            report["complete_without_failure"] = (len(report["cases"]) == 17 and report["common_passed"] == 16
                and report["policy_passed"] == 1 and not report["failures"] and report.get("inputs_after") == identities)
            output.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"kind": "SUMMARY", "common_passed": report["common_passed"],
                      "policy_passed": report["policy_passed"],
                      "complete_without_failure": report["complete_without_failure"]}), flush=True)
    return 0 if report["complete_without_failure"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
