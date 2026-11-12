#!/usr/bin/env python3
"""UDP source tracking and control cancellation using synthetic loopback peers.

No functional datagram or proxy request is retried. Readiness uses the existing
native Go post-up/controller barrier. UDP identities are keyed by source; route
and metadata assertions retain the first packet while exact counters aggregate.
"""
from contextlib import contextmanager
import argparse
import socket
import time

import connection_interop as tcp_connections
from controller_interop import request, expect_status
from tcp_interop import AUTH_USER, AUTH_PASS, Checks, binary_path, emit, free_port, require
from udp_interop import Association, EchoEndpoint, datagram


def validate_snapshot(value):
    return tcp_connections.validate_snapshot(value, network=None)


def snapshot(api):
    return validate_snapshot(expect_status(request(api, "GET", "/connections"), 200).json())


def source_tracker(value, port):
    entries = [entry for entry in value["connections"] or []
               if entry["metadata"]["network"] == "udp" and entry["metadata"]["sourcePort"] == str(port)]
    require(len(entries) == 1, "expected exactly one UDP record for this source")
    return entries[0]


def require_metadata(entry, association, mixed, target, *, remote="", user=""):
    expected = {"network": "udp", "type": "Socks5", "sourceIP": "127.0.0.1",
                "sourcePort": str(association.socket.getsockname()[1]),
                "destinationIP": "127.0.0.1", "destinationPort": str(target),
                "inboundIP": "127.0.0.1", "inboundPort": str(mixed), "inboundName": "DEFAULT-SOCKS",
                "inboundUser": user, "host": "", "dnsMode": "normal", "remoteDestination": remote}
    require(all(entry["metadata"][key] == value for key, value in expected.items()),
            "UDP metadata differs from the actual source, first target or inbound")


def configuration(api, mixed, *, proxy_port=None, target_port=1, authenticated=False):
    config = tcp_connections.configuration(api, mixed)
    if authenticated:
        config["authentication"] = [f"{AUTH_USER}:{AUTH_PASS}"]
    if proxy_port is not None:
        config["proxies"] = [{"name": "udp-hop", "type": "socks5", "server": "127.0.0.1",
                              "port": proxy_port, "udp": True, "username": AUTH_USER, "password": AUTH_PASS}]
        config["proxy-groups"] = [{"name": "inner", "type": "select", "proxies": ["udp-hop", "REJECT"]},
                                  {"name": "outer", "type": "select", "proxies": ["inner", "REJECT"]}]
        config["rules"] = [f"DST-PORT,{target_port},outer", "MATCH,REJECT"]
    return config


@contextmanager
def candidate(name, binary, **options):
    api, mixed = free_port(), free_port()
    for _ in range(32):
        if api != mixed:
            break
        mixed = free_port()
    require(api != mixed, "could not reserve distinct UDP fixture listeners")
    config = configuration(api, mixed, **options)
    with tcp_connections.configured_candidate(name, binary, api, mixed, config):
        yield api, mixed


def delete(api, identity=None):
    result = expect_status(request(api, "DELETE", "/connections" + ("/" + identity if identity else "")), 204)
    require(result.body == b"", "DELETE response is not empty")


def control_open(association):
    previous = association.control.gettimeout()
    try:
        association.control.settimeout(.15)
        try:
            association.control.recv(1)
        except socket.timeout:
            return
        raise AssertionError("UDP tracker close ended or altered the SOCKS control stream")
    finally:
        association.control.settimeout(previous)


def wait_absent(api, identity):
    deadline = time.monotonic() + 3
    while True:
        value = snapshot(api)
        if all(entry["id"] != identity for entry in value["connections"] or []):
            return value
        require(time.monotonic() < deadline, "cancelled UDP owner retained its record")
        time.sleep(.01)


def before_first_case(name, binary, _go):
    with candidate(name, binary) as (api, mixed), Association(mixed):
        value = snapshot(api)
        require(value["connections"] is None and value["downloadTotal"] == 0 and value["uploadTotal"] == 0,
                "UDP control handshake created a data connection or counters")


def empty_case(name, binary, _go):
    with EchoEndpoint() as origin, candidate(name, binary) as (api, mixed), Association(mixed) as association:
        association.exchange(origin, b"")
        entry = source_tracker(snapshot(api), association.socket.getsockname()[1])
        require_metadata(entry, association, mixed, origin.port)
        tcp_connections.require_counts(entry, 0, 0)
        require(origin.count() == 1, "empty datagram was not exactly one real UDP packet")
        delete(api, entry["id"])
        wait_absent(api, entry["id"])
        control_open(association)


def multiple_targets_case(name, binary, _go):
    with EchoEndpoint() as first, EchoEndpoint() as second, candidate(name, binary) as (api, mixed), Association(mixed) as association:
        port = association.socket.getsockname()[1]
        association.exchange(first, b"first")
        before = source_tracker(snapshot(api), port)
        require_metadata(before, association, mixed, first.port)
        payload = b"B" * 8192
        association.exchange(second, payload)
        two = snapshot(api)
        require(len(two["connections"] or []) == 1, "one UDP source was split by destination or proxy slot")
        combined = source_tracker(two, port)
        require(combined["id"] == before["id"] and combined["start"] == before["start"]
                and combined["metadata"] == before["metadata"], "first UDP identity or metadata changed")
        tcp_connections.require_counts(combined, 8197, 8197)
        endpoint = association.endpoint
        delete(api, before["id"])
        association.exchange(second, b"new")
        recreated = source_tracker(snapshot(api), port)
        require(recreated["id"] != before["id"] and association.endpoint == endpoint,
                "UDP source did not recreate on the same association after DELETE")
        require_metadata(recreated, association, mixed, second.port)
        tcp_connections.require_counts(recreated, 3, 3)
        final = snapshot(api)
        require(final["uploadTotal"] == 8200 and final["downloadTotal"] == 8200, "source close lost aggregate UDP totals")
        require(first.count() == 1 and second.count() == 2, "UDP functional packet count differs")
        control_open(association)


def isolated_sources_case(name, binary, _go):
    with EchoEndpoint() as origin, candidate(name, binary) as (api, mixed), Association(mixed) as first, Association(mixed) as second:
        first.exchange(origin, b"a"); second.exchange(origin, b"bb")
        before = snapshot(api)
        one = source_tracker(before, first.socket.getsockname()[1])
        two = source_tracker(before, second.socket.getsockname()[1])
        require(one["id"] != two["id"] and len(before["connections"] or []) == 2, "different UDP sources were merged")
        delete(api, one["id"])
        second.exchange(origin, b"ccc")
        surviving = source_tracker(snapshot(api), second.socket.getsockname()[1])
        require(surviving["id"] == two["id"], "closing a different source replaced the survivor")
        tcp_connections.require_counts(surviving, 5, 5)
        first.exchange(origin, b"d")
        replacement = source_tracker(snapshot(api), first.socket.getsockname()[1])
        require(replacement["id"] not in {one["id"], two["id"]}, "source generation reused a prior ID")
        tcp_connections.require_counts(replacement, 1, 1)
        require(origin.count() == 4, "source isolation repeated a functional datagram")


def close_all_case(name, binary, _go):
    with EchoEndpoint() as origin, candidate(name, binary) as (api, mixed), Association(mixed) as first, Association(mixed) as second:
        first.exchange(origin, b"a"); second.exchange(origin, b"b")
        before = snapshot(api)
        require(isinstance(before["connections"], list), "close-all fixture has no source records")
        old = {entry["id"] for entry in before["connections"]}
        require(len(old) == 2, "close-all fixture did not create two sources")
        delete(api)
        first.exchange(origin, b"cc"); second.exchange(origin, b"ddd")
        value = snapshot(api)
        require(len(value["connections"] or []) == 2 and not old.intersection(entry["id"] for entry in value["connections"] or []),
                "DELETE all retained an old source generation or prevented recreation")
        require(value["uploadTotal"] == 7 and value["downloadTotal"] == 7, "DELETE all lost source totals")
        control_open(first); control_open(second)


def malformed_case(name, binary, _go):
    with EchoEndpoint() as origin, candidate(name, binary) as (api, mixed), Association(mixed) as association:
        valid = datagram("127.0.0.1", origin.port, b"invalid")
        for frame in [b"\x00\x00", b"\x01" + valid[1:], valid[:2] + b"\x01" + valid[3:]]:
            association.send(frame)
            require(association.receive(silence=True) is None, "malformed UDP packet produced a reply")
            value = snapshot(api)
            require(value["connections"] is None and value["uploadTotal"] == 0 and value["downloadTotal"] == 0,
                    "malformed UDP packet created a tracker or counters")
        require(origin.count() == 0, "malformed UDP packet reached the origin")
        association.exchange(origin, b"valid")
        tcp_connections.require_counts(source_tracker(snapshot(api), association.socket.getsockname()[1]), 5, 5)


def proxy_chain_case(name, binary, go):
    with EchoEndpoint() as origin, candidate("go", go, authenticated=True) as (_, backend):
        with candidate(name, binary, proxy_port=backend, target_port=origin.port) as (api, mixed), Association(mixed) as association:
            payload = b"proxy-data" * 97
            association.exchange(origin, payload)
            entry = source_tracker(snapshot(api), association.socket.getsockname()[1])
            require_metadata(entry, association, mixed, origin.port, remote="127.0.0.1")
            require(entry["chains"] == ["udp-hop", "inner", "outer"] and entry["providerChains"] == ["", "", ""],
                    "UDP chain is not the actual authenticated proxy/group path")
            require(entry["rule"] == "DstPort" and entry["rulePayload"] == str(origin.port), "UDP first rule differs")
            tcp_connections.require_counts(entry, len(payload), len(payload))
            delete(api, entry["id"])
            association.exchange(origin, b"fresh-proxy")
            require(source_tracker(snapshot(api), association.socket.getsockname()[1])["id"] != entry["id"],
                    "UDP proxy reused its cancelled source identity")


def mixed_totals_case(name, binary, _go):
    with EchoEndpoint() as udp, tcp_connections.StreamingOrigin() as tcp, candidate(name, binary) as (api, mixed):
        with Association(mixed) as association, tcp_connections.open_tunnel(mixed, "socks5", tcp.port, b"tcp") as stream:
            association.exchange(udp, b"udp")
            value = snapshot(api)
            require(len(value["connections"] or []) == 2 and {entry["metadata"]["network"] for entry in value["connections"] or []} == {"tcp", "udp"},
                    "TCP and UDP did not share the same registry")
            require(value["uploadTotal"] == 6 and value["downloadTotal"] == 6, "TCP/UDP totals differ")
            delete(api)
            tcp_connections.closed(stream)
            association.exchange(udp, b"again")
            final = snapshot(api)
            require(len(final["connections"] or []) == 1 and final["uploadTotal"] == 11 and final["downloadTotal"] == 11,
                    "mixed close-all lost totals or failed to recreate UDP")


def authenticated_policy(_name, binary, _go):
    with EchoEndpoint() as origin, candidate("rust", binary, authenticated=True) as (api, mixed), Association(mixed, authenticated=True) as association:
        association.exchange(origin, b"authenticated")
        entry = source_tracker(snapshot(api), association.socket.getsockname()[1])
        require_metadata(entry, association, mixed, origin.port, user=AUTH_USER)
        delete(api, entry["id"])
        association.exchange(origin, b"after-close")
        require_metadata(source_tracker(snapshot(api), association.socket.getsockname()[1]), association, mixed, origin.port, user=AUTH_USER)
        control_open(association)


def control_owner_policy(_name, binary, _go):
    with EchoEndpoint() as origin, candidate("rust", binary) as (api, mixed), Association(mixed) as association:
        association.exchange(origin, b"control-owned")
        identity = source_tracker(snapshot(api), association.socket.getsockname()[1])["id"]
        association.close_control()
        value = wait_absent(api, identity)
        require(value["uploadTotal"] == 13 and value["downloadTotal"] == 13, "control shutdown lost UDP totals")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-binary", type=binary_path, required=True)
    parser.add_argument("--go-only", action="store_true")
    args = parser.parse_args()
    if not args.go_only and args.rust_binary is None:
        parser.error("provide --rust-binary or --go-only")
    if args.go_only and args.rust_binary is not None:
        parser.error("--go-only cannot include --rust-binary")
    common, policy = Checks(), Checks()
    cases = [("before-first-packet", before_first_case), ("empty-payload", empty_case),
             ("source-aggregates-targets-delete-recreate", multiple_targets_case),
             ("sources-remain-independent", isolated_sources_case), ("delete-all-recreates", close_all_case),
             ("malformed-does-not-register", malformed_case), ("authenticated-proxy-chain", proxy_chain_case),
             ("tcp-udp-shared-totals", mixed_totals_case)]
    binaries = [("go", args.go_binary)] + ([] if args.go_only else [("rust", args.rust_binary)])
    for name, binary in binaries:
        for case, check in cases:
            common.case(name + "/" + case, lambda check=check: check(name, binary, args.go_binary))
    if not args.go_only:
        for case, check in [("authenticated-control-identity", authenticated_policy), ("control-owner-releases-source", control_owner_policy)]:
            policy.case("rust-policy/" + case, lambda check=check: check("rust", args.rust_binary, args.go_binary))
    emit("SUMMARY", planned_common_groups=len(cases), strict_passed=common.passed, strict_failed=common.failed,
         rust_policy_passed=policy.passed, rust_policy_failed=policy.failed)
    return int(bool(common.failed or policy.failed))


if __name__ == "__main__":
    raise SystemExit(main())
