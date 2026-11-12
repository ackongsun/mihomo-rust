#!/usr/bin/env python3
"""One-attempt, loopback-only TCP connection REST acceptance for Go and Rust.

Uses existing binaries and private synthetic configurations. Functional HTTP
requests and payloads are never retried. Go readiness uses its native post-up
hook. UDP, traffic streams and WebSocket streaming are outside this batch.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime
import json
import re
import selectors
import socket
import sys
import threading
import time
import uuid

from controller_interop import TOKEN, expect_status, request
from tcp_interop import (START_TIMEOUT, SOCKET_TIMEOUT, Candidate, Checks, binary_path, connect, emit, exact,
                         free_port, remaining, request_tunnel, require)

TAIL = b"synthetic-half-close-tail"
MAX_CLIENTS = 8
METADATA_FIELDS = {
    "network", "type", "sourceIP", "destinationIP", "sourceGeoIP", "destinationGeoIP",
    "sourceIPASN", "destinationIPASN", "sourcePort", "destinationPort", "inboundIP", "inboundPort",
    "inboundName", "inboundUser", "rematchName", "host", "dnsMode", "uid", "process", "processPath",
    "specialProxy", "specialRules", "remoteDestination", "dscp", "sniffHost",
}
TRACKER_FIELDS = {"id", "metadata", "upload", "download", "start", "chains", "providerChains", "rule", "rulePayload"}
SNAPSHOT_FIELDS = {"downloadTotal", "uploadTotal", "connections", "memory"}
RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})")


def unsigned(value):
    return type(value) is int and 0 <= value <= (1 << 64) - 1


def validate_tracker(entry, *, network="tcp"):
    require(isinstance(entry, dict) and set(entry) == TRACKER_FIELDS, "connection public fields differ")
    try:
        identity = uuid.UUID(entry["id"])
    except (ValueError, TypeError, AttributeError) as error:
        raise AssertionError("connection id is not a UUID") from error
    require(identity.version == 4 and identity.variant == uuid.RFC_4122
            and str(identity) == entry["id"], "connection id is not canonical UUIDv4")
    timestamp = entry["start"]
    require(isinstance(timestamp, str) and len(timestamp) <= 64 and RFC3339.fullmatch(timestamp),
            "connection start is not timezone-aware RFC3339")
    try:
        parsed = datetime.fromisoformat(timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp)
    except ValueError as error:
        raise AssertionError("connection start is invalid RFC3339") from error
    require(parsed.tzinfo is not None, "connection start lacks a timezone")
    require(unsigned(entry["upload"]) and unsigned(entry["download"]), "connection byte counters are invalid")
    for field in ["chains", "providerChains"]:
        chain = entry[field]
        require(isinstance(chain, list) and 1 <= len(chain) <= 256
                and all(isinstance(item, str) and len(item) <= 512 for item in chain),
                "connection route chain is invalid")
    require(len(entry["chains"]) == len(entry["providerChains"]), "provider chain length differs")
    require(all(entry["chains"]), "connection chain contains an empty route")
    require(isinstance(entry["rule"], str) and isinstance(entry["rulePayload"], str), "connection rule is not text")
    metadata = entry["metadata"]
    require(isinstance(metadata, dict) and set(metadata) == METADATA_FIELDS, "connection metadata fields differ")
    require(metadata["network"] in (("tcp", "udp") if network is None else (network,)),
            "connection network differs from the fixture")
    for field in ["sourceGeoIP", "destinationGeoIP"]:
        value = metadata[field]
        require(value is None or (isinstance(value, list) and all(isinstance(item, str) for item in value)),
                "connection GeoIP metadata is invalid")
    for field in ["sourcePort", "destinationPort", "inboundPort"]:
        value = metadata[field]
        require(isinstance(value, str) and value.isascii() and value.isdecimal()
                and 0 <= int(value) <= 65535 and str(int(value)) == value,
                "connection port is not a canonical decimal string")
    for field, maximum in [("uid", (1 << 32) - 1), ("dscp", 255)]:
        require(type(metadata[field]) is int and 0 <= metadata[field] <= maximum,
                "connection integer metadata is invalid")
    special = {"sourceGeoIP", "destinationGeoIP", "uid", "dscp"}
    require(all(isinstance(value, str) for key, value in metadata.items() if key not in special),
            "connection text metadata is invalid")
    return entry


def validate_snapshot(value, *, network="tcp"):
    require(isinstance(value, dict) and set(value) == SNAPSHOT_FIELDS, "connection snapshot fields differ")
    require(all(unsigned(value[field]) for field in ["downloadTotal", "uploadTotal", "memory"]),
            "connection global counters are invalid")
    entries = value["connections"]
    require(entries is None or (isinstance(entries, list) and 1 <= len(entries) <= MAX_CLIENTS),
            "empty connections must be null; live fixture collection exceeds its bound")
    for entry in entries or []:
        validate_tracker(entry, network=network)
    identities = [entry["id"] for entry in entries or []]
    require(len(set(identities)) == len(identities), "connection ids are not unique")
    return value


def require_counts(entry, upload, download):
    require(entry["upload"] == upload and entry["download"] == download,
            f"payload counters differ: wanted {upload}/{download}, got {entry['upload']}/{entry['download']}")


def configuration(api, mixed, *, target_port=1, nested=False, rules=None):
    value = {
        "external-controller": f"127.0.0.1:{api}", "secret": TOKEN,
        "mixed-port": mixed, "allow-lan": False, "bind-address": "127.0.0.1",
        "mode": "rule", "log-level": "silent", "ipv6": False,
        "dns": {"enable": False}, "geo-auto-update": False,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "rules": list(rules or ("MATCH,DIRECT",)),
    }
    if nested:
        value["proxy-groups"] = [
            {"name": "inner", "type": "select", "proxies": ["DIRECT", "REJECT"]},
            {"name": "outer", "type": "select", "proxies": ["inner", "REJECT"]},
        ]
        value["rules"] = [f"DST-PORT,{target_port},outer", "MATCH,REJECT"]
    return value


class StreamingOrigin:
    """One owned thread, at most eight clients, no per-connection queues."""

    def __enter__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(MAX_CLIENTS)
        self.listener.setblocking(False)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.serve, name="connection-stream-origin", daemon=True)
        self.thread.start()
        return self

    def serve(self):
        clients = set()
        with selectors.DefaultSelector() as selector:
            selector.register(self.listener, selectors.EVENT_READ)
            try:
                while not self.stop.is_set():
                    for event, _ in selector.select(.1):
                        stream = event.fileobj
                        if stream is self.listener:
                            try:
                                client, _ = self.listener.accept()
                            except OSError:
                                continue
                            if len(clients) >= MAX_CLIENTS:
                                client.close()
                                continue
                            client.settimeout(2)
                            clients.add(client)
                            selector.register(client, selectors.EVENT_READ)
                            continue
                        try:
                            payload = stream.recv(4096)
                            if payload:
                                stream.sendall(payload)
                                continue
                            stream.sendall(TAIL)
                        except OSError:
                            pass
                        selector.unregister(stream)
                        clients.remove(stream)
                        stream.close()
            finally:
                for stream in clients:
                    stream.close()

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(3)
        self.listener.close()
        require(not self.thread.is_alive(), "stream origin did not stop within its ownership deadline")


@contextmanager
def candidate(name, binary, **options):
    api, mixed = free_port(), free_port()
    for _ in range(32):
        if api != mixed:
            break
        mixed = free_port()
    require(api != mixed, "could not reserve distinct fixture ports")
    config = configuration(api, mixed, **options)
    with configured_candidate(name, binary, api, mixed, config):
        yield api, mixed


@contextmanager
def configured_candidate(name, binary, api, mixed, config):
    deadline = time.monotonic() + START_TIMEOUT
    with Candidate(name, binary, mixed, json.dumps(config), go_ready=name == "go") as owner:
        # The mixed listener and controller have separate startup lifecycles.
        # Probe only the controller socket, using the original total deadline;
        # no feature request is sent or retried as part of startup readiness.
        while (left := deadline - time.monotonic()) > 0:
            require(owner.process.poll() is None, "candidate exited before its controller listened")
            try:
                with socket.create_connection(("127.0.0.1", api), timeout=min(.1, left)):
                    pass
            except OSError:
                time.sleep(min(.02, max(0, deadline - time.monotonic())))
                continue
            yield api, mixed
            return
        raise AssertionError("controller did not listen within the original startup deadline")


def snapshot(api, path="/connections"):
    response = expect_status(request(api, "GET", path), 200)
    require(response.headers.get("content-type", "").startswith("application/json"), "snapshot is not JSON")
    return validate_snapshot(response.json())


def one_tracker(value):
    entries = value["connections"]
    require(isinstance(entries, list) and len(entries) == 1, "expected exactly one live TCP tracker")
    return entries[0]


def closed(stream):
    stream.settimeout(2)
    try:
        require(stream.recv(1) == b"", "closed connection returned unexpected bytes")
    except ConnectionResetError:
        pass


def open_tunnel(mixed, protocol, target, payload=b"early-connection-payload", *, host="127.0.0.1"):
    stream = connect(mixed)
    try:
        result = request_tunnel(stream, protocol, host, target, payload, half_close=False)
        require(result["accepted"], "connection fixture tunnel was rejected")
        require(exact(stream, len(payload)) == payload, "persistent TCP echo payload differs")
        return stream
    except BaseException:
        stream.close()
        raise


def require_metadata(entry, stream, mixed, protocol, target, *, host="127.0.0.1"):
    metadata = entry["metadata"]
    expected = {
        "network": "tcp", "type": {"socks4": "Socks4", "socks5": "Socks5", "http": "HTTPS"}[protocol],
        "sourceIP": "127.0.0.1", "sourcePort": str(stream.getsockname()[1]),
        "destinationIP": "127.0.0.1", "destinationPort": str(target),
        "inboundIP": "127.0.0.1", "inboundPort": str(mixed), "inboundUser": "", "host": "localhost" if host == "localhost" else "",
        "dnsMode": "hosts" if host == "localhost" else "normal", "remoteDestination": "127.0.0.1",
    }
    require(all(metadata[key] == value for key, value in expected.items()), "actual TCP metadata differs")


def empty_case(name, binary):
    with candidate(name, binary) as (api, _):
        expected = {"downloadTotal": 0, "uploadTotal": 0, "connections": None}
        for path in ["/connections", "/connections/", "/connections?interval=invalid"]:
            value = snapshot(api, path)
            require({key: value[key] for key in expected} == expected,
                    "new candidate has connections/totals or interpreted an ordinary interval")
            # validate_snapshot already checks RSS is an unsigned byte count.
            # A running sampler may update it before this observation.


def authorization_case(name, binary):
    with candidate(name, binary) as (api, _):
        for method, path in [("GET", "/connections"), ("DELETE", "/connections"),
                             ("DELETE", "/connections/invalid")]:
            expect_status(request(api, method, path, authorization=False), 401)
        expect_status(request(api, "GET", "/connections?token=" + TOKEN, authorization=False), 401)
        for path in ["/connections/invalid", "/connections/00000000-0000-4000-8000-000000000001", "/connections"]:
            for _ in range(2):
                expect_status(request(api, "DELETE", path), 204)


def live_case(name, binary, protocol, *, nested=False, host="127.0.0.1"):
    early = b"early-connection-payload"
    large = bytes((index * 17 + 31) % 251 for index in range(70001))
    with StreamingOrigin() as origin, candidate(name, binary, target_port=origin.port, nested=nested) as (api, mixed):
        with open_tunnel(mixed, protocol, origin.port, early, host=host) as stream:
            first = one_tracker(snapshot(api))
            require_metadata(first, stream, mixed, protocol, origin.port, host=host)
            require_counts(first, len(early), len(early))
            chain = ["DIRECT", "inner", "outer"] if nested else ["DIRECT"]
            require(first["chains"] == chain and first["providerChains"] == [""] * len(chain), "actual route chain differs")
            require(first["rule"] == ("DstPort" if nested else "Match")
                    and first["rulePayload"] == (str(origin.port) if nested else ""), "matched rule differs")
            stream.sendall(large)
            require(exact(stream, len(large)) == large, "large persistent TCP payload differs")
            second = one_tracker(snapshot(api))
            require(second["id"] == first["id"] and second["start"] == first["start"], "tracker identity changed during one connection")
            count = len(early) + len(large)
            require_counts(second, count, count)
            expect_status(request(api, "DELETE", "/connections/" + first["id"]), 204)
            closed(stream)
            expect_status(request(api, "DELETE", "/connections/" + first["id"]), 204)
            final = snapshot(api)
            require(final["connections"] is None, "closed connection remains in snapshot")
            require(final["uploadTotal"] == count and final["downloadTotal"] == count, "closed connection totals were lost")


def close_all_case(name, binary):
    with StreamingOrigin() as origin, candidate(name, binary) as (api, mixed):
        with open_tunnel(mixed, "socks5", origin.port, b"a") as first, open_tunnel(mixed, "http", origin.port, b"b") as second:
            before = snapshot(api)
            entries = before["connections"]
            require(isinstance(entries, list) and len(entries) == 2, "simultaneous connections were merged or omitted")
            identities = {entry["id"] for entry in entries}
            expect_status(request(api, "DELETE", "/connections"), 204)
            closed(first)
            closed(second)
            require(snapshot(api)["connections"] is None, "DELETE all retained a prior connection")
            with open_tunnel(mixed, "socks4", origin.port, b"c") as replacement:
                entry = one_tracker(snapshot(api))
                require(entry["id"] not in identities, "DELETE all prevented a new independent connection")
                expect_status(request(api, "DELETE", "/connections/" + entry["id"]), 204)
                closed(replacement)
            after = snapshot(api)
            require(after["connections"] is None and after["uploadTotal"] == 3 and after["downloadTotal"] == 3,
                    "DELETE all lost totals or retained replacement tracker")


def half_close_case(name, binary):
    payload = b"half-close-upload"
    with StreamingOrigin() as origin, candidate(name, binary) as (api, mixed):
        with open_tunnel(mixed, "socks5", origin.port, payload) as stream:
            require_counts(one_tracker(snapshot(api)), len(payload), len(payload))
            stream.shutdown(socket.SHUT_WR)
            require(remaining(stream) == TAIL, "half-close tail was lost")
        final = snapshot(api)
        require(final["connections"] is None, "completed half-close retained a tracker")
        require(final["uploadTotal"] == len(payload) and final["downloadTotal"] == len(payload) + len(TAIL),
                "half-close tail was not counted")


def failed_dial_case(name, binary):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        with candidate(name, binary) as (api, mixed):
            with connect(mixed) as stream:
                result = request_tunnel(stream, "socks5", "127.0.0.1", unavailable.getsockname()[1], b"", half_close=False)
                require(result["accepted"], "dial failure changed the successful inbound handshake")
                # A dial may consume the existing TCP setup deadline. API
                # cancellation's two-second close budget is a different contract.
                stream.settimeout(SOCKET_TIMEOUT)
                require(remaining(stream, allow_reset=True) == b"", "failed dial returned tunnel data")
            final = snapshot(api)
            require(final["connections"] is None and final["uploadTotal"] == 0 and final["downloadTotal"] == 0,
                    "failed dial created a tracker or payload totals")


def websocket_policy(name, binary):
    with candidate(name, binary) as (api, _):
        response = request(api, "GET", "/connections", headers={"Upgrade": "websocket"})
        expect_status(response, 400)
        require("connections" not in response.json(), "invalid WebSocket handshake was disguised as a snapshot")


def drop_close_policy(name, binary):
    with candidate(name, binary, rules=("MATCH,REJECT-DROP",)) as (api, mixed):
        with connect(mixed) as stream:
            result = request_tunnel(stream, "socks5", "127.0.0.1", 1, b"", half_close=False)
            require(result["accepted"], "DROP changed the successful inbound handshake")
            stream.settimeout(.3)
            try:
                stream.recv(1)
            except socket.timeout:
                pass
            else:
                raise AssertionError("idle DROP ended before observation")
            entry = one_tracker(snapshot(api))
            require_counts(entry, 0, 0)
            require(entry["chains"] == ["REJECT-DROP"], "DROP tracker omitted its actual route")
            expect_status(request(api, "DELETE", "/connections/" + entry["id"]), 204)
            closed(stream)
            require(snapshot(api)["connections"] is None, "closed DROP retained a tracker")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", required=True, type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    args = parser.parse_args()
    common, policy = Checks(), Checks()
    cases = [("empty-shape-slash-interval", empty_case), ("auth-idempotent-close", authorization_case)]
    cases += [(protocol + "-metadata-bytes-close", lambda name, binary, protocol=protocol: live_case(name, binary, protocol))
              for protocol in ["socks4", "socks5", "http"]]
    cases += [("nested-actual-chain-rule", lambda name, binary: live_case(name, binary, "socks5", nested=True)),
              ("builtin-hosts-metadata-bytes-close", lambda name, binary: live_case(name, binary, "socks5", host="localhost")),
              ("close-all-and-new-connection", close_all_case), ("half-close-tail-totals", half_close_case),
              ("failed-dial-untracked", failed_dial_case)]
    for name, binary in [("go", args.go_binary), ("rust", args.rust_binary)]:
        for case, check in cases:
            common.case(name + "/" + case, lambda check=check: check(name, binary))
    for case, check in [("websocket-invalid-handshake-400", websocket_policy), ("drop-close-cancels-delay", drop_close_policy)]:
        policy.case("rust-policy/" + case, lambda check=check: check("rust", args.rust_binary))
    emit("SUMMARY", planned_common_groups=len(cases), strict_passed=common.passed, strict_failed=common.failed,
         rust_policy_passed=policy.passed, rust_policy_failed=policy.failed)
    return int(bool(common.failed or policy.failed))


if __name__ == "__main__":
    sys.exit(main())
