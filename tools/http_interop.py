#!/usr/bin/env python3
"""Raw loopback HTTP-forward acceptance against fixed Rust and Go binaries.

Only synthetic configurations and local origin servers are used. Ordinary
HTTP bodies, trailers and upgrades are parsed from raw sockets so another HTTP
client library cannot hide forwarding mistakes. Bounded resource-policy and
upgrade-half-close differences are reported separately from strict checks.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
from typing import BinaryIO, Callable

from tcp_interop import (
    AUTH_PASS,
    AUTH_USER,
    Candidate,
    Checks,
    SOCKET_TIMEOUT,
    binary_path,
    configuration,
    connect,
    emit,
    free_port,
    require,
)


MAX_HEAD = 65536
MAX_BODY = 262144
EARLY_CLIENT = b"client-upgrade-early"
EARLY_ORIGIN = b"origin-upgrade-early"
LATE_CLIENT = b"client-upgrade-later"
HALF_CLOSE_REPLY = b"origin-after-client-half-close"


def line(reader: BinaryIO, limit: int = MAX_HEAD) -> bytes:
    value = reader.readline(limit + 1)
    require(len(value) <= limit, "fixture HTTP line exceeded its bound")
    require(value.endswith(b"\r\n"), "truncated or malformed HTTP line")
    return value[:-2]


def read_head(reader: BinaryIO, *, allow_eof: bool = False) -> tuple[bytes, dict[str, str]] | None:
    first = reader.readline(MAX_HEAD + 1)
    if first == b"" and allow_eof:
        return None
    require(first.endswith(b"\r\n") and len(first) <= MAX_HEAD, "invalid HTTP start line")
    consumed = len(first)
    headers: dict[str, str] = {}
    while True:
        item = line(reader)
        consumed += len(item) + 2
        require(consumed <= MAX_HEAD, "fixture HTTP head exceeded its bound")
        if not item:
            return first[:-2], headers
        name, separator, value = item.partition(b":")
        require(bool(separator), "invalid HTTP header field")
        key, text = name.decode("ascii").lower(), value.strip().decode("latin1")
        headers[key] = headers[key] + ", " + text if key in headers else text


def read_n(reader: BinaryIO, count: int, first_data: threading.Event | None = None) -> bytes:
    require(0 <= count <= MAX_BODY, "fixture body exceeds its bound")
    result = bytearray()
    while len(result) < count:
        chunk = reader.read1(min(4096, count - len(result)))
        require(bool(chunk), "unexpected EOF in an HTTP body")
        result.extend(chunk)
        if first_data is not None:
            first_data.set()
    return bytes(result)


def body(
    reader: BinaryIO,
    headers: dict[str, str],
    *,
    response: bool = False,
    first_data: threading.Event | None = None,
) -> tuple[bytes, dict[str, str]]:
    if headers.get("transfer-encoding", "").lower() == "chunked":
        result = bytearray()
        while True:
            size = int(line(reader, 4096).split(b";", 1)[0], 16)
            if size == 0:
                trailers: dict[str, str] = {}
                total = 0
                while True:
                    item = line(reader, 8192)
                    total += len(item) + 2
                    require(total <= 8192, "fixture trailer exceeded its bound")
                    if not item:
                        return bytes(result), trailers
                    name, separator, value = item.partition(b":")
                    require(bool(separator), "invalid HTTP trailer")
                    trailers[name.decode("ascii").lower()] = value.strip().decode("latin1")
            require(size <= MAX_BODY - len(result), "chunked body exceeds its bound")
            result.extend(read_n(reader, size, first_data))
            require(read_n(reader, 2) == b"\r\n", "missing chunk terminator")
    if "content-length" in headers:
        return read_n(reader, int(headers["content-length"]), first_data), {}
    if response:
        result = bytearray()
        while True:
            chunk = reader.read1(4096)
            if not chunk:
                return bytes(result), {}
            result.extend(chunk)
            require(len(result) <= MAX_BODY, "close-delimited body exceeds its bound")
    return b"", {}


def read_response(reader: BinaryIO, method: str = "GET", *, allow_eof: bool = False) -> dict[str, object] | None:
    parsed = read_head(reader, allow_eof=allow_eof)
    if parsed is None:
        return None
    status_line, headers = parsed
    parts = status_line.split(b" ", 2)
    require(len(parts) >= 2 and parts[0] in (b"HTTP/1.0", b"HTTP/1.1"), "invalid proxy HTTP response")
    status = int(parts[1])
    if method == "HEAD" or status < 200 or status in (204, 304):
        payload, trailers = b"", {}
    else:
        payload, trailers = body(reader, headers, response=True)
    return {"status": status, "headers": headers, "body": payload, "trailers": trailers}


class RawOrigin:
    """A single bounded thread serves raw HTTP connections sequentially."""

    def __init__(self, name: str):
        self.name = name
        self.lock = threading.Lock()
        self.active: socket.socket | None = None
        self.request_count = 0
        self.first_data = threading.Event()
        self.cancel_started = threading.Event()
        self.cancelled = threading.Event()

    def __enter__(self) -> RawOrigin:
        self.stopped = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, name=f"http-origin-{self.name}", daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stopped.set()
        self.listener.close()
        with self.lock:
            if self.active is not None:
                try:
                    self.active.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.active.close()
        self.thread.join(2.0)
        require(not self.thread.is_alive(), "raw origin did not stop within its deadline")

    def count(self) -> int:
        with self.lock:
            return self.request_count

    def serve(self) -> None:
        while not self.stopped.is_set():
            try:
                stream, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                self.active = stream
            try:
                with stream, stream.makefile("rb") as reader:
                    stream.settimeout(SOCKET_TIMEOUT)
                    self.handle(stream, reader)
            except (OSError, AssertionError, ValueError):
                # A cancelled/truncated client is local to this connection.
                pass
            finally:
                with self.lock:
                    self.active = None

    def handle(self, stream: socket.socket, reader: BinaryIO) -> None:
        parsed = read_head(reader)
        require(parsed is not None, "missing origin request")
        request_line, headers = parsed
        method, target, version = request_line.decode("ascii").split(" ", 2)
        require(version in ("HTTP/1.0", "HTTP/1.1"), "bad origin request version")
        with self.lock:
            self.request_count += 1
        if target == "/cancel":
            self.cancel_started.set()
            try:
                require(reader.read(1) == b"", "cancelled request sent unexpected body data")
            except ConnectionResetError:
                pass
            self.cancelled.set()
            return
        if target == "/upgrade":
            require(headers.get("upgrade", "").lower() == "test-stream", "upgrade protocol was lost")
            require("upgrade" in headers.get("connection", "").lower(), "upgrade Connection token was lost")
            require("proxy-authorization" not in headers, "upgrade leaked proxy credentials")
            stream.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test-stream\r\n\r\n" + EARLY_ORIGIN)
            require(read_n(reader, len(EARLY_CLIENT)) == EARLY_CLIENT, "upgrade lost client pre-read bytes")
            stream.sendall(b"echo:" + EARLY_CLIENT)
            require(read_n(reader, len(LATE_CLIENT)) == LATE_CLIENT, "upgrade lost later client bytes")
            stream.sendall(b"echo:" + LATE_CLIENT)
            require(reader.read(1) == b"", "upgrade client half-close was not propagated")
            stream.sendall(HALF_CLOSE_REPLY)
            return
        payload, trailers = body(reader, headers, first_data=self.first_data)
        if target == "/chunked-response":
            stream.sendall(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Origin-Checksum\r\n"
                b"Connection: X-Origin-Hop\r\nX-Origin-Hop: remove-me\r\nProxy-Authenticate: remove-me\r\n\r\n"
                b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Origin-Checksum: done\r\n\r\n"
            )
            return
        summary = {
            "origin": self.name,
            "method": method,
            "target": target,
            "headers": headers,
            "body_len": len(payload),
            "body_sha256": hashlib.sha256(payload).hexdigest(),
            "trailers": trailers,
        }
        encoded = json.dumps(summary, sort_keys=True).encode()
        connection = "X-Origin-Hop, close" if target == "/mixed-close-hop" else "X-Origin-Hop"
        head = (
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(encoded)}\r\n"
            f"Content-Type: application/json\r\nConnection: {connection}\r\n"
            "X-Origin-Hop: remove-me\r\nProxy-Authenticate: remove-me\r\n\r\n"
        ).encode()
        stream.sendall(head + (b"" if method == "HEAD" else encoded))


def authorization(valid: bool = True) -> str:
    password = AUTH_PASS if valid else "incorrect"
    return "Basic " + base64.b64encode(f"{AUTH_USER}:{password}".encode()).decode()


def request(
    origin: RawOrigin,
    method: str,
    path: str,
    headers: tuple[tuple[str, str], ...] = (),
    *,
    uri_origin: RawOrigin | None = None,
) -> bytes:
    uri_origin = uri_origin or origin
    lines = [
        f"{method} http://127.0.0.1:{uri_origin.port}{path} HTTP/1.1",
        f"Host: 127.0.0.1:{origin.port}",
    ]
    lines += [f"{name}: {value}" for name, value in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def summary(response: dict[str, object] | None, origin: RawOrigin, target: str) -> dict[str, object]:
    require(response is not None and response["status"] == 200, "valid HTTP forward did not return 200")
    headers = response["headers"]
    require("x-origin-hop" not in headers and "proxy-authenticate" not in headers, "response leaked hop-by-hop fields")
    data = json.loads(response["body"])
    require(data["origin"] == origin.name, "HTTP request reached the wrong origin")
    require(data["target"] == target, "absolute-form target was not rewritten to origin-form")
    require(data["headers"].get("host") == f"127.0.0.1:{origin.port}", "forward changed the effective Host header")
    require("proxy-authorization" not in data["headers"] and "proxy-connection" not in data["headers"], "request leaked proxy-only fields")
    return data


def get_headers(port: int, origin: RawOrigin, other: RawOrigin) -> None:
    headers = (
        ("Proxy-Authorization", authorization()),
        ("Connection", "X-Request-Hop, Keep-Alive"),
        ("X-Request-Hop", "remove-me"),
        ("Keep-Alive", "timeout=4"),
        ("TE", "trailers"),
    )
    with connect(port) as stream, stream.makefile("rb") as reader:
        stream.sendall(request(origin, "GET", "/get?synthetic=1", headers, uri_origin=other))
        data = summary(read_response(reader), origin, "/get?synthetic=1")
    require(data["method"] == "GET", "forward changed the method")
    require(not any(key in data["headers"] for key in ("x-request-hop", "keep-alive", "te")), "request leaked Connection-nominated hop fields")


def upload(port: int, origin: RawOrigin, *, chunked: bool, ambiguous: bool = False) -> None:
    # Exceed ordinary 4 KiB I/O coalescing before waiting: the contract is
    # streaming before the complete body, not flushing every tiny write.
    prefix, suffix = b"streamed-prefix-" * 512, b"body" * 4096
    payload = prefix + suffix
    origin.first_data.clear()
    headers = [("Content-Length", "999" if ambiguous else str(len(payload)))]
    if chunked:
        headers = (headers if ambiguous else []) + [("Transfer-Encoding", "chunked"), ("Trailer", "X-Checksum")]
    with connect(port) as stream, stream.makefile("rb") as reader:
        stream.sendall(request(origin, "POST", "/upload", tuple(headers)))
        if chunked:
            stream.sendall(f"{len(prefix):x}\r\n".encode() + prefix + b"\r\n")
        else:
            stream.sendall(prefix)
        require(origin.first_data.wait(2.0), "proxy buffered the entire upload before forwarding its prefix")
        if chunked:
            stream.sendall(f"{len(suffix):x}\r\n".encode() + suffix + b"\r\n0\r\nX-Checksum: synthetic\r\n\r\n")
        else:
            stream.sendall(suffix)
        data = summary(read_response(reader), origin, "/upload")
    require(data["body_len"] == len(payload) and data["body_sha256"] == hashlib.sha256(payload).hexdigest(), "upload body was corrupted")
    if chunked:
        require(data["trailers"].get("x-checksum") == "synthetic", "chunked request trailer was lost")
    if ambiguous:
        require("content-length" not in data["headers"], "chunked TE did not remove conflicting Content-Length")


def head_no_body(port: int, origin: RawOrigin) -> None:
    with connect(port) as stream, stream.makefile("rb") as reader:
        stream.sendall(request(origin, "HEAD", "/head"))
        response = read_response(reader, "HEAD")
        require(response is not None and response["status"] == 200, "HEAD did not return 200")
        require(int(response["headers"].get("content-length", "0")) > 0, "HEAD lost representation length")
        require(reader.read(1) == b"", "HEAD emitted a response body")


def chunked_response(port: int, origin: RawOrigin) -> None:
    with connect(port) as stream, stream.makefile("rb") as reader:
        stream.sendall(request(origin, "GET", "/chunked-response"))
        response = read_response(reader)
    require(response is not None and response["status"] == 200 and response["body"] == b"hello world", "chunked response was corrupted")
    require(response["trailers"].get("x-origin-checksum") == "done", "response trailer was lost")
    require("x-origin-hop" not in response["headers"] and "proxy-authenticate" not in response["headers"], "chunked response leaked hop fields")


def keep_alive(port: int, first: RawOrigin, second: RawOrigin, *, authenticated: bool) -> None:
    sequence = [(first, "/first", True, authorization())]
    sequence += [(second, "/second", authenticated, None)]
    if authenticated:
        sequence.append((first, "/third", False, authorization(False)))
    with connect(port) as stream, stream.makefile("rb") as reader:
        for origin, path, persistent, token in sequence:
            fields = [("Proxy-Connection", "keep-alive" if persistent else "close")]
            if token is not None:
                fields.append(("Proxy-Authorization", token))
            stream.sendall(request(origin, "GET", path, tuple(fields)))
            response = read_response(reader)
            summary(response, origin, path)
            if persistent:
                require(response["headers"].get("proxy-connection", "").lower() == "keep-alive", "proxy keep-alive response marker was lost")
                require(response["headers"].get("keep-alive") == "timeout=4", "proxy keep-alive timeout differs from Go")
        require(reader.read(1) == b"", "last non-persistent response did not close the connection")


def auth_failure(port: int, origin: RawOrigin, *, missing: bool) -> None:
    fields = () if missing else (("Proxy-Authorization", authorization(False)),)
    before = origin.count()
    with connect(port) as stream, stream.makefile("rb") as reader:
        stream.sendall(request(origin, "GET", "/auth-failure", fields))
        response = read_response(reader)
    require(response is not None and response["status"] == (407 if missing else 403), "HTTP forward authentication returned wrong status")
    require(origin.count() == before, "failed authentication reached the origin")
    if missing:
        require("proxy-authenticate" in response["headers"], "407 did not include a challenge")


def upgrade(port: int, origin: RawOrigin, *, require_half_close: bool) -> dict[str, object]:
    fields = (("Connection", "Upgrade"), ("Upgrade", "test-stream"), ("Proxy-Authorization", authorization()))
    with connect(port) as stream, stream.makefile("rb") as reader:
        stream.sendall(request(origin, "GET", "/upgrade", fields) + EARLY_CLIENT)
        response = read_response(reader)
        require(response is not None and response["status"] == 101, "upgrade did not return 101")
        require(response["headers"].get("upgrade", "").lower() == "test-stream", "101 lost the upgrade protocol")
        require(read_n(reader, len(EARLY_ORIGIN)) == EARLY_ORIGIN, "upgrade lost server pre-read bytes")
        require(read_n(reader, len(b"echo:" + EARLY_CLIENT)) == b"echo:" + EARLY_CLIENT, "upgrade lost client pre-read bytes")
        stream.sendall(LATE_CLIENT)
        require(read_n(reader, len(b"echo:" + LATE_CLIENT)) == b"echo:" + LATE_CLIENT, "upgrade later traffic was corrupted")
        stream.shutdown(socket.SHUT_WR)
        tail = bytearray()
        while True:
            try:
                item = reader.read1(4096)
            except ConnectionResetError:
                break
            if not item:
                break
            tail.extend(item)
            require(len(tail) <= len(HALF_CLOSE_REPLY), "upgrade returned unexpected post-half-close bytes")
    delivered = bytes(tail) == HALF_CLOSE_REPLY
    require(bytes(tail) in (b"", HALF_CLOSE_REPLY), "upgrade corrupted the post-half-close response")
    if require_half_close:
        require(delivered, "Rust upgrade did not preserve full write-half-close semantics")
    return {"delivered_after_half_close": delivered}


def conflicting_lengths(port: int, origin: RawOrigin) -> None:
    before = origin.count()
    with connect(port) as stream, stream.makefile("rb") as reader:
        stream.sendall(request(origin, "POST", "/conflicting-length", (("Content-Length", "4"), ("Content-Length", "5"))) + b"body")
        try:
            response = read_response(reader, allow_eof=True)
        except ConnectionResetError:
            response = None
    require(response is None or response["status"] >= 400, "different Content-Length values were accepted")
    require(origin.count() == before, "ambiguous Content-Length request reached the origin")


def cancelled_upstream(port: int, origin: RawOrigin) -> None:
    origin.cancel_started.clear()
    origin.cancelled.clear()
    stream = connect(port)
    try:
        stream.sendall(request(origin, "GET", "/cancel"))
        require(origin.cancel_started.wait(2.0), "cancel fixture did not receive the request")
    finally:
        stream.close()
    require(origin.cancelled.wait(2.0), "frontend disconnect did not cancel the upstream request")


def drop_wait_and_cancel(name: str, binary: Path, origin: RawOrigin, *, client_first: bool) -> None:
    port = free_port()
    before = origin.count()
    stream = None
    try:
        with Candidate(name, binary, port, configuration(port, rules=("MATCH,REJECT-DROP",))):
            stream = connect(port)
            # Ordinary HTTP needs a response rather than a successful CONNECT
            # reply. No body or write-half-close is sent to finish Go's DROP
            # write side before the default 60-second read delay.
            stream.sendall(request(origin, "GET", "/drop"))
            stream.settimeout(0.3)
            try:
                stream.recv(1)
            except socket.timeout:
                pass
            else:
                raise AssertionError("ordinary HTTP DROP replied or closed before the short delay observation")
            require(origin.count() == before, "DROP request reached the origin")
            if client_first:
                # A real frontend disconnect, not SHUT_WR. Candidate cleanup
                # must remain bounded even with the DROP deadline pending.
                stream.close()
                stream = None
        if stream is not None:
            stream.settimeout(1.0)
            try:
                require(stream.recv(1) == b"", "shutdown left an ordinary HTTP DROP connection alive")
            except ConnectionResetError:
                pass
        require(origin.count() == before, "cancelled DROP request reached the origin")
    finally:
        if stream is not None:
            stream.close()


def oversized_head(port: int, origin: RawOrigin, *, rust: bool) -> dict[str, object]:
    before = origin.count()
    fields = (("X-Large", "x" * 16384),)
    with connect(port) as stream, stream.makefile("rb") as reader:
        stream.sendall(request(origin, "GET", "/large-head", fields))
        try:
            response = read_response(reader, allow_eof=True)
        except ConnectionResetError:
            response = None
    forwarded = origin.count() != before
    if rust:
        require(not forwarded and (response is None or response["status"] >= 400), "Rust did not enforce its bounded request-head policy")
    else:
        summary(response, origin, "/large-head")
    return {"forwarded": forwarded, "status": None if response is None else response["status"]}


def mixed_close_hop(port: int, origin: RawOrigin, *, rust: bool) -> dict[str, object]:
    # Fixed Go's transport consumes the entire Connection header when it sees
    # close, before the proxy can remove other nominated fields. Preserve this
    # exact regression input as an observation; Rust need not copy the leak.
    with connect(port) as stream, stream.makefile("rb") as reader:
        stream.sendall(request(origin, "GET", "/mixed-close-hop"))
        response = read_response(reader)
    require(response is not None and response["status"] == 200, "mixed Connection fixture did not return 200")
    leaked = "x-origin-hop" in response["headers"]
    require(not leaked if rust else leaked, "mixed-close hop behavior differs from the documented candidate contract")
    require("proxy-authenticate" not in response["headers"], "mixed-close response leaked proxy-only authentication")
    return {"connection_nominated_header_leaked": leaked}


def observation_probe(checks: Checks, name: str, probe: Callable[[], object]) -> object:
    try:
        return probe()
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        # A policy failure is fatal to the final result, but must not prevent
        # the remaining ordinary forward/Go checks from being exercised.
        checks.failed += 1
        emit("FAIL", case=name, error=str(error))
        return {"error": str(error)}


def suite(checks: Checks, binaries: dict[str, Path], first: RawOrigin, second: RawOrigin) -> None:
    half_close: dict[str, object] = {}
    large_heads: dict[str, object] = {}
    mixed_hops: dict[str, object] = {}
    for name, binary in binaries.items():
        port = free_port()
        with Candidate(name, binary, port, configuration(port)):
            cases = [
                ("get-host-rewrite-hop-fields", lambda: get_headers(port, first, second)),
                ("post-content-length-streaming", lambda: upload(port, first, chunked=False)),
                ("post-chunked-trailers-streaming", lambda: upload(port, first, chunked=True)),
                ("head-no-body", lambda: head_no_body(port, first)),
                ("chunked-response-trailers", lambda: chunked_response(port, first)),
                ("keep-alive-cross-target", lambda: keep_alive(port, first, second, authenticated=False)),
                ("different-content-length-rejected", lambda: conflicting_lengths(port, first)),
                ("chunked-overrides-content-length", lambda: upload(port, first, chunked=True, ambiguous=True)),
                ("upgrade-pre-read-bidirectional", lambda: upgrade(port, first, require_half_close=name == "rust")),
            ]
            for case, check in cases:
                result = checks.case(f"http/{name}/{case}", check)
                if case == "upgrade-pre-read-bidirectional" and result is not None:
                    half_close[name] = result
            large_heads[name] = observation_probe(checks, f"http/{name}/request-head-policy", lambda: oversized_head(port, first, rust=name == "rust"))
            mixed_hops[name] = observation_probe(checks, f"http/{name}/mixed-close-hop-policy", lambda: mixed_close_hop(port, first, rust=name == "rust"))
            checks.case(f"http/{name}/frontend-disconnect-cancels-upstream", lambda: cancelled_upstream(port, first))
        port = free_port()
        with Candidate(name, binary, port, configuration(port, authenticated=True)):
            checks.case(f"http/{name}/trusted-auth-cache-cross-target", lambda: keep_alive(port, first, second, authenticated=True))
            for missing in (False, True):
                checks.case(f"http/{name}/{'missing' if missing else 'bad'}-auth", lambda m=missing: auth_failure(port, first, missing=m))
        for client_first in (False, True):
            checks.case(
                f"http/{name}/ordinary-drop-delay-{'client' if client_first else 'server'}-cancel",
                lambda c=client_first: drop_wait_and_cancel(name, binary, first, client_first=c),
            )
    checks.observe("http-upgrade/write-half-close-capability", half_close)
    checks.observe("http-forward/request-head-resource-policy", large_heads)
    checks.observe("http-forward/mixed-close-connection-hop-field", mixed_hops)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", required=True, type=binary_path)
    parser.add_argument("--go-binary", required=True, type=binary_path)
    args = parser.parse_args()
    checks = Checks()
    try:
        with RawOrigin("first") as first, RawOrigin("second") as second:
            suite(checks, {"rust": args.rust_binary, "go": args.go_binary}, first, second)
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="http-fixture-or-policy-observation", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed, observations=checks.observations, observed_differences=checks.differences)
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
