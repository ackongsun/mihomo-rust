#!/usr/bin/env python3
"""Cleartext HTTP/2 prior-knowledge sniffing through authenticated TCP tunnels.

Uses prebuilt Go/Rust cores and caller-driven loopback SOCKS sinks. This checks
HTTP sniffing only: no HTTP/2 outbound, gRPC, h2c Upgrade or TLS-ALPN handshake.
Only readiness and read-only metadata observations repeat; functional actions do
not retry. HPACK fixture encoding uses small literal/indexed fields and a fixed
RFC 7541 Huffman vector, without an external Python HPACK dependency.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, nullcontext
import copy
import hashlib
import http.client as clientlib
import json
from pathlib import Path
import socket
import sys
import tempfile

import sniff_interop as base
from tcp_interop import Checks, binary_path, emit, require

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
FRAME_LIMIT = 16384
ENCODED_STRING_LIMIT = 8192
HUFFMAN_HOST = "www.example.com"
HUFFMAN_VECTOR = bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")
GO_SHA256 = "a499107ba3be8bde82dd8f55944fd82df9505ba88ca59bbd3f818322070fbd8e"
COMMON_GROUPS = 6
STATIC_NAMES = {":authority": 1, ":method": 2, ":path": 4, ":scheme": 6, "host": 38}


def integer(value, prefix, mask=0):
    require(type(value) is int and 0 <= value <= base.MAX_PREREAD
            and type(prefix) is int and 1 <= prefix <= 8
            and type(mask) is int and 0 <= mask <= 255,
            "invalid bounded HPACK fixture integer")
    maximum = (1 << prefix) - 1
    require(mask & maximum == 0, "HPACK fixture mask overlaps integer bits")
    if value < maximum:
        return bytes([mask | value])
    result = bytearray([mask | maximum])
    value -= maximum
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def raw_string(value):
    require(isinstance(value, str), "HPACK fixture string must be text")
    data = value.encode("ascii")
    require(len(data) <= ENCODED_STRING_LIMIT, "HPACK fixture string exceeds encoded field bound")
    return integer(len(data), 7) + data


def literal(name, value, *, huffman=False):
    require(name in STATIC_NAMES, "unsupported HPACK fixture static name")
    name_bytes = integer(STATIC_NAMES[name], 4)
    if huffman:
        require(value == HUFFMAN_HOST, "only the fixed RFC Huffman fixture is encoded")
        return name_bytes + integer(len(HUFFMAN_VECTOR), 7, 0x80) + HUFFMAN_VECTOR
    return name_bytes + raw_string(value)


def header_block(*, authority=base.SNI, host=None, huffman=False):
    block = b"\x82\x86\x84"  # :method GET, :scheme http, :path /.
    if authority is not None:
        block += literal(":authority", authority, huffman=huffman)
    if host is not None:
        block += literal("host", host)
    return block


def dynamic_block(name, value):
    require(name in (":authority", "host"), "unsupported dynamic-name fixture")
    # Seed an empty value: it cannot itself produce a sniffable host. The later
    # literal must resolve dynamic name index 62 to recover the nonempty host.
    seed = b"\x40" + raw_string(name) + raw_string("")
    referenced = integer(62, 4) + raw_string(value)
    return b"\x82\x86\x84" + seed + referenced


def _frame_header(length, kind, flags, stream):
    require(type(length) is int and 0 <= length < (1 << 24), "invalid fixture frame length")
    require(type(kind) is int and 0 <= kind <= 255 and type(flags) is int and 0 <= flags <= 255
            and type(stream) is int and 0 <= stream < (1 << 31), "invalid fixture frame fields")
    return length.to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big")


def frame(kind, flags, stream, payload):
    require(isinstance(payload, bytes) and len(payload) <= FRAME_LIMIT,
            "fixture frame exceeds the default HTTP/2 frame bound")
    return _frame_header(len(payload), kind, flags, stream) + payload


def h2_wire(block, *, continuation_at=None, padding=0, priority=False):
    require(isinstance(block, bytes) and len(block) <= FRAME_LIMIT - 261,
            "fixture header block exceeds its frame budget")
    require(type(padding) is int and 0 <= padding <= 255, "invalid fixture padding")
    require(continuation_at is None or type(continuation_at) is int and 0 < continuation_at < len(block),
            "invalid fixture continuation boundary")
    first, rest = (block, b"") if continuation_at is None else (block[:continuation_at], block[continuation_at:])
    flags = 1 | (4 if continuation_at is None else 0)
    if padding:
        first = bytes([padding]) + first + b"\0" * padding
        flags |= 8
    if priority:
        offset = 1 if padding else 0
        first = first[:offset] + b"\0\0\0\0\x10" + first[offset:]
        flags |= 32
    wire = PREFACE + frame(4, 0, 0, b"") + frame(1, flags, 1, first)
    if continuation_at is not None:
        wire += frame(9, 4, 1, rest)
    require(len(wire) <= base.MAX_PREREAD, "fixture wire exceeds total preread budget")
    return wire


def segments(wire, cuts=()):
    require(isinstance(wire, bytes) and 0 < len(wire) <= base.MAX_PREREAD
            and len(cuts) <= 3 and all(type(cut) is int and 0 < cut < len(wire) for cut in cuts)
            and list(cuts) == sorted(set(cuts)), "invalid bounded submitted-write cuts")
    boundaries = (0, *cuts, len(wire))
    return tuple(wire[left:right] for left, right in zip(boundaries, boundaries[1:]))


def options(*, override=True):
    value = base.sniffer(override=override)
    value["sniff"] = {"HTTP": {"ports": [80]}}
    return value


def record_input(candidate, **fields):
    """Retain exact synthetic functional inputs when the caller retains artifacts."""
    directory = getattr(candidate, "directory", None)
    if directory is None:
        return
    chunks = fields.pop("chunks", None)
    if chunks is not None:
        fields["chunks_hex"] = [chunk.hex() for chunk in chunks]
    ordinal = getattr(candidate, "_h2_input_count", 0) + 1
    candidate._h2_input_count = ordinal
    (directory / f"h2-input-{ordinal:03}.json").write_text(
        json.dumps(fields, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def open_h2(candidate, current, hit, miss, *, protocol="socks5", host=base.IP,
            wire=None, fragmented=False, route="HIT", dial_host=base.SNI, sniff_host=base.SNI):
    wire = h2_wire(header_block()) if wire is None else wire
    cuts = (1, len(PREFACE) + 13, len(wire) - 2) if fragmented else ()
    chunks = segments(wire, cuts)
    record_input(candidate, config=current, protocol=protocol, host=host, port=80,
                 chunks=chunks, route=route, dial_host=dial_host, sniff_host=sniff_host)
    client, upstream = socket.create_connection(("127.0.0.1", candidate.tunnel_port), timeout=base.IO_TIMEOUT), None
    try:
        client.settimeout(base.IO_TIMEOUT)
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        base.send_frontend(client, protocol, host, 80, chunks)
        target, upstream = base.accept_target(base.selected_sink(hit, miss, route))
        require(target == (dial_host, 80), "HTTP/2 sniffing changed the actual outbound destination policy")
        require(base.frontend_reply(client, protocol), "HTTP/2 fixture did not pass authenticated frontend handshake")
        tunnel = base.Tunnel(client, upstream)
        tunnel.replay(wire)
        is_ip = base._is_ip(dial_host)
        base.observe_metadata(candidate, client, protocol, route, sniff_host,
                              "" if is_ip else dial_host, dial_host if is_ip else "")
        return tunnel
    except BaseException:
        client.close()
        if upstream is not None:
            upstream.close()
        raise


def positive_hpack_wires():
    block = header_block()
    settings = frame(4, 0, 0, b"")
    return {
        "literal-authority": (h2_wire(block), base.SNI),
        "host-fallback": (h2_wire(header_block(authority=None, host=base.SNI)), base.SNI),
        "huffman-authority": (h2_wire(header_block(authority=HUFFMAN_HOST, huffman=True)), HUFFMAN_HOST),
        "dynamic-authority-name": (h2_wire(dynamic_block(":authority", base.SNI)), base.SNI),
        "dynamic-host-name": (h2_wire(dynamic_block("host", base.SNI)), base.SNI),
        "authority-precedes-host": (h2_wire(header_block(host="ignored.synthetic.test")), base.SNI),
        # One available fragment is decoded before selection. Repeated fields
        # overwrite earlier values, including an empty authority clearing it.
        "duplicate-authority-last-wins": (
            h2_wire(header_block(authority="ignored.synthetic.test") + literal(":authority", base.SNI)), base.SNI),
        "duplicate-host-last-wins": (
            h2_wire(header_block(authority=None, host="ignored.synthetic.test") + literal("host", base.SNI)), base.SNI),
        "empty-last-authority-falls-back-to-host": (
            h2_wire(header_block(authority="ignored.synthetic.test", host=base.SNI)
                    + literal(":authority", "")), base.SNI),
        "host-before-authority": (h2_wire(header_block(authority=None, host="ignored.synthetic.test")
                                          + literal(":authority", base.SNI)), base.SNI),
        "host-before-invalid-tail": (h2_wire(header_block(authority=None, host=base.SNI) + b"\x80"), base.SNI),
        "host-before-incomplete-authority": (h2_wire(header_block(authority=None, host=base.SNI)
                                                    + b"\x01\x20short"), base.SNI),
        "authority-before-incomplete-padding": (
            PREFACE + settings + _frame_header(1 + len(block) + 32, 1, 8, 1) + b"\x20" + block, base.SNI),
        # Match Go's streaming early-success policy rather than demanding the
        # tail/frame be complete after a usable authority is already available.
        "authority-before-invalid-tail": (h2_wire(block + b"\x80"), base.SNI),
        "authority-before-incomplete-frame": (
            PREFACE + settings + _frame_header(len(block) + 32, 1, 0, 1) + block, base.SNI),
    }


def negative_wires():
    settings = frame(4, 0, 0, b"")
    prefix = PREFACE + settings
    block = header_block()
    head = frame(1, 1, 1, block[:5])
    return {
        "missing-authority": h2_wire(header_block(authority=None)),
        "zero-hpack-index": h2_wire(b"\x80"),
        "truncated-hpack-string": h2_wire(b"\x01\x0aab"),
        "orphan-continuation": prefix + frame(9, 4, 1, block),
        "wrong-stream-continuation": prefix + head + frame(9, 4, 3, block[5:]),
        "interleaved-continuation": prefix + head + settings + frame(9, 4, 1, block[5:]),
        "invalid-padding": prefix + frame(1, 12, 1, b"\x02a"),
        "initial-settings-ack": PREFACE + frame(4, 1, 0, b"") + frame(1, 4, 1, block),
        "missing-initial-settings": PREFACE + frame(1, 4, 1, block),
        "settings-wrong-stream": PREFACE + frame(4, 0, 1, b"") + frame(1, 4, 1, block),
        "settings-invalid-shape": PREFACE + frame(4, 0, 0, b"x") + frame(1, 4, 1, block),
        "headers-stream-zero": prefix + frame(1, 4, 0, block),
        "short-priority": prefix + frame(1, 36, 1, b"\0" * 4),
        "invalid-huffman-eos": h2_wire(b"\x01\x84\xff\xff\xff\xff"),
        "uppercase-authority": h2_wire(b"\x00" + raw_string(":Authority") + raw_string(base.SNI)),
        "uppercase-host": h2_wire(b"\x00" + raw_string("Host") + raw_string(base.SNI)),
        "oversized-frame-header": prefix + _frame_header(FRAME_LIMIT + 1, 1, 4, 1),
    }


def wire_matrix(engine, binary, directory):
    wire = h2_wire(header_block())
    with base.fixture(engine, binary, directory, options=options()) as (candidate, current, hit, miss):
        for protocol in ("socks4", "socks5", "http"):
            for fragmented in (False, True):
                with open_h2(candidate, current, hit, miss, protocol=protocol,
                             wire=wire, fragmented=fragmented) as tunnel:
                    tunnel.finish()
                emit("H2_WIRE_EVIDENCE", engine=engine, inbound=protocol, authenticated=True,
                     submitted_writes=4 if fragmented else 1, exact_wire_replay=True, half_close_tail=True)


def frame_variants(engine, binary, directory):
    with base.fixture(engine, binary, directory, options=options()) as (candidate, current, hit, miss):
        for label, arguments in [
            ("continuation", {"continuation_at": 5}), ("padded", {"padding": 3}),
            ("priority", {"priority": True}),
            ("continued-padded-priority", {"continuation_at": 5, "padding": 3, "priority": True}),
        ]:
            with open_h2(candidate, current, hit, miss, wire=h2_wire(header_block(), **arguments),
                         fragmented=True) as tunnel:
                tunnel.finish()
            emit("H2_FRAME_EVIDENCE", engine=engine, variant=label, exact_wire_replay=True)


def hpack_variants(engine, binary, directory):
    with base.fixture(engine, binary, directory, options=options()) as (candidate, current, hit, miss):
        current = copy.deepcopy(current)
        current["rules"].insert(1, f"DOMAIN,{HUFFMAN_HOST},hit-group")
        current["proxy-groups"][0]["name"] = "h2-hpack-variants"
        base.http.put(candidate, payload=current)
        base.http.ready(candidate, current)
        for label, (wire, recovered) in positive_hpack_wires().items():
            with open_h2(candidate, current, hit, miss, wire=wire,
                         dial_host=recovered, sniff_host=recovered) as tunnel:
                tunnel.finish()
            emit("HPACK_EVIDENCE", engine=engine, variant=label, actual_outbound_domain=True)


def override_and_disabled(engine, binary, directory):
    with base.fixture(engine, binary, directory) as (candidate, current, hit, miss):
        for stage, policy, hit_rule, dial in [
            ("absent", None, False, base.IP),
            ("disabled", dict(options(), enable=False), False, base.IP),
            ("empty-protocols", {"enable": True, "parse-pure-ip": True, "sniff": {}}, False, base.IP),
            ("route-only", options(override=False), True, base.IP),
        ]:
            current = base.apply(candidate, current, policy, "h2-" + stage)
            with open_h2(candidate, current, hit, miss, route="HIT" if hit_rule else "MISS",
                         dial_host=dial, sniff_host=base.SNI if hit_rule else "") as tunnel:
                tunnel.finish()


def failed_blocks(engine, binary, directory):
    with base.fixture(engine, binary, directory, options=options()) as (candidate, current, hit, miss):
        for ordinal, (label, wire) in enumerate(negative_wires().items()):
            # Go caches failures by destination. Distinct metadata IPs ensure
            # every malformed fixture reaches its parser rather than the cache.
            original = f"198.51.100.{20 + ordinal}"
            with open_h2(candidate, current, hit, miss, host=original, wire=wire,
                         route="MISS", dial_host=original, sniff_host="") as tunnel:
                tunnel.finish()
            emit("H2_FALLBACK_EVIDENCE", engine=engine, variant=label,
                 original_target_retained=True, exact_wire_replay=True)


def reload_lifecycle(engine, binary, directory):
    with base.fixture(engine, binary, directory) as (candidate, current, hit, miss), ExitStack() as held:
        old = held.enter_context(open_h2(candidate, current, hit, miss, route="MISS", dial_host=base.IP, sniff_host=""))
        current = base.apply(candidate, current, options(), "h2-put-enabled")
        new = held.enter_context(open_h2(candidate, current, hit, miss, fragmented=True))
        old.transfer(b"functional:old-h2-disabled-tunnel-after-put")
        current = base.apply(candidate, current, None, "h2-hup-disabled", signal=True)
        with open_h2(candidate, current, hit, miss, route="MISS", dial_host=base.IP, sniff_host="") as fresh:
            fresh.finish()
        new.transfer(b"functional:old-h2-enabled-tunnel-after-hup")
        current = base.apply(candidate, current, options(), "h2-enabled-before-rejection")
        rejected = base.changed(current, options(), "h2-rejected-enabled-policy")
        rejected["sniffer"]["sniff"]["HTTP"]["ports"] = ["not-a-port"]
        record_input(candidate, config=rejected, action="PUT /configs", expected_status=400)
        base.http.put(candidate, payload=rejected, expected=400)
        base.require_marker(candidate, current)
        with open_h2(candidate, current, hit, miss) as fresh:
            fresh.finish()
        old.transfer(b"functional:old-h2-disabled-tunnel-after-rejected-policy")
        new.transfer(b"functional:old-h2-enabled-tunnel-after-rejected-policy")
        old.finish()
        new.finish()


def summary(checks, engines):
    failures = checks.failed + int(checks.passed + checks.failed != COMMON_GROUPS * len(engines))
    return {"common_groups_per_engine": COMMON_GROUPS, "engines": engines,
            "strict_passed": checks.passed, "strict_failed": failures,
            "functional_request_retries": 0, "metadata_go_equivalence": False,
            "cleartext_prior_knowledge_sniff": True, "h2_outbound_transport": False,
            "grpc_supported": False, "tls_alpn_h2_claim": False, "h2c_upgrade_claim": False,
            "dynamic_table_native_claim": True,
            "dynamic_table_scope": "indexed name within one header block",
            "resource_boundary_native_claim": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-binary", type=binary_path)
    parser.add_argument("--go-binary", type=binary_path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--artifact-dir", type=Path,
                        help="retain exact synthetic inputs, configs and candidate logs in a new directory")
    args = parser.parse_args()
    if args.go_only:
        require(args.go_binary is not None and args.rust_binary is None, "--go-only requires only --go-binary")
    else:
        require(args.rust_binary is not None, "--rust-binary is required outside --go-only")
    binaries = {name: binary for name, binary in [("go", args.go_binary), ("rust", args.rust_binary)] if binary is not None}
    if args.go_binary is not None:
        require(hashlib.sha256(args.go_binary.read_bytes()).hexdigest() == GO_SHA256,
                "Go binary differs from the fixed ac017cdd contract baseline")
    checks = Checks()
    emit("SCOPE", engines=list(binaries), common_groups_per_engine=COMMON_GROUPS,
         cleartext_prior_knowledge_sniff=True, h2_outbound_transport=False, grpc_supported=False,
         tls_alpn_h2_claim=False, h2c_upgrade_claim=False, functional_request_retries=0,
         submitted_write_gap_seconds=base.FRAGMENT_GAP, resource_boundary_native_claim=False,
         endpoints="loopback SOCKS sinks; requested metadata domains are never resolved or dialed")
    if args.artifact_dir is not None:
        root = args.artifact_dir.resolve()
        root.mkdir(parents=True, exist_ok=False)
        workspace = nullcontext(root)
    else:
        workspace = tempfile.TemporaryDirectory(prefix="mihomo-h2-sniff-interop-")
    with workspace as temporary:
        root = Path(temporary)
        for engine, binary in binaries.items():
            for name, action in [("authenticated-preface-settings-headers-writes", wire_matrix),
                                 ("continuation-padding-priority", frame_variants),
                                 ("hpack-authority-host-huffman-dynamic-and-early-success", hpack_variants),
                                 ("disabled-and-route-only-override", override_and_disabled),
                                 ("failed-blocks-preserve-original-route-and-bytes", failed_blocks),
                                 ("put-hup-failed-payload-and-old-tunnels", reload_lifecycle)]:
                try:
                    checks.case(engine + "/" + name,
                                lambda action=action, name=name: action(engine, binary, root / engine / name))
                except (clientlib.HTTPException, RuntimeError) as error:
                    checks.failed += 1
                    emit("FAIL", case=engine + "/" + name, error=type(error).__name__)
    result = summary(checks, list(binaries))
    emit("SUMMARY", **result)
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return int(bool(result["strict_failed"]))


if __name__ == "__main__":
    sys.exit(main())
