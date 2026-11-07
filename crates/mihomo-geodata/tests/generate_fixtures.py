#!/usr/bin/env python3
"""Independent, development-only MMDB fixture writer (Python standard library).

Only documentation/loopback networks and fictitious tags are emitted. The Rust
runtime uses maxminddb; this writer is not imported or executed by Cargo tests.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path

DESTINATION = Path(__file__).parent / "data"
MARKER = b"\xab\xcd\xefMaxMind.com"


def header(kind, size):
    if size < 29:
        extra = b""
        flag = size
    elif size < 285:
        extra = bytes([size - 29])
        flag = 29
    elif size < 65821:
        extra = (size - 285).to_bytes(2, "big")
        flag = 30
    else:
        extra = (size - 65821).to_bytes(3, "big")
        flag = 31
    return (bytes([(kind if kind < 8 else 0) << 5 | flag])
            + (bytes([kind - 7]) if kind >= 8 else b"") + extra)


class Raw:
    def __init__(self, value):
        self.value = value


def integer(value, kind):
    data = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return Raw(header(kind, len(data)) + data)


def encode(value):
    if isinstance(value, Raw):
        return value.value
    if isinstance(value, str):
        data = value.encode("utf8")
        return header(2, len(data)) + data
    if isinstance(value, dict):
        return header(7, len(value)) + b"".join(encode(key) + encode(item) for key, item in value.items())
    if isinstance(value, list):
        return header(11, len(value)) + b"".join(map(encode, value))
    if isinstance(value, int):
        return encode(integer(value, 6))
    raise TypeError(type(value))


def database(kind, records, ip_version=6, metadata_override=None, data_suffix=b"", metadata_transform=encode):
    nodes = [[None, None]]
    values = []
    for network, value in records:
        network = ipaddress.ip_network(network)
        prefix = network.prefixlen
        if network.version == 4 and ip_version == 6:
            prefix += 96
        bits = f"{int(network.network_address):0{128 if ip_version == 6 else 32}b}"[:prefix]
        node = 0
        for position, bit in enumerate(bits):
            bit = int(bit)
            if position == len(bits) - 1:
                nodes[node][bit] = (len(values),)
                values.append(value)
            else:
                if nodes[node][bit] is None:
                    nodes[node][bit] = len(nodes)
                    nodes.append([None, None])
                node = nodes[node][bit]
    count = len(nodes)
    data = bytearray()
    offsets = []
    for value in values:
        offsets.append(len(data))
        data.extend(encode(value))
    tree = bytearray()
    for children in nodes:
        for child in children:
            pointer = count if child is None else count + 16 + offsets[child[0]] if isinstance(child, tuple) else child
            tree.extend(pointer.to_bytes(3, "big"))
    metadata = {
        "binary_format_major_version": integer(2, 5),
        "binary_format_minor_version": integer(0, 5),
        "build_epoch": integer(1700000000, 9),
        "database_type": kind,
        "description": {"en": "Synthetic mihomo-rust test fixture"},
        "ip_version": integer(ip_version, 5),
        "languages": ["en"],
        "node_count": integer(count, 6),
        "record_size": integer(24, 5),
    }
    metadata.update(metadata_override or {})
    return bytes(tree) + bytes(16) + data + data_suffix + MARKER + metadata_transform(metadata)


def write(name, kind, records, **options):
    (DESTINATION / name).write_bytes(database(kind, records, **options))



def pointer(offset):
    # Four-byte MMDB pointers carry the raw offset without the small-form bias.
    return b"\x38" + offset.to_bytes(4, "big")


def repeated_value(builder, payload_kind=2):
    # Logical decoded/skipped text is 2 MiB, but only 128 KiB is stored.
    shared = header(payload_kind, 128 * 1024) + b"z" * (128 * 1024)
    head = builder(0)
    return builder(len(head)), shared


def shared_dag(start, depth):
    # Each array has two references to its predecessor; depth remains < 128.
    data = bytearray(header(11, 0))
    previous = start
    for _ in range(depth):
        current = start + len(data)
        data.extend(header(11, 2) + pointer(previous) * 2)
        previous = current
    return previous, bytes(data)


def budget_fixtures():
    # IgnoredAny charges one header and one skip operation per scalar/container.
    # 2 + 32767*2 == 65536 operations; the next child exceeds the work budget.
    for count, suffix in ((32767, "exact"), (32768, "excess")):
        write(f"budget-skip-{suffix}-steps.mmdb", "Meta-geoip0", [("192.0.2.0/24", Raw(header(11, count) + bytes([0xa0]) * count))])
    records = [("192.0.2.0/24", {"country": {"iso_code": "AA"}})]

    def metadata_strings(metadata):
        def builder(offset):
            return encode(dict(metadata, languages=[Raw(pointer(offset))] * 16))
        head, tail = repeated_value(builder)
        return head + tail

    write("budget-metadata-strings.mmdb", "GeoIP2-Country", records, metadata_transform=metadata_strings)

    for depth in (17, 20):
        def metadata_dag(metadata, depth=depth):
            head = encode(dict(metadata, ignored=Raw(pointer(0))))
            root, tail = shared_dag(len(head), depth)
            return encode(dict(metadata, ignored=Raw(pointer(root)))) + tail
        write(f"budget-metadata-dag-{depth}.mmdb", "GeoIP2-Country", records, metadata_transform=metadata_dag)

        head = encode({"country": {"iso_code": "AA"}, "ignored": Raw(pointer(0))})
        root, tail = shared_dag(len(head), depth)
        write(f"budget-record-dag-{depth}.mmdb", "GeoIP2-Country", [("192.0.2.0/24", Raw(encode({"country": {"iso_code": "AA"}, "ignored": Raw(pointer(root))})))], data_suffix=tail)

    for payload_kind, suffix in ((2, "strings"), (4, "bytes")):
        def builder(offset):
            return encode({"country": {"iso_code": "AA"}, "ignored": [Raw(pointer(offset))] * 16})
        head, tail = repeated_value(builder, payload_kind)
        write(f"budget-record-{suffix}.mmdb", "GeoIP2-Country", [("192.0.2.0/24", Raw(head))], data_suffix=tail)

    def keys(offset):
        return header(7, 16) + (pointer(offset) + encode("ignored")) * 16
    head, tail = repeated_value(keys)
    write("budget-record-keys.mmdb", "GeoIP2-Country", [("192.0.2.0/24", Raw(head))], data_suffix=tail)

    def tags(offset):
        return header(11, 16) + pointer(offset) * 16
    head, tail = repeated_value(tags)
    write("budget-meta-pointer-strings.mmdb", "Meta-geoip0", [("192.0.2.0/24", Raw(head))], data_suffix=tail)

    def byte_array(offset):
        return header(11, 16) + pointer(offset) * 16
    head, tail = repeated_value(byte_array, 4)
    write("budget-owned-bytes.mmdb", "Meta-geoip0", [("192.0.2.0/24", Raw(head))], data_suffix=tail)


def main():
    DESTINATION.mkdir(exist_ok=True)
    networks = ["127.0.0.0/8", "192.0.2.0/24", "2001:db8::/32"]
    write("country.mmdb", "GeoIP2-Country", list(zip(networks, [{"country": {"iso_code": "ZZ"}}, {"country": {"iso_code": "AA"}}, {"country": {"iso_code": "ZZ"}}])))
    write("meta.mmdb", "Meta-geoip0", list(zip(networks, ["zz", ["aa", "bb"], "zz"])))
    write("sing.mmdb", "sing-geoip", list(zip(networks, ["zz", "aa", "zz"])))
    write("corrupt-record.mmdb", "GeoIP2-Country", [("127.0.0.0/8", {"country": {"iso_code": 42}})])
    write("country-v4.mmdb", "GeoLite2-Country", [("192.0.2.0/24", {"country": {"iso_code": "AA"}})], ip_version=4)
    write("country-details.mmdb", "GeoIP2-City", [
        ("192.0.2.1/32", {"country": {"iso_code": "ZZ"}, "registered_country": {"iso_code": "XY"}}),
        ("192.0.2.2/32", {"registered_country": {"iso_code": "XY"}}),
        ("192.0.2.3/32", {}),
        ("192.0.2.4/32", {"country": {"iso_code": "xY"}}),
        ("192.0.2.5/32", {"country": {"iso_code": ""}}),
    ])
    write("meta-details.mmdb", "Meta-geoip0", [
        ("192.0.2.1/32", ["zz", "xy"]),
        ("192.0.2.2/32", ["ZZ", "XY"]),
        ("192.0.2.3/32", []),
        ("192.0.2.4/32", ["", "private-tag"]),
        ("192.0.2.5/32", ""),
    ])
    write("sing-details.mmdb", "sing-geoip", [("192.0.2.1/32", "ZZ"), ("192.0.2.2/32", ""), ("192.0.2.3/32", "private-tag")])
    write("meta-invalid-item.mmdb", "Meta-geoip0", [("192.0.2.0/24", ["aa", 42])])
    write("meta-too-many-tags.mmdb", "Meta-geoip0", [("192.0.2.0/24", ["aa"] * 257)])
    write("meta-huge-array.mmdb", "Meta-geoip0", [("192.0.2.0/24", Raw(header(11, 1000000)))])
    write("meta-wrong-schema.mmdb", "Meta-geoip0", [("192.0.2.0/24", {"country": {"iso_code": "aa"}})])
    write("sing-wrong-schema.mmdb", "sing-geoip", [("192.0.2.0/24", ["aa"])])
    records = [("192.0.2.0/24", {"country": {"iso_code": "AA"}})]
    for key, value in [("binary_format_major_version", integer(1, 5)), ("ip_version", integer(5, 5)), ("record_size", integer(25, 5)), ("node_count", integer(0xffffffff, 6)), ("database_type", "")]:
        write("invalid-" + key.replace("_", "-") + ".mmdb", "GeoIP2-Country", records, metadata_override={key: value})
    original = bytearray((DESTINATION / "country.mmdb").read_bytes())
    # First root child becomes an out-of-bounds data pointer. Metadata is intact.
    original[:3] = b"\xff\xff\xff"
    (DESTINATION / "bad-pointer.mmdb").write_bytes(original)
    original = bytearray((DESTINATION / "country.mmdb").read_bytes())
    original[:6] = bytes(6)  # Cyclic root: lookup remains bounded by IP bit count.
    (DESTINATION / "cyclic-tree.mmdb").write_bytes(original)
    budget_fixtures()
    print(f"Generated {len(list(DESTINATION.glob('*')))} synthetic fixtures")


if __name__ == "__main__":
    main()
