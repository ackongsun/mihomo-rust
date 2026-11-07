#!/usr/bin/env python3
"""Synthetic GEOIP routing against Go and Rust, with loopback-only sockets.

Documentation/private IPs are request metadata only. Two bounded SOCKS5 sinks
return route markers without resolving or dialing the requested destination.
Only committed synthetic MMDB fixtures are read; no production database,
subscription, node, system trust or build is involved.
"""
from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import udp_interop as udp
from ss_interop import safe_configuration
from tcp_interop import (
    Candidate, Checks, START_TIMEOUT, binary_path, connect, emit, exact,
    free_port, remaining, request_tunnel, require, socks_address,
)

FIXTURES = Path(__file__).resolve().parents[1] / "crates/mihomo-geodata/tests/data"


class GeoCandidate(Candidate):
    """Candidate lifecycle with one synthetic database installed before exec."""

    def __init__(self, *args, fixture: Path | None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fixture = fixture

    def __enter__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="mihomo-geoip-interop-")
        directory = Path(self.directory.name)
        try:
            (directory / "config.yaml").write_text(self.config, encoding="utf-8")
            if self.fixture is not None:
                shutil.copyfile(self.fixture, directory / "Country.mmdb")
            environment = {
                key: value for key, value in os.environ.items()
                if not key.startswith(("CLASH_", "MIHOMO_"))
                and key.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
            }
            environment["NO_PROXY"] = "*"
            self.process = subprocess.Popen(
                [str(self.binary), "-d", str(directory)], cwd=directory, env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + START_TIMEOUT
            while time.monotonic() < deadline:
                require(self.process.poll() is None, f"{self.name} exited before listening")
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=.1):
                        return self
                except OSError:
                    time.sleep(.02)
            raise AssertionError(f"{self.name} did not listen")
        except BaseException:
            self.__exit__(None, None, None)
            raise


def read_address(stream: socket.socket, family: int) -> tuple[str, int]:
    if family in (1, 4):
        host = str(ipaddress.ip_address(exact(stream, 4 if family == 1 else 16)))
    else:
        require(family == 3, "synthetic SOCKS sink received invalid address type")
        host = exact(stream, exact(stream, 1)[0]).decode("ascii")
    return host, struct.unpack("!H", exact(stream, 2))[0]


class RouteSink:
    """One owned thread, bounded controls, no target dial and no DNS."""

    def __init__(self, marker: bytes):
        self.marker = marker
        self.stopped = threading.Event()
        self.error = None

    def __enter__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.setblocking(False)
        self.port = self.listener.getsockname()[1]
        self.udp = udp.udp_socket()
        self.udp.setblocking(False)
        self.worker = threading.Thread(target=self.serve, name="geoip-route-sink")
        self.worker.start()
        return self

    def serve(self):
        controls = []
        try:
            while not self.stopped.is_set():
                readable, _, _ = select.select([self.listener, self.udp, *controls], [], [], .05)
                for endpoint in readable:
                    if endpoint is self.listener:
                        stream, _ = self.listener.accept()
                        stream.settimeout(2)
                        try:
                            version, count = exact(stream, 2)
                            require(version == 5 and 0 < count <= 16, "invalid synthetic SOCKS greeting")
                            require(0 in exact(stream, count), "synthetic SOCKS no-auth missing")
                            stream.sendall(b"\x05\x00")
                            version, command, reserved, family = exact(stream, 4)
                            require(version == 5 and reserved == 0, "invalid synthetic SOCKS request")
                            read_address(stream, family)
                            bound_port = self.udp.getsockname()[1]
                            stream.sendall(b"\x05\x00\x00" + socks_address("127.0.0.1", bound_port))
                            if command == 1:
                                stream.sendall(self.marker)
                                stream.close()
                            else:
                                require(command == 3 and len(controls) < 32, "synthetic UDP controls exceeded budget")
                                stream.setblocking(False)
                                controls.append(stream)
                        except BaseException:
                            stream.close()
                            raise
                    elif endpoint is self.udp:
                        frame, peer = self.udp.recvfrom(udp.MAX_DATAGRAM)
                        host, port, _ = udp.parse_datagram(frame)
                        self.udp.sendto(udp.datagram(host, port, self.marker), peer)
                    else:
                        try:
                            closed = not endpoint.recv(1)
                        except ConnectionResetError:
                            closed = True
                        if closed:
                            controls.remove(endpoint)
                            endpoint.close()
        except BaseException as error:
            if not self.stopped.is_set():
                self.error = type(error).__name__
        finally:
            for endpoint in controls:
                endpoint.close()

    def __exit__(self, *_):
        self.stopped.set()
        self.worker.join(2.5)
        self.listener.close()
        self.udp.close()
        require(not self.worker.is_alive() and self.error is None, f"synthetic route sink failed: {self.error}")


def configuration(port, disabled, hit, miss, rules):
    proxies = [{"name": name, "type": "socks5", "server": "127.0.0.1", "port": sink.port, "udp": True}
               for name, sink in (("HIT", hit), ("MISS", miss))]
    return (safe_configuration(port, disabled, rules=tuple(rules))
            + "geodata-mode: false\nproxies: " + json.dumps(proxies) + "\n")


def tcp_case(port, host, expected):
    with connect(port) as stream:
        reply = request_tunnel(stream, "socks5", host, 443, b"", half_close=False)
        require(reply["accepted"], "synthetic route request was rejected")
        require(remaining(stream, allow_reset=True) == expected, "GEOIP selected the wrong TCP route")


def udp_case(port, host, expected):
    with udp.Association(port) as association:
        association.send(udp.datagram(host, 5353, b"synthetic-route-metadata"))
        response = association.receive()
        require(response == (str(ipaddress.ip_address(host)), 5353, expected), "GEOIP selected the wrong UDP route or changed its target")


def run_suite(checks, binaries, disabled):
    with RouteSink(b"GEOIP-HIT") as hit, RouteSink(b"GEOIP-MISS") as miss:
        for filename in ("country.mmdb", "meta.mmdb", "sing.mmdb"):
            fixture = FIXTURES / filename
            require(fixture.is_file(), "missing committed synthetic GeoIP fixture")
            rules = ["DOMAIN,early.synthetic.invalid,HIT", "GEOIP,ZZ,HIT",
                     "GEOIP,BB,HIT,no-resolve", "GEOIP,PRIVATE,HIT", "MATCH,MISS"]
            cases = [("ipv4", "127.0.0.1", hit.marker),
                     ("ipv6", "2001:db8::7", hit.marker),
                     ("meta-second-label", "192.0.2.7", hit.marker if filename == "meta.mmdb" else miss.marker),
                     ("missing-network", "198.51.100.1", miss.marker),
                     ("private-is-database-label", "10.1.2.3", miss.marker)]
            for name, binary in binaries.items():
                port = free_port()
                config = configuration(port, disabled, hit, miss, rules)
                with GeoCandidate(name, binary, port, config, fixture=fixture):
                    for suffix, host, marker in cases:
                        checks.case(f"{filename}/{name}/tcp-{suffix}", lambda h=host, m=marker: tcp_case(port, h, m))
                        checks.case(f"{filename}/{name}/udp-{suffix}", lambda h=host, m=marker: udp_case(port, h, m))
                    checks.case(f"{filename}/{name}/early-domain-precedes-geoip-without-dns", lambda: tcp_case(port, "early.synthetic.invalid", hit.marker))
                    checks.case(f"{filename}/{name}/builtin-domain-has-country", lambda: tcp_case(port, "localhost", hit.marker))

        # LAN must work with no database file and include exactly Go's local
        # pseudo-category, rather than every special-use or nonpublic address.
        lan_cases = [("private4", "10.1.2.3", True), ("loopback4", "127.0.0.1", True),
                     ("linklocal4", "169.254.1.2", True), ("multicast4", "224.0.0.1", True),
                     ("private6", "fd00::1", True), ("linklocal6", "fe80::1", True),
                     ("multicast6", "ff02::1", True), ("documentation4", "192.0.2.1", False),
                     ("documentation6", "2001:db8::1", False), ("cgnat", "100.64.0.1", False),
                     ("benchmark", "198.18.0.1", False), ("site-local6", "fec0::1", False)]
        for name, binary in binaries.items():
            port = free_port()
            config = configuration(port, disabled, hit, miss, ["GEOIP,lAn,HIT,no-resolve", "MATCH,MISS"])
            with GeoCandidate(name, binary, port, config, fixture=None):
                for suffix, host, matches in lan_cases:
                    marker = hit.marker if matches else miss.marker
                    checks.case(f"lan-no-database/{name}/tcp-{suffix}", lambda h=host, m=marker: tcp_case(port, h, m))
                    checks.case(f"lan-no-database/{name}/udp-{suffix}", lambda h=host, m=marker: udp_case(port, h, m))
                checks.case(f"lan-no-database/{name}/no-resolve-domain-no-dns", lambda: tcp_case(port, "unresolved.synthetic.invalid", miss.marker))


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
    emit("SCOPE", synthetic_databases=True, real_nodes=False, requested_ips_are_metadata_only=True,
         actual_network="loopback SOCKS marker sinks only", fixtures=["country.mmdb", "meta.mmdb", "sing.mmdb"],
         dat_geoip_tested=False, registered_country_and_corruption="separate geodata/core tests", go_only=args.go_only)
    try:
        with socket.socket() as disabled:
            disabled.bind(("127.0.0.1", 0))
            run_suite(checks, binaries, disabled.getsockname()[1])
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
        checks.failed += 1
        emit("FAIL", case="geoip-fixture-or-candidate-lifecycle", error=str(error))
    emit("SUMMARY", strict_passed=checks.passed, strict_failed=checks.failed, go_only=args.go_only)
    return int(bool(checks.failed))


if __name__ == "__main__":
    sys.exit(main())
