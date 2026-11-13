#!/usr/bin/env python3
"""One-attempt controller streams against pinned Go and a prebuilt Rust core.

Only synthetic loopback configurations and Python's standard library are used.
The native Go startup barrier is reused; functional messages are never retried.
Wire readers bound headers, frames, chunks, message count and read deadlines.
RSS is validated as real-sized bytes, never compared across separate processes.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import hashlib
import json
import socket
import struct
import time

import connection_interop as connections
from controller_interop import TOKEN, expect_status, request, websocket_headers
from tcp_interop import Checks, binary_path, emit, exact, free_port, require
from udp_interop import Association, EchoEndpoint

KEY = 'c3ludGhldGljLXByb2JlIQ=='
GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
MAX_HEADER = 8192
MAX_JSON = 1024 * 1024
MAX_FRAMES = 256
READ_TIMEOUT = 4.0


def deadline():
    return time.monotonic() + READ_TIMEOUT


def read_exact(stream, length, until):
    require(0 <= length <= MAX_JSON, 'stream fixture read exceeds its storage bound')
    data = bytearray()
    while len(data) < length:
        left = until - time.monotonic()
        require(left > 0, 'stream fixture read deadline exceeded')
        stream.settimeout(left)
        part = stream.recv(min(4096, length - len(data)))
        require(bool(part), 'stream response was truncated')
        data.extend(part)
    return bytes(data)


def read_line(stream, maximum, until):
    data = bytearray()
    while not data.endswith(b'\r\n'):
        require(len(data) < maximum, 'stream fixture line exceeds its bound')
        data.extend(read_exact(stream, 1, until))
    return bytes(data[:-2])


def read_head(stream, until):
    data = bytearray()
    while not data.endswith(b'\r\n\r\n'):
        require(len(data) < MAX_HEADER, 'stream response header exceeds its bound')
        data.extend(read_exact(stream, 1, until))
    try:
        lines = bytes(data[:-4]).decode('ascii').split('\r\n')
        first = lines[0].split(' ', 2)
        require(len(first) >= 2 and first[0] == 'HTTP/1.1' and len(first[1]) == 3
                and first[1].isdecimal(), 'invalid stream HTTP status')
        status = int(first[1])
        require(100 <= status <= 599, 'invalid stream HTTP status code')
        headers = {}
        for line in lines[1:]:
            require(':' in line, 'invalid stream HTTP header')
            name, value = line.split(':', 1)
            name = name.lower()
            require(name and name not in headers, 'duplicate stream HTTP header')
            headers[name] = value.strip()
        return status, headers
    except UnicodeError as error:
        raise AssertionError('stream response header is not ASCII') from error


def validate_upgrade(status, headers):
    expected = base64.b64encode(hashlib.sha1((KEY + GUID).encode('ascii')).digest()).decode('ascii')
    require(status == 101 and headers.get('upgrade', '').lower() == 'websocket', 'WebSocket upgrade failed')
    require('upgrade' in {token.strip().lower() for token in headers.get('connection', '').split(',')},
            'WebSocket Connection upgrade token missing')
    require(headers.get('sec-websocket-accept') == expected, 'WebSocket accept challenge differs')
    require('sec-websocket-extensions' not in headers, 'unexpected WebSocket extension')


def send_control(stream, opcode, payload):
    require(opcode in (8, 9, 10) and len(payload) <= 125 and not (opcode == 8 and len(payload) == 1),
            'invalid fixture control frame')
    mask = b'\x17\xa3\x5c\xe1'
    masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    stream.sendall(bytes([128 | opcode, 128 | len(payload)]) + mask + masked)


class Stream:
    def __init__(self, api, path, *, websocket, authorization=True, headers=None):
        self.api, self.path, self.websocket = api, path, websocket
        self.authorization, self.headers = authorization, headers or {}
        self.socket = None
        self.headers_read = False
        self.pending = bytearray()
        self.frames = 0
        self.opened = self.last_received = self.first_received = None

    def __enter__(self):
        try:
            self.socket = socket.create_connection(('127.0.0.1', self.api), timeout=READ_TIMEOUT)
            outgoing = {'host': 'controller.synthetic.test', 'connection': 'keep-alive'}
            if self.authorization:
                outgoing['authorization'] = 'Bearer ' + TOKEN
            if self.websocket:
                outgoing.update({name.lower(): value for name, value in websocket_headers().items()})
            outgoing.update({name.lower(): value for name, value in self.headers.items()})
            require(all('\r' not in value and '\n' not in value for value in [self.path, *outgoing.values()]),
                    'fixture request contains a control line')
            head = f'GET {self.path} HTTP/1.1\r\n' + ''.join(f'{name}: {value}\r\n' for name, value in outgoing.items()) + '\r\n'
            self.opened = time.monotonic()
            self.socket.sendall(head.encode('ascii'))
            if self.websocket:
                validate_upgrade(*read_head(self.socket, deadline()))
                self.headers_read = True
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        if self.socket is not None:
            if self.websocket:
                try:
                    self.socket.settimeout(.2)
                    send_control(self.socket, 8, struct.pack('!H', 1000))
                except OSError:
                    pass
            self.socket.close()
            self.socket = None

    def _read_frame(self, until):
        self.frames += 1
        require(self.frames <= MAX_FRAMES, 'WebSocket fixture frame count exceeded')
        first, second = read_exact(self.socket, 2, until)
        final, opcode = bool(first & 128), first & 15
        require(not first & 112 and not second & 128, 'unexpected WebSocket RSV or server masking')
        require(opcode in (0, 1, 8, 9, 10), 'unexpected WebSocket message opcode')
        length = second & 127
        if length == 126:
            length = struct.unpack('!H', read_exact(self.socket, 2, until))[0]
            require(length >= 126, 'nonminimal WebSocket frame length')
        elif length == 127:
            length = struct.unpack('!Q', read_exact(self.socket, 8, until))[0]
            require(length >= 65536 and not length & (1 << 63), 'nonminimal or invalid WebSocket frame length')
        require(length <= MAX_JSON, 'WebSocket frame exceeds fixture budget')
        if opcode >= 8:
            require(final and length <= 125 and not (opcode == 8 and length == 1), 'invalid server control frame')
        return final, opcode, read_exact(self.socket, length, until)

    def _websocket_message(self, until):
        message = bytearray()
        started = False
        while True:
            final, opcode, payload = self._read_frame(until)
            if opcode == 9:
                send_control(self.socket, 10, payload)
                continue
            if opcode == 10:
                continue
            require(opcode != 8, 'WebSocket stream closed before its sample')
            require((opcode == 1 and not started) or (opcode == 0 and started), 'invalid WebSocket text continuation')
            started = True
            require(len(message) + len(payload) <= MAX_JSON, 'WebSocket message exceeds fixture budget')
            message.extend(payload)
            if final:
                return bytes(message)

    def _chunked_message(self, until):
        if not self.headers_read:
            status, headers = read_head(self.socket, until)
            require(status == 200 and headers.get('content-type', '').startswith('application/json'),
                    'HTTP stream status or content type differs')
            require(headers.get('transfer-encoding', '').lower() == 'chunked', 'HTTP stream is not chunked')
            self.headers_read = True
        while b'\n' not in self.pending:
            line = read_line(self.socket, 64, until).split(b';', 1)[0]
            require(line and all(byte in b'0123456789abcdefABCDEF' for byte in line), 'invalid HTTP chunk length')
            length = int(line, 16)
            require(0 < length <= MAX_JSON and len(self.pending) + length <= MAX_JSON, 'HTTP chunk/message exceeds fixture budget or ended')
            self.pending.extend(read_exact(self.socket, length, until))
            require(read_exact(self.socket, 2, until) == b'\r\n', 'invalid HTTP chunk terminator')
        end = self.pending.index(10) + 1
        message = bytes(self.pending[:end])
        del self.pending[:end]
        return message

    def next_json(self):
        until = deadline()
        payload = self._websocket_message(until) if self.websocket else self._chunked_message(until)
        require(payload.endswith(b'\n') and payload.count(b'\n') == 1, 'stream sample is not one newline-terminated JSON value')
        try:
            value = json.loads(payload[:-1].decode('utf8'))
        except (ValueError, UnicodeError) as error:
            raise AssertionError('stream sample is not valid UTF-8 JSON') from error
        self.last_received = time.monotonic()
        if self.first_received is None:
            self.first_received = self.last_received
        return value


def validate_traffic(value):
    require(isinstance(value, dict) and set(value) == {'up', 'down', 'upTotal', 'downTotal'}, 'traffic sample fields differ')
    require(all(connections.unsigned(item) for item in value.values()), 'traffic counters are not unsigned integers')
    require(value['up'] <= value['upTotal'] and value['down'] <= value['downTotal'], 'traffic rate exceeds accumulated payload')
    return value


def validate_shared_traffic_samples(samples):
    require(len(samples) == 4, 'shared traffic observation must contain four samples')
    values = [validate_traffic(sample) for sample in samples]
    require(all(value['upTotal'] == value['downTotal'] == 16 for value in values),
            'TCP/UDP payload totals include overhead or omit data')
    require(any(value['up'] > 0 for value in values) and any(value['down'] > 0 for value in values),
            'shared sampler never published upload or download payload traffic')
    require(values[-1]['up'] == values[-1]['down'] == 0, 'idle traffic did not return to zero')


def validate_memory(value, *, first):
    require(isinstance(value, dict) and set(value) == {'inuse', 'oslimit'}, 'memory sample fields differ')
    require(all(connections.unsigned(item) for item in value.values()) and value['oslimit'] == 0, 'memory values or oslimit differ')
    require(value['inuse'] == 0 if first else 1 << 20 <= value['inuse'] <= 1 << 40,
            'memory initial zero or subsequent byte-sized RSS differs')
    return value


@contextmanager
def candidate(name, binary):
    api, mixed = free_port(), free_port()
    for _ in range(32):
        if api != mixed:
            break
        mixed = free_port()
    require(api != mixed, 'could not reserve distinct controller stream ports')
    config = connections.configuration(api, mixed)
    with connections.configured_candidate(name, binary, api, mixed, config):
        yield api, mixed


def require_period(stream, previous=None, *, seconds=1):
    elapsed = stream.last_received - (stream.opened if previous is None else previous)
    require(seconds * .65 <= elapsed <= 3, 'stream period or first-frame delay differs')


def authorization_case(name, binary):
    with candidate(name, binary) as (api, _):
        for path in ['/traffic', '/memory']:
            expect_status(request(api, 'GET', path, authorization=False), 401)
            expect_status(request(api, 'GET', path + '?token=' + TOKEN, authorization=False), 401)
        for path in ['/connections', '/traffic', '/memory']:
            expect_status(request(api, 'GET', path + '?token=incorrect', headers=websocket_headers()), 401)
            with Stream(api, path + '?token=' + TOKEN, websocket=True, authorization=False,
                        headers={'Authorization': 'Bearer incorrect'}):
                pass


def connections_live_case(name, binary):
    with connections.StreamingOrigin() as origin, candidate(name, binary) as (api, mixed):
        with connections.open_tunnel(mixed, 'socks5', origin.port, b'first') as tunnel:
            with Stream(api, '/connections?interval=80', websocket=True) as stream:
                first = connections.validate_snapshot(stream.next_json(), network=None)
                require(stream.first_received - stream.opened < .8, 'connections first snapshot was not immediate')
                before = connections.one_tracker(first)
                connections.require_counts(before, 5, 5)
                tunnel.sendall(b'more')
                require(exact(tunnel, 4) == b'more', 'TCP stream payload differs')
                previous = stream.last_received
                second = connections.validate_snapshot(stream.next_json(), network=None)
                require_period(stream, previous, seconds=.08)
                after = connections.one_tracker(second)
                require(after['id'] == before['id'] and after['metadata'] == before['metadata'], 'periodic connection identity changed')
                connections.require_counts(after, 9, 9)
                require(second['uploadTotal'] == second['downloadTotal'] == 9, 'connection stream totals differ')


def connections_default_case(name, binary):
    with candidate(name, binary) as (api, _):
        response = expect_status(request(api, 'GET', '/connections?interval=invalid'), 200)
        connections.validate_snapshot(response.json(), network=None)
        with Stream(api, '/connections', websocket=True) as stream:
            connections.validate_snapshot(stream.next_json(), network=None)
            require(stream.first_received - stream.opened < .8, 'default connections first snapshot was not immediate')
            previous = stream.last_received
            connections.validate_snapshot(stream.next_json(), network=None)
            require_period(stream, previous)


def idle_traffic_case(name, binary, websocket):
    with candidate(name, binary) as (api, _), Stream(api, '/traffic', websocket=websocket) as stream:
        for index in range(2):
            previous = stream.last_received
            value = validate_traffic(stream.next_json())
            require(value == {'up': 0, 'down': 0, 'upTotal': 0, 'downTotal': 0}, 'idle traffic is not zero')
            require_period(stream, previous if index else None)


def shared_traffic_case(name, binary):
    with connections.StreamingOrigin() as tcp, EchoEndpoint() as udp, candidate(name, binary) as (api, mixed):
        with Stream(api, '/traffic', websocket=False) as http, Stream(api, '/traffic', websocket=True) as ws:
            require(validate_traffic(http.next_json()) == validate_traffic(ws.next_json()) ==
                    {'up': 0, 'down': 0, 'upTotal': 0, 'downTotal': 0}, 'shared traffic initial sample differs')
            with connections.open_tunnel(mixed, 'socks5', tcp.port, b'tcp-x'), Association(mixed) as association:
                association.exchange(udp, b'udp-payload')
                http_samples, ws_samples = [], []
                for _ in range(4):
                    http_samples.append(http.next_json())
                    ws_samples.append(ws.next_json())
                # Go and Rust send each subscription on an independent timer.
                # Ordinal frames can straddle the global sample tick, and a
                # payload can span windows or directions. The paused-time
                # Statistics tests prove exact shared windows/non-consuming
                # reads; this wire case verifies each observed stream.
                validate_shared_traffic_samples(http_samples)
                validate_shared_traffic_samples(ws_samples)
                require(udp.count() == 1, 'stream fixture repeated a functional datagram')


def memory_case(name, binary, websocket):
    with candidate(name, binary) as (api, _), Stream(api, '/memory', websocket=websocket) as stream:
        validate_memory(stream.next_json(), first=True)
        require_period(stream)
        cached = connections.validate_snapshot(expect_status(request(api, 'GET', '/connections'), 200).json(), network=None)['memory']
        require(1 << 20 <= cached <= 1 << 40, 'connection snapshot did not expose collected RSS bytes')
        previous = stream.last_received
        current = validate_memory(stream.next_json(), first=False)
        require_period(stream, previous)
        require(cached // 4 <= current['inuse'] <= cached * 4, 'RSS cache and memory stream use inconsistent units')


def invalid_interval_policy(name, binary):
    with candidate(name, binary) as (api, _):
        for value in ['0', '-1', 'invalid', '18446744073709551616']:
            response = expect_status(request(api, 'GET', '/connections?interval=' + value, headers=websocket_headers()), 400)
            require(isinstance(response.json().get('message'), str), 'invalid interval did not return explicit JSON before upgrade')


def ping_policy(name, binary):
    with candidate(name, binary) as (api, _), Stream(api, '/connections?interval=10000', websocket=True) as stream:
        connections.validate_snapshot(stream.next_json(), network=None)
        send_control(stream.socket, 9, b'controller-probe')
        final, opcode, payload = stream._read_frame(deadline())
        require(final and opcode == 10 and payload == b'controller-probe', 'Rust did not promptly answer masked WebSocket Ping')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go-binary', required=True, type=binary_path)
    parser.add_argument('--rust-binary', type=binary_path)
    parser.add_argument('--go-only', action='store_true')
    args = parser.parse_args()
    if args.go_only == bool(args.rust_binary):
        parser.error('use --go-only or provide --rust-binary')
    common, policy = Checks(), Checks()
    cases = [('authorization-query-priority', authorization_case), ('connections-live-interval', connections_live_case),
             ('connections-default-http-interval', connections_default_case),
             ('traffic-http-idle-timing', lambda name, binary: idle_traffic_case(name, binary, False)),
             ('traffic-ws-idle-timing', lambda name, binary: idle_traffic_case(name, binary, True)),
             ('traffic-tcp-udp-shared-sampler', shared_traffic_case),
             ('memory-http-first-zero-rss-cache', lambda name, binary: memory_case(name, binary, False)),
             ('memory-ws-first-zero-rss-cache', lambda name, binary: memory_case(name, binary, True))]
    binaries = [('go', args.go_binary)] + ([] if args.go_only else [('rust', args.rust_binary)])
    for name, binary in binaries:
        for label, check in cases:
            common.case(name + '/' + label, lambda check=check: check(name, binary))
    if not args.go_only:
        for label, check in [('invalid-interval-before-upgrade', invalid_interval_policy), ('masked-ping-pong', ping_policy)]:
            policy.case('rust-policy/' + label, lambda check=check: check('rust', args.rust_binary))
    emit('SUMMARY', planned_common_groups=len(cases), strict_passed=common.passed, strict_failed=common.failed,
         rust_policy_passed=policy.passed, rust_policy_failed=policy.failed, real_nodes=False)
    return int(bool(common.failed or policy.failed))


if __name__ == '__main__':
    raise SystemExit(main())
