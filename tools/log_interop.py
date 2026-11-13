#!/usr/bin/env python3
"""Bounded, one-attempt live-log acceptance for pinned Go and Rust cores.

Only synthetic loopback control actions and one local echo flow produce events.
No functional action, datagram or subscription is retried. Go has no subscribe
acknowledgement: after startup's native post-up barrier, each subscription gets
one bounded quiet observation before its single trigger. That observation is
not presented as a protocol-level subscription acknowledgement.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import re
import socket
import struct
import time

import connection_interop as connections
import streaming_interop as wire
from controller_interop import TOKEN, expect_status, request, websocket_headers
from tcp_interop import Checks, binary_path, emit, free_port, require

MAX_JSON = 8192
MAX_EVENTS = 16
QUIET_SECONDS = .1
LEVELS = {'debug': 0, 'info': 1, 'warning': 2, 'error': 3}
LOCAL_TIME = re.compile(r'([0-2][0-9]):([0-5][0-9]):([0-5][0-9])\Z')


class PrefetchedSocket:
    """Keep a partial HTTP head observed before the first event, without loss."""
    def __init__(self, raw):
        self.raw = raw
        self.pending = bytearray()

    def recv(self, maximum):
        if self.pending:
            result = bytes(self.pending[:maximum])
            del self.pending[:maximum]
            return result
        return self.raw.recv(maximum)

    def prefetch(self, data):
        require(len(self.pending) + len(data) <= wire.MAX_HEADER, 'quiet HTTP header exceeds fixture budget')
        self.pending.extend(data)

    def settimeout(self, timeout):
        self.raw.settimeout(timeout)

    def sendall(self, data):
        self.raw.sendall(data)

    def close(self):
        self.raw.close()


def validate_http_head(status, headers):
    require(status == 200 and headers.get('content-type', '').startswith('application/json'),
            'HTTP logs status or content type differs')
    require(headers.get('transfer-encoding', '').lower() == 'chunked', 'HTTP logs are not chunked')


class LogStream(wire.Stream):
    def __enter__(self):
        super().__enter__()
        self.socket = PrefetchedSocket(self.socket)
        return self

    def observe_quiet(self, seconds=QUIET_SECONDS):
        """Observe no initial/deliverable event; preserve any HTTP head bytes."""
        require(0 < seconds <= .5, 'quiet observation is outside its fixed bound')
        until = time.monotonic() + seconds
        while (left := until - time.monotonic()) > 0:
            self.socket.raw.settimeout(left)
            try:
                part = self.socket.raw.recv(4096)
            except socket.timeout:
                return
            require(bool(part), 'quiet log subscription ended before its observation completed')
            require(not self.websocket, 'log subscription replayed or emitted an untriggered WebSocket event')
            self.socket.prefetch(part)
            if not self.headers_read and b'\r\n\r\n' in self.socket.pending:
                validate_http_head(*wire.read_head(self.socket, wire.deadline()))
                self.headers_read = True
            require(not self.headers_read or not self.socket.pending,
                    'log subscription replayed or emitted an untriggered HTTP event')

    def _read_frame(self, until):
        self.frames += 1
        require(self.frames <= wire.MAX_FRAMES, 'WebSocket log fixture frame count exceeded')
        first, second = wire.read_exact(self.socket, 2, until)
        final, opcode = bool(first & 128), first & 15
        require(not first & 112 and not second & 128, 'unexpected WebSocket RSV or server masking')
        require(opcode in (0, 1, 8, 9, 10), 'unexpected log WebSocket opcode')
        length = second & 127
        if length == 126:
            length = struct.unpack('!H', wire.read_exact(self.socket, 2, until))[0]
            require(length >= 126, 'nonminimal WebSocket frame length')
        elif length == 127:
            length = struct.unpack('!Q', wire.read_exact(self.socket, 8, until))[0]
            require(length >= 65536 and not length & (1 << 63), 'nonminimal or invalid WebSocket frame length')
        require(length <= MAX_JSON, 'log WebSocket frame exceeds fixture budget')
        if opcode >= 8:
            require(final and length <= 125 and not (opcode == 8 and length == 1), 'invalid log control frame')
        return final, opcode, wire.read_exact(self.socket, length, until)

    def _websocket_message(self, until):
        message, started = bytearray(), False
        while True:
            final, opcode, payload = self._read_frame(until)
            if opcode == 9:
                wire.send_control(self.socket, 10, payload)
                continue
            if opcode == 10:
                continue
            require(opcode != 8, 'log WebSocket closed before its event')
            require((opcode == 1 and not started) or (opcode == 0 and started), 'invalid log text continuation')
            started = True
            require(len(message) + len(payload) <= MAX_JSON, 'log message exceeds fixture budget')
            message.extend(payload)
            if final:
                return bytes(message)

    def _chunked_message(self, until):
        if not self.headers_read:
            validate_http_head(*wire.read_head(self.socket, until))
            self.headers_read = True
        while b'\n' not in self.pending:
            line = wire.read_line(self.socket, 64, until).split(b';', 1)[0]
            require(line and all(byte in b'0123456789abcdefABCDEF' for byte in line), 'invalid log chunk length')
            length = int(line, 16)
            require(0 < length <= MAX_JSON and len(self.pending) + length <= MAX_JSON,
                    'log chunk/message exceeds fixture budget or ended')
            self.pending.extend(wire.read_exact(self.socket, length, until))
            require(wire.read_exact(self.socket, 2, until) == b'\r\n', 'invalid log chunk terminator')
        end = self.pending.index(10) + 1
        payload = bytes(self.pending[:end])
        del self.pending[:end]
        return payload

    def next_json(self, until=None):
        until = wire.deadline() if until is None else until
        payload = self._websocket_message(until) if self.websocket else self._chunked_message(until)
        require(len(payload) <= MAX_JSON and payload.endswith(b'\n') and payload.count(b'\n') == 1,
                'log event is not one bounded newline-terminated JSON value')
        try:
            return json.loads(payload[:-1].decode('utf8'))
        except (ValueError, UnicodeError) as error:
            raise AssertionError('log event is not valid UTF-8 JSON') from error


def validate_event(value, *, structured):
    require(isinstance(value, dict), 'log event is not an object')
    if structured:
        require(set(value) == {'time', 'level', 'message', 'fields'} and value['fields'] == [],
                'structured log shape or empty fields differ')
        require(value['level'] in {'debug', 'info', 'warn', 'error'}, 'structured log level differs')
        level = 'warning' if value['level'] == 'warn' else value['level']
        require(isinstance(value['time'], str), 'structured log time is not text')
        match = LOCAL_TIME.fullmatch(value['time'])
        require(match is not None, 'structured time is not local HH:mm:ss')
        hour, minute, second = map(int, match.groups())
        require(hour < 24, 'structured local hour is invalid')
        local = time.localtime()
        delta = abs((hour * 3600 + minute * 60 + second) - (local.tm_hour * 3600 + local.tm_min * 60 + local.tm_sec))
        require(min(delta, 86400 - delta) <= 8, 'structured event is not stamped at local delivery time')
        payload = value['message']
    else:
        require(set(value) == {'type', 'payload'} and value['type'] in LEVELS, 'plain log shape or level differs')
        level, payload = value['type'], value['payload']
    require(isinstance(payload, str) and 0 < len(payload.encode('utf8')) <= MAX_JSON,
            'log payload is not bounded nonempty text')
    require(TOKEN not in payload and not any(ord(character) < 32 for character in payload),
            'synthetic log trigger exposed a credential or raw control text')
    return {'level': level, 'payload': payload}


def configuration(api, mixed):
    config = connections.configuration(api, mixed)
    config['proxy-groups'] = [{'name': 'choice', 'type': 'select', 'proxies': ['DIRECT', 'REJECT']}]
    config['rules'] = ['MATCH,choice']
    return config


@contextmanager
def candidate(name, binary):
    api, mixed = free_port(), free_port()
    for _ in range(32):
        if api != mixed:
            break
        mixed = free_port()
    require(api != mixed, 'could not reserve distinct log fixture ports')
    with connections.configured_candidate(name, binary, api, mixed, configuration(api, mixed)):
        yield api, mixed


def trigger(api, mixed, origin):
    # One deliberate pair of mode changes, one selector acknowledgement and
    # one real SOCKS request: no retry or repeated functional packet.
    for mode in ['direct', 'rule']:
        expect_status(request(api, 'PATCH', '/configs', body={'mode': mode}), 204)
    expect_status(request(api, 'PUT', '/proxies/choice', body={'name': 'DIRECT'}), 204)
    with connections.open_tunnel(mixed, 'socks5', origin.port, b'logs'):
        pass


def receive_levels(stream, expected, *, structured, minimum='info'):
    found = set()
    until = wire.deadline()
    for _ in range(MAX_EVENTS):
        event = validate_event(stream.next_json(until), structured=structured)
        require(LEVELS[event['level']] >= LEVELS[minimum], 'log query delivered a below-threshold event')
        found.add(event['level'])
        if expected <= found:
            return
    raise AssertionError('expected log levels hidden behind too many events')


def authorization_case(name, binary):
    with candidate(name, binary) as (api, _):
        for path in ['/logs', '/logs?token=' + TOKEN]:
            expect_status(request(api, 'GET', path, authorization=False), 401)
        expect_status(request(api, 'GET', '/logs?token=incorrect', headers=websocket_headers()), 401)
        with LogStream(api, '/logs?token=' + TOKEN, websocket=True, authorization=False,
                       headers={'Authorization': 'Bearer incorrect'}) as stream:
            stream.observe_quiet()
        for level in ['warn', 'INFO', 'trace', 'invalid', 'debug%20']:
            for headers in [{}, websocket_headers()]:
                value = expect_status(request(api, 'GET', '/logs?level=' + level, headers=headers), 400)
                require(isinstance(value.json().get('message'), str), 'invalid log level is not JSON before upgrade')


def delivery_case(name, binary, websocket, *, query='', structured=False, debug=False):
    with connections.StreamingOrigin() as origin, candidate(name, binary) as (api, mixed), \
            LogStream(api, '/logs' + query, websocket=websocket) as stream:
        stream.observe_quiet()
        trigger(api, mixed, origin)
        receive_levels(stream, {'debug', 'info'} if debug else {'info'}, structured=structured,
                       minimum='debug' if debug else 'info')


def filtering_case(name, binary):
    with connections.StreamingOrigin() as origin, candidate(name, binary) as (api, mixed):
        for level in ['warning', 'error', 'silent']:
            for websocket in [False, True]:
                with LogStream(api, '/logs?level=' + level, websocket=websocket) as stream:
                    stream.observe_quiet()
                    trigger(api, mixed, origin)
                    stream.observe_quiet(.15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go-binary', required=True, type=binary_path)
    parser.add_argument('--rust-binary', type=binary_path)
    parser.add_argument('--go-only', action='store_true')
    args = parser.parse_args()
    if args.go_only == bool(args.rust_binary):
        parser.error('use --go-only or provide --rust-binary')
    cases = [('authorization-invalid-level-before-upgrade', authorization_case),
             ('plain-http-default-info', lambda name, binary: delivery_case(name, binary, False)),
             ('plain-ws-empty-default-info', lambda name, binary: delivery_case(name, binary, True, query='?level=')),
             ('debug-http-file-silent', lambda name, binary: delivery_case(name, binary, False, query='?level=debug', debug=True)),
             ('debug-ws-file-silent', lambda name, binary: delivery_case(name, binary, True, query='?level=debug', debug=True)),
             ('structured-http-local-time', lambda name, binary: delivery_case(name, binary, False, query='?format=structured&level=debug', structured=True, debug=True)),
             ('structured-ws-local-time', lambda name, binary: delivery_case(name, binary, True, query='?format=structured&level=debug', structured=True, debug=True)),
             ('format-case-falls-back-to-plain', lambda name, binary: delivery_case(name, binary, True, query='?format=Structured')),
             ('warning-error-silent-filter-lower-events', filtering_case)]
    checks = Checks()
    emit('LIMITATION', go_subscription_ack=False, quiet_window_seconds=QUIET_SECONDS,
         description='quiet observation precedes one trigger; it is not a protocol subscribe acknowledgement')
    for name, binary in [('go', args.go_binary)] + ([] if args.go_only else [('rust', args.rust_binary)]):
        for label, check in cases:
            checks.case(name + '/' + label, lambda check=check: check(name, binary))
    emit('SUMMARY', planned_common_groups=len(cases), strict_passed=checks.passed, strict_failed=checks.failed,
         real_nodes=False, go_subscription_ack=False)
    return int(bool(checks.failed))


if __name__ == '__main__':
    raise SystemExit(main())
