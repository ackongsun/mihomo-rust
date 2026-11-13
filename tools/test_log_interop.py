"""Synthetic contracts for bounded live-log acceptance, without a proxy core."""
import json
import socket
import struct
import time
import unittest
from unittest.mock import patch

import log_interop as subject


class Wire:
    def __init__(self, data=b'', split=99999):
        self.data = bytearray(data)
        self.split = split
        self.written = bytearray()

    def recv(self, maximum):
        if not self.data:
            raise socket.timeout()
        count = min(maximum, self.split, len(self.data))
        result = bytes(self.data[:count])
        del self.data[:count]
        return result

    def sendall(self, data):
        self.written.extend(data)

    def settimeout(self, _):
        pass

    def close(self):
        pass


def frame(payload, opcode=1, final=True):
    length = len(payload)
    return bytes([(128 if final else 0) | opcode]) + (bytes([length]) if length < 126 else b'\x7e' + struct.pack('!H', length)) + payload


def chunk(payload):
    return f'{len(payload):x}\r\n'.encode() + payload + b'\r\n'


def stream(data, websocket, *, headers_read=True, split=99999):
    result = subject.LogStream(1, '/logs', websocket=websocket)
    result.socket = subject.PrefetchedSocket(Wire(data, split))
    result.headers_read = headers_read
    return result


class WireContracts(unittest.TestCase):
    def test_quiet_http_accepts_delayed_or_already_sent_header_without_consuming_future_events(self):
        for data in [b'', b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n']:
            value = stream(data, False, headers_read=False, split=1)
            value.observe_quiet(.01)
            self.assertEqual(value.headers_read, bool(data))
            value.socket.raw.data.extend(chunk(b'{"type":"info","payload":"later"}\n'))
            if not data:
                value.socket.raw.data[:0] = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n'
            self.assertEqual(value.next_json(), {'type': 'info', 'payload': 'later'})

    def test_quiet_observation_rejects_replay_body_ws_frames_and_ended_subscription(self):
        for data, websocket in [(frame(b'{"type":"info","payload":"old"}\n'), True),
                                (chunk(b'{"type":"info","payload":"old"}\n'), False)]:
            with self.assertRaises(AssertionError):
                stream(data, websocket).observe_quiet(.01)
        value = stream(b'', True)
        value.socket.raw.recv = lambda _: b''
        with self.assertRaises(AssertionError):
            value.observe_quiet(.01)

    def test_partial_header_is_preserved_across_quiet_window(self):
        value = stream(b'HTTP/1.1 200 OK\r\nContent-Type: app', False, headers_read=False)
        value.observe_quiet(.01)
        self.assertFalse(value.headers_read)
        value.socket.raw.data.extend(b'lication/json\r\nTransfer-Encoding: chunked\r\n\r\n'+chunk(b'{"type":"debug","payload":"fresh"}\n'))
        self.assertEqual(value.next_json()['payload'], 'fresh')

    def test_text_reader_bounds_whole_fragmented_message_not_only_each_frame(self):
        value = stream(frame(b'{"type":"info",', final=False)+frame(b'"payload":"fresh"}\n', opcode=0), True, split=1)
        self.assertEqual(value.next_json()['payload'], 'fresh')
        for data in [frame(b'x'*5000, final=False)+frame(b'y'*4000, opcode=0),
                     b'\x81\x7f'+struct.pack('!Q', subject.MAX_JSON+1), b'\xc1\x00', b'\x81\x80']:
            with self.subTest(data=data[:8]), self.assertRaises(AssertionError):
                stream(data, True).next_json()

    def test_http_chunks_remain_bounded_and_utf8_json_is_strict(self):
        value = stream(chunk(b'{"type":"info",')+chunk('"payload":"中文"}\n'.encode()), False, split=1)
        self.assertEqual(value.next_json()['payload'], '中文')
        for data in [f'{subject.MAX_JSON+1:x}\r\n'.encode(), chunk(b'\xff\n'), chunk(b'{}\n{}\n')]:
            value = stream(data, False)
            if data.endswith(b'{}\n{}\n\r\n'):
                self.assertEqual(value.next_json(), {})
                self.assertEqual(value.next_json(), {})
            else:
                with self.assertRaises((AssertionError, socket.timeout)):
                    value.next_json()


class EventContracts(unittest.TestCase):
    def test_plain_shape_and_level_names_are_exact(self):
        for level in ['debug', 'info', 'warning', 'error']:
            event = {'type': level, 'payload': 'fixed application event'}
            self.assertEqual(subject.validate_event(event, structured=False)['level'], level)
        for event in [{'type':'warn','payload':'x'}, {'type':'silent','payload':'x'},
                      {'type':'info','payload':1}, {'type':'info','payload':''},
                      {'type':'info','payload':'x','extra':1}]:
            with self.assertRaises(AssertionError):
                subject.validate_event(event, structured=False)

    def test_structured_shape_uses_local_clock_and_warn_alias_with_empty_fields(self):
        event={'time':time.strftime('%H:%M:%S'),'level':'warn','message':'fixed event','fields':[]}
        self.assertEqual(subject.validate_event(event, structured=True)['level'], 'warning')
        for changed in [dict(event, time='25:00:00'), dict(event, time='2026-11-13T12:00:00Z'),
                        dict(event, level='warning'), dict(event, fields=[{'key':'secret','value':'x'}])]:
            with self.assertRaises(AssertionError):
                subject.validate_event(changed, structured=True)
        with patch.object(subject.time,'localtime',return_value=time.struct_time((2026,1,1,0,0,1,3,1,-1))):
            self.assertEqual(subject.validate_event(dict(event,time='23:59:59'),structured=True)['level'],'warning')

    def test_payload_budget_and_fixture_secret_are_checked_before_acceptance(self):
        for payload in ['x'*(subject.MAX_JSON+1), subject.TOKEN, '\u0000wire-control']:
            with self.assertRaises(AssertionError):
                subject.validate_event({'type':'info','payload':payload},structured=False)

    def test_selection_configuration_is_local_and_file_filter_is_silent(self):
        config=subject.configuration(12001,12002)
        self.assertEqual(config['log-level'],'silent')
        self.assertEqual(config['external-controller'],'127.0.0.1:12001')
        self.assertEqual(config['proxy-groups'],[{'name':'choice','type':'select','proxies':['DIRECT','REJECT']}])
        self.assertFalse(config['profile']['store-selected'])
        self.assertEqual(config['rules'],['MATCH,choice'])


if __name__=='__main__':
    unittest.main()
