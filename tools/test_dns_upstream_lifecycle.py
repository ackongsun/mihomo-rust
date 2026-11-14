"""Owned DNS fixture setup failures must not leak sockets or worker threads."""
import errno
import socket
import struct
import unittest
from unittest.mock import patch

import dns_interop as subject


class SocketStub:
    def __init__(self, owner, kind):
        self.owner, self.kind, self.closed = owner, kind, False
        self.address = ("127.0.0.1", 21000 + len(owner.sockets))

    def fail(self, operation):
        if self.owner.failure_stage == f"{self.kind}-{operation}":
            raise self.owner.error

    def bind(self, address):
        self.fail("bind")
        if self.kind == "udp" and self.owner.udp_conflicts:
            self.owner.udp_conflicts -= 1
            raise OSError(errno.EADDRINUSE, "synthetic UDP collision")
        if address[1]:
            self.address = address

    def listen(self, backlog):
        self.fail("listen")

    def setblocking(self, value):
        self.fail("configure")

    def getsockname(self):
        self.fail("address")
        return self.address

    def close(self):
        self.closed = True


class SocketFactory:
    def __init__(self, *, udp_conflicts=0, failure_stage=None, error=None):
        self.udp_conflicts = udp_conflicts
        self.failure_stage, self.error = failure_stage, error
        self.calls, self.sockets, self.closed_before_retry = 0, [], []

    def __call__(self, *arguments):
        self.calls += 1
        kind = "udp" if arguments[1:] == (socket.SOCK_DGRAM,) else "tcp"
        if kind == "tcp" and self.sockets:
            self.closed_before_retry.append(all(item.closed for item in self.sockets))
        if self.failure_stage == f"{kind}-create":
            raise self.error
        result = SocketStub(self, kind)
        self.sockets.append(result)
        return result


class WorkerStub:
    def __init__(self, owner):
        self.owner, self.running, self.joins = owner, False, 0

    def start(self):
        self.owner.starts += 1
        self.running = True
        if self.owner.failure_stage == "worker-start":
            raise self.owner.error

    def is_alive(self):
        return self.running

    def join(self, timeout):
        self.joins += 1
        self.running = False


class WorkerFactory:
    def __init__(self, *, failure_stage=None, error=None):
        self.failure_stage, self.error = failure_stage, error
        self.calls, self.starts, self.workers = 0, 0, []

    def __call__(self, **arguments):
        self.calls += 1
        if self.failure_stage == "worker-create":
            raise self.error
        result = WorkerStub(self)
        self.workers.append(result)
        return result


class SetupTests(unittest.TestCase):
    def test_udp_collision_closes_both_sockets_before_selecting_another_port(self):
        sockets, workers = SocketFactory(udp_conflicts=1), WorkerFactory()
        with patch.object(subject.socket, "socket", side_effect=sockets), \
             patch.object(subject.threading, "Thread", side_effect=workers):
            with subject.Upstream() as upstream:
                self.assertEqual(sockets.calls, 4)
                self.assertEqual(sockets.closed_before_retry, [True])
                self.assertTrue(all(item.closed for item in sockets.sockets[:2]))
                self.assertFalse(any(item.closed for item in sockets.sockets[2:]))
                self.assertEqual(upstream.listener.getsockname(), upstream.udp.getsockname())
                self.assertEqual(workers.calls, 1)
                self.assertEqual(workers.starts, 1)
        self.assertTrue(all(item.closed for item in sockets.sockets))
        self.assertFalse(workers.workers[0].is_alive())

    def test_non_address_setup_failures_close_created_sockets_and_keep_errno_and_stage(self):
        stages = ["tcp-create", "tcp-bind", "tcp-listen", "tcp-configure",
                  "tcp-address", "udp-create", "udp-bind", "udp-configure"]
        for stage in stages:
            with self.subTest(stage=stage):
                source = OSError(errno.EACCES, "untrusted socket detail")
                sockets = SocketFactory(failure_stage=stage, error=source)
                workers = WorkerFactory()
                with patch.object(subject.socket, "socket", side_effect=sockets), \
                     patch.object(subject.threading, "Thread", side_effect=workers):
                    with self.assertRaises(OSError) as raised:
                        subject.Upstream().__enter__()
                self.assertEqual(sockets.calls, 2 if stage.startswith("udp-") else 1)
                self.assertTrue(all(item.closed for item in sockets.sockets))
                self.assertEqual(raised.exception.errno, errno.EACCES)
                self.assertIs(raised.exception.__cause__, source)
                self.assertIn(stage, str(raised.exception))
                self.assertNotIn("untrusted socket detail", str(raised.exception))
                self.assertEqual(workers.calls, 0)

    def test_port_allocation_exhaustion_is_bounded_and_closes_every_attempt(self):
        sockets, workers = SocketFactory(udp_conflicts=100), WorkerFactory()
        with patch.object(subject.socket, "socket", side_effect=sockets), \
             patch.object(subject.threading, "Thread", side_effect=workers):
            with self.assertRaises(OSError) as raised:
                subject.Upstream().__enter__()
        self.assertEqual(sockets.calls, 64)
        self.assertEqual(sockets.closed_before_retry, [True] * 31)
        self.assertTrue(all(item.closed for item in sockets.sockets))
        self.assertEqual(raised.exception.errno, errno.EADDRINUSE)
        self.assertIn("port-allocation", str(raised.exception))
        self.assertIsInstance(raised.exception.__cause__, OSError)
        self.assertEqual(workers.calls, 0)

    def test_worker_creation_or_partial_start_failure_reclaims_sockets_and_thread(self):
        for stage in ("worker-create", "worker-start"):
            with self.subTest(stage=stage):
                source = RuntimeError("untrusted worker detail")
                sockets = SocketFactory()
                workers = WorkerFactory(failure_stage=stage, error=source)
                upstream = subject.Upstream()
                with patch.object(subject.socket, "socket", side_effect=sockets), \
                     patch.object(subject.threading, "Thread", side_effect=workers):
                    with self.assertRaises(RuntimeError) as raised:
                        upstream.__enter__()
                self.assertTrue(all(item.closed for item in sockets.sockets))
                self.assertIs(raised.exception.__cause__, source)
                self.assertIn(stage, str(raised.exception))
                self.assertNotIn("untrusted worker detail", str(raised.exception))
                self.assertEqual(workers.calls, 1)
                if stage == "worker-start":
                    self.assertTrue(upstream.stopped.is_set())
                    self.assertEqual(workers.workers[0].joins, 1)
                    self.assertFalse(workers.workers[0].is_alive())

    def test_real_udp_and_tcp_queries_are_single_shot_and_exit_releases_the_pair(self):
        upstream = subject.Upstream()
        name = "once.lifecycle.synthetic.test"
        with upstream:
            udp = subject.query(upstream.port, name, 1, identifier=411)
            self.assertEqual(udp["answers"][0]["data"], "127.0.0.1")
            request = subject.make_query(name, 1, identifier=412)
            with socket.create_connection(("127.0.0.1", upstream.port), timeout=2) as stream:
                stream.sendall(struct.pack("!H", len(request)) + request)
                stream.shutdown(socket.SHUT_WR)
                size = struct.unpack("!H", subject.exact(stream, 2))[0]
                tcp = subject.parse_dns(subject.exact(stream, size))
                self.assertEqual(tcp["id"], 412)
                self.assertEqual(tcp["answers"][0]["data"], "127.0.0.1")
                self.assertEqual(stream.recv(1), b"")
            self.assertEqual(upstream.count(name, "udp"), 1)
            self.assertEqual(upstream.count(name, "tcp"), 1)
        self.assertFalse(upstream.worker.is_alive())
        self.assertEqual(upstream.listener.fileno(), -1)
        self.assertEqual(upstream.udp.fileno(), -1)
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", upstream.port))
            tcp.listen(1)
            udp.bind(("127.0.0.1", upstream.port))


if __name__ == "__main__":
    unittest.main()
