"""Bounded transparent loopback relay for native Go interoperability fixtures.

Go's loopback detector compares an inbound tunnel's TCP source port with its
DIRECT UDP ports. TCP and UDP allocate ports independently on one host. Reserve
the upstream TCP port in both UDP families before connecting, without changing
the Go binary, its detector, or any protocol bytes. No request is retried.
"""
from __future__ import annotations

import errno
import select
import socket
import threading
import time
from dataclasses import dataclass, field

MAX_CONNECTIONS = 32
BUFFER_SIZE = 16 * 1024
PORT_ATTEMPTS = 32
CONNECT_TIMEOUT = 5.0
_IPV6_UNAVAILABLE = {errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL, errno.ENOPROTOOPT}


def _reserve_udp(port):
    reservations = []
    try:
        ipv4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        reservations.append(ipv4)
        ipv4.bind(("0.0.0.0", port))
        if socket.has_ipv6:
            ipv6 = None
            try:
                ipv6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                ipv6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                ipv6.bind(("::", port))
            except OSError as error:
                if ipv6 is not None:
                    ipv6.close()
                if error.errno not in _IPV6_UNAVAILABLE:
                    raise
            else:
                reservations.append(ipv6)
        return reservations
    except BaseException:
        for reservation in reservations:
            reservation.close()
        raise


@dataclass
class _Buffer:
    data: bytearray = field(default_factory=lambda: bytearray(BUFFER_SIZE))
    start: int = 0
    end: int = 0
    eof: bool = False
    shut: bool = False

    def read(self, source):
        if self.start:
            self.data[:self.end - self.start] = self.data[self.start:self.end]
            self.end -= self.start
            self.start = 0
        count = source.recv_into(memoryview(self.data)[self.end:])
        if count:
            self.end += count
        else:
            self.eof = True

    def write(self, destination):
        count = destination.send(memoryview(self.data)[self.start:self.end])
        if count == 0:
            raise ConnectionError("loopback peer stopped accepting bytes")
        self.start += count
        if self.start == self.end:
            self.start = self.end = 0

    def half_close(self, destination):
        if self.eof and self.start == self.end and not self.shut:
            destination.shutdown(socket.SHUT_WR)
            self.shut = True


@dataclass
class _Pair:
    client: socket.socket
    upstream: socket.socket
    reservations: list
    connected: bool
    deadline: float = field(default_factory=lambda: time.monotonic() + CONNECT_TIMEOUT)
    forward: _Buffer = field(default_factory=_Buffer)
    reverse: _Buffer = field(default_factory=_Buffer)

    def close(self):
        self.client.close()
        self.upstream.close()
        for reservation in self.reservations:
            reservation.close()


class GoLoopbackBridge:
    """Context manager exposing a 127.0.0.1 listener through ``.port``.

    One owned thread handles at most 32 pairs, with two fixed 16 KiB buffers per
    pair. Reservations remain held until that pair closes. Exit wakes the event
    loop, closes every peer and reservation, and joins within two seconds.
    """

    def __init__(self, backend_port):
        if type(backend_port) is not int or not 1 <= backend_port <= 65535:
            raise ValueError("backend_port must be a TCP port")
        self.backend_port = backend_port
        self.port = 0
        self._thread = None
        self._stop = threading.Event()
        self._error = None

    def __enter__(self):
        if self._thread is not None:
            raise RuntimeError("bridge context cannot be reused")
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._listener.bind(("127.0.0.1", 0))
            self._listener.listen(MAX_CONNECTIONS)
            self._listener.setblocking(False)
            self.port = self._listener.getsockname()[1]
            self._wake_read, self._wake_write = socket.socketpair()
            self._wake_write.setblocking(False)
            self._thread = threading.Thread(target=self._run, name="go-loopback-bridge")
            self._thread.start()
        except BaseException:
            self._listener.close()
            for name in ("_wake_read", "_wake_write"):
                endpoint = getattr(self, name, None)
                if endpoint is not None:
                    endpoint.close()
            raise
        return self

    def __exit__(self, exc_type, _exc, _traceback):
        self._stop.set()
        try:
            self._wake_write.send(b"x")
        except OSError:
            pass
        self._thread.join(2)
        self._wake_write.close()
        if self._thread.is_alive():
            raise RuntimeError("loopback bridge did not stop within two seconds")
        if self._error is not None and exc_type is None:
            raise RuntimeError("loopback bridge worker failed") from self._error

    def _open_upstream(self):
        for _ in range(PORT_ATTEMPTS):
            upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                upstream.bind(("127.0.0.1", 0))
                reservations = _reserve_udp(upstream.getsockname()[1])
            except OSError as error:
                upstream.close()
                if error.errno == errno.EADDRINUSE:
                    continue
                raise
            try:
                upstream.setblocking(False)
                result = upstream.connect_ex(("127.0.0.1", self.backend_port))
                if result not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR):
                    raise OSError(result, "loopback backend connect failed")
                return upstream, reservations, result == 0
            except BaseException:
                upstream.close()
                for reservation in reservations:
                    reservation.close()
                raise
        raise OSError(errno.EADDRINUSE, "loopback UDP reservation budget exhausted")

    def _accept(self, pairs):
        # Bound work per tick as well as resident connections during a flood.
        for _ in range(MAX_CONNECTIONS):
            try:
                client, _ = self._listener.accept()
            except BlockingIOError:
                return
            if len(pairs) >= MAX_CONNECTIONS:
                client.close()
                continue
            try:
                client.setblocking(False)
                upstream, reservations, connected = self._open_upstream()
            except OSError:
                client.close()
                continue
            pairs.append(_Pair(client, upstream, reservations, connected))

    def _run(self):
        pairs = []
        try:
            while not self._stop.is_set():
                readers = [self._listener, self._wake_read]
                writers = []
                for pair in pairs:
                    if not pair.forward.eof and pair.forward.end - pair.forward.start < BUFFER_SIZE:
                        readers.append(pair.client)
                    if not pair.connected:
                        writers.append(pair.upstream)
                        continue
                    if not pair.reverse.eof and pair.reverse.end - pair.reverse.start < BUFFER_SIZE:
                        readers.append(pair.upstream)
                    if pair.forward.start < pair.forward.end:
                        writers.append(pair.upstream)
                    if pair.reverse.start < pair.reverse.end:
                        writers.append(pair.client)
                readable, writable, _ = select.select(readers, writers, [], 0.05)
                if self._wake_read in readable:
                    break
                if self._listener in readable:
                    self._accept(pairs)
                for pair in pairs[:]:
                    try:
                        if not pair.connected:
                            if pair.upstream in writable:
                                error = pair.upstream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                                if error:
                                    raise OSError(error, "loopback backend connect failed")
                                pair.connected = True
                            elif time.monotonic() >= pair.deadline:
                                raise TimeoutError("loopback backend connect timed out")
                        for source, destination, buffer in (
                            (pair.client, pair.upstream, pair.forward),
                            (pair.upstream, pair.client, pair.reverse),
                        ):
                            if source in readable:
                                try:
                                    buffer.read(source)
                                except BlockingIOError:
                                    pass
                            if destination in writable and buffer.start < buffer.end:
                                try:
                                    buffer.write(destination)
                                except BlockingIOError:
                                    pass
                            if pair.connected:
                                buffer.half_close(destination)
                        if pair.forward.shut and pair.reverse.shut:
                            pair.close()
                            pairs.remove(pair)
                    except OSError:
                        pair.close()
                        pairs.remove(pair)
        except BaseException as error:
            self._error = error
        finally:
            for pair in pairs:
                pair.close()
            self._listener.close()
            self._wake_read.close()
