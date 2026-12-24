"""Loopback-only HTTP CONNECT gate backed by an existing local HTTP proxy.

No DNS resolution of tunnel targets, direct-connect fallback, spawned core, or
Clash control calls. The upstream endpoint itself is required to be 127.0.0.1.
"""
from __future__ import annotations

import ipaddress
import re
import select
import socket
import threading
import time
from urllib.parse import urlsplit


_MAX_HEADER = 16384
_HEADER_TIMEOUT = 3.0
_MAX_HANDLERS = 32
_HOST = re.compile(r'(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\Z')
_NUMERIC_PART = re.compile(r'(?:[0-9]+|0[xX][0-9A-Fa-f]+)\Z')
_RESPONSE_503 = b'HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
_RESPONSE_502 = b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
_RESPONSE_400 = b'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
_RESPONSE_405 = b'HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'


def _close(sock):
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


def _head(sock):
    """Read a size- and time-bounded HTTP head, retaining coalesced payload."""
    data = bytearray()
    deadline = time.monotonic() + _HEADER_TIMEOUT
    old_timeout = sock.gettimeout()
    try:
        while b'\r\n\r\n' not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('HTTP header deadline exceeded')
            sock.settimeout(min(old_timeout, remaining) if old_timeout is not None else remaining)
            chunk = sock.recv(min(4096, _MAX_HEADER + 1 - len(data)))
            if not chunk:
                raise OSError('incomplete HTTP header')
            data.extend(chunk)
            if len(data) > _MAX_HEADER:
                raise ValueError('HTTP header too large')
    finally:
        sock.settimeout(old_timeout)
    head, tail = bytes(data).split(b'\r\n\r\n', 1)
    return head + b'\r\n\r\n', tail


class RelayManager:
    """An explicitly leased, fail-closed CONNECT relay. Not a system proxy."""

    def __init__(self, upstream_url='http://127.0.0.1:7890', listen_port=18094, lease_seconds=60):
        try:
            parsed = urlsplit(upstream_url)
            port = parsed.port
        except (TypeError, ValueError) as exc:
            raise ValueError('invalid upstream URL') from exc
        if (parsed.scheme != 'http' or parsed.hostname != '127.0.0.1'
                or parsed.username is not None or parsed.password is not None
                or parsed.path or parsed.query or parsed.fragment
                or port is None or not 1 <= port <= 65535
                or parsed.netloc != f'127.0.0.1:{port}'):
            raise ValueError('upstream must be unauthenticated http://127.0.0.1:PORT')
        if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not 0 <= listen_port <= 65535 or listen_port == port:
            raise ValueError('listen port must differ from upstream port')
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, (int, float)) or not 0 < lease_seconds <= 86400:
            raise ValueError('lease_seconds must be positive and finite')
        self.upstream_port = port
        self.listen_port = listen_port
        self.lease_seconds = lease_seconds
        self._lock = threading.RLock()
        self._listener = None
        self._port = None
        self._gate = False
        self._deadline_mono = 0.0
        self._deadline_wall = 0.0
        self._epoch = 0
        self._sockets = set()
        self._connections = {}
        self._next_id = 0
        self._error = None
        self._accept_thread = None
        self._lease_thread = None
        self._handler_slots = threading.BoundedSemaphore(_MAX_HANDLERS)

    def _live(self, epoch):
        return (self._listener is not None and self._gate and self._epoch == epoch
                and time.monotonic() < self._deadline_mono
                and time.time() < self._deadline_wall)

    def _status_locked(self):
        live = self._listener is not None
        # A late watcher tick must not make an expired lease appear open.
        gate = 'open' if self._live(self._epoch) else 'closed'
        return dict(running=live, api_ok=live, gate=gate,
                    ports=dict(proxy=self._port if live else None, probe=self.upstream_port),
                    backend='relay', error=self._error)

    def status(self):
        with self._lock:
            return self._status_locked()

    def start(self, tun=False):
        if tun is not False:
            raise ValueError('relay does not support TUN')
        with self._lock:
            if self._listener is not None:
                return self._status_locked()
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                listener.bind(('127.0.0.1', self.listen_port))
                listener.listen(64)
                listener.settimeout(.2)
            except OSError:
                listener.close()
                raise
            self._listener = listener
            self._port = listener.getsockname()[1]
            self._epoch += 1
            self._gate = False
            self._error = None
            self._accept_thread = threading.Thread(target=self._accept, name='RelayAccept', daemon=True)
            self._lease_thread = threading.Thread(target=self._watch_lease, name='RelayLease', daemon=True)
            self._accept_thread.start()
            self._lease_thread.start()
            return self._status_locked()

    def _close_gate_locked(self):
        self._gate = False
        self._epoch += 1
        self._deadline_mono = self._deadline_wall = 0.0
        for sock in tuple(self._sockets):
            _close(sock)
        self._sockets.clear()
        self._connections.clear()

    def set_gate(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError('gate expects boolean')
        with self._lock:
            if enabled:
                if self._listener is None:
                    raise RuntimeError('relay is not running')
                # Renewal preserves the epoch and hence already authorized tunnels.
                # Reopening an expired/closed gate begins a new epoch.
                if not self._live(self._epoch):
                    self._close_gate_locked()
                    self._epoch += 1
                self._deadline_mono = time.monotonic() + self.lease_seconds
                self._deadline_wall = time.time() + self.lease_seconds
                self._gate = True
            else:
                self._close_gate_locked()
            return self._status_locked()

    def _watch_lease(self):
        while True:
            with self._lock:
                if self._listener is None:
                    return
                if self._gate and not self._live(self._epoch):
                    self._close_gate_locked()
            time.sleep(.2)

    def _accept(self):
        while True:
            with self._lock:
                listener = self._listener
            if listener is None:
                return
            try:
                client, address = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self._lock:
                if self._listener is not listener:
                    _close(client)
                    continue
                if not self._handler_slots.acquire(blocking=False):
                    _close(client)
                    continue
                self._sockets.add(client)
                epoch = self._epoch
            try:
                threading.Thread(target=self._serve, args=(client, address[1], epoch),
                                 name='RelayClient', daemon=True).start()
            except RuntimeError:
                with self._lock:
                    self._sockets.discard(client)
                _close(client)
                self._handler_slots.release()

    @staticmethod
    def _request(head):
        try:
            text = head.decode('ascii')
        except UnicodeDecodeError as exc:
            raise ValueError('non-ASCII HTTP header') from exc
        if '\x00' in text or '\n' in text.replace('\r\n', '') or '\r' in text.replace('\r\n', ''):
            raise ValueError('malformed HTTP lines')
        lines = text[:-4].split('\r\n')
        first = lines[0]
        if not first.startswith('CONNECT '):
            raise NotImplementedError('only CONNECT is allowed')
        parts = first.split(' ')
        if len(parts) != 3 or parts[2] != 'HTTP/1.1' or ':' not in parts[1]:
            raise ValueError('malformed CONNECT')
        host, number = parts[1].rsplit(':', 1)
        if (not _HOST.fullmatch(host) or '..' in host or not number.isdecimal()
                or not 1 <= int(number) <= 65535):
            raise ValueError('invalid CONNECT authority')
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError('IP-literal targets not allowed')
        # Legacy IPv4 text forms (hex, octal, and short/integer notation) are
        # accepted by some resolvers even though ipaddress rejects them.
        if all(_NUMERIC_PART.fullmatch(part) for part in host.split('.')):
            raise ValueError('numeric IP-literal targets not allowed')
        for line in lines[1:]:
            if not line or ':' not in line or line[0] in ' \t':
                raise ValueError('invalid header line')
            key, value = line.split(':', 1)
            if (not re.fullmatch(r'[A-Za-z0-9-]+', key)
                    or any(ord(ch) < 32 and ch != '\t' or ord(ch) == 127 for ch in value)
                    or key.lower() in ('proxy-authorization', 'content-length', 'transfer-encoding')):
                raise ValueError('forbidden header')
        return host, int(number)

    def _send_if_live(self, client, data, epoch):
        # Linearize each bounded nonblocking send with gate closure. Readiness
        # waits are OUTSIDE the control lock so backpressure cannot delay a cut.
        pending = memoryview(data)
        deadline = time.monotonic() + 3
        while pending:
            with self._lock:
                if not self._live(epoch):
                    return False
                old_timeout = client.gettimeout()
                client.setblocking(False)
                try:
                    sent = client.send(pending[:65536])
                except (BlockingIOError, InterruptedError):
                    sent = 0
                finally:
                    client.settimeout(old_timeout)
            if sent:
                pending = pending[sent:]
            else:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('relay write timed out')
                select.select((), (client,), (), min(.05, remaining))
        return True

    def _serve(self, client, source_port, epoch):
        upstream = None
        graceful = False
        try:
            client.settimeout(3)
            with self._lock:
                closed = not self._live(epoch)
            if closed:
                # Drain the already sent CONNECT: Windows resets a socket whose
                # receive queue is unread, discarding the 503 response. Never
                # wait for client bytes while holding the gate's control lock.
                client.settimeout(.2)
                try:
                    client.recv(4096)
                except OSError:
                    pass
                with self._lock:
                    reject = self._listener is not None and not self._live(epoch)
                if reject:
                    client.sendall(_RESPONSE_503)
                    graceful = True
                return
            try:
                request, queued = _head(client)
                host, port = self._request(request)
            except NotImplementedError:
                self._send_if_live(client, _RESPONSE_405, epoch)
                graceful = True
                return
            except (ValueError, OSError):
                self._send_if_live(client, _RESPONSE_400, epoch)
                graceful = True
                return
            with self._lock:
                if not self._live(epoch):
                    return
            upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            upstream.settimeout(3)
            with self._lock:
                if not self._live(epoch):
                    return
                self._sockets.add(upstream)
            try:
                upstream.connect(('127.0.0.1', self.upstream_port))
                if not self._send_upstream(upstream, request, epoch):
                    return
                response, upstream_queued = _head(upstream)
                if not response.startswith(b'HTTP/1.') or b' 200 ' not in response.split(b'\r\n', 1)[0]:
                    raise OSError('upstream CONNECT refused')
            except (OSError, ValueError):
                self._send_if_live(client, _RESPONSE_502, epoch)
                graceful = True
                return
            with self._lock:
                if not self._live(epoch):
                    return
                self._next_id += 1
                id_ = self._next_id
                self._connections[id_] = dict(id=id_, host=host, port=port,
                                               client_source_port=source_port, bytes=0)
            if not self._send_if_live(client, response + upstream_queued, epoch):
                return
            if queued:
                if not self._send_if_live(upstream, queued, epoch):
                    return
                with self._lock:
                    if not self._live(epoch):
                        return
                    self._connections[id_]['bytes'] += len(queued)
            client.settimeout(3)
            upstream.settimeout(3)
            while True:
                with self._lock:
                    if not self._live(epoch):
                        return
                readable, _, _ = select.select((client, upstream), (), (), .2)
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    target = upstream if source is client else client
                    if not self._send_if_live(target, data, epoch):
                        return
                    with self._lock:
                        if not self._live(epoch):
                            return
                        self._connections[id_]['bytes'] += len(data)
        except (OSError, ValueError):
            pass  # All failures close the tunnel; no alternate network path.
        finally:
            with self._lock:
                self._sockets.discard(client)
                if upstream is not None:
                    self._sockets.discard(upstream)
                if 'id_' in locals():
                    self._connections.pop(id_, None)
            if graceful:
                try:
                    client.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                client.close()
            else:
                _close(client)
            _close(upstream)
            self._handler_slots.release()

    def _send_upstream(self, upstream, request, epoch):
        return self._send_if_live(upstream, request, epoch)

    def connections(self):
        with self._lock:
            return [dict(value) for value in self._connections.values()]

    def stop(self):
        with self._lock:
            listener = self._listener
            self._close_gate_locked()
            self._listener = None
            self._port = None
            self._accept_thread, accept_thread = None, self._accept_thread
            self._lease_thread, lease_thread = None, self._lease_thread
        _close(listener)
        for thread in (accept_thread, lease_thread):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=1)
        return self.status()
