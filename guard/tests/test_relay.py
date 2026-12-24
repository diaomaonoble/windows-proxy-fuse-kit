"""Loopback-only regression tests for CONNECT parsing and bounded relay work."""
import select
import socket
import threading
import time
import unittest
from unittest import mock

from guard import relay


REQUEST = b'CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n'


class RelayQuality(unittest.TestCase):
    def setUp(self):
        self.upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.upstream.bind(('127.0.0.1', 0))
        self.upstream.listen(64)
        self.addCleanup(self.upstream.close)
        self.manager = relay.RelayManager(
            f'http://127.0.0.1:{self.upstream.getsockname()[1]}', 0, 8)
        self.manager.start()
        self.addCleanup(self.manager.stop)
        self.manager.set_gate(True)
        self.port = self.manager.status()['ports']['proxy']

    def connect(self):
        client = socket.create_connection(('127.0.0.1', self.port), timeout=1)
        client.settimeout(1)
        self.addCleanup(client.close)
        return client

    def test_numeric_ip_spellings_are_rejected_without_upstream_connection(self):
        for host in ('2130706433', '0177.0.0.1', '127.1',
                     '0x7f000001', '0X7F.0.0.1', '127.0.0x1'):
            with self.subTest(host=host):
                client = self.connect()
                client.sendall(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode('ascii'))
                self.assertIn(b' 400 ', client.recv(1024))
                self.assertEqual(select.select((self.upstream,), (), (), .02)[0], [])

    def test_slow_trickle_cannot_extend_client_header_deadline(self):
        with mock.patch.object(relay, '_HEADER_TIMEOUT', .3, create=True):
            client = self.connect()
            client.sendall(b'C')
            time.sleep(.12)
            client.sendall(b'O')
            time.sleep(.12)
            client.sendall(b'N')
            time.sleep(.12)
            client.settimeout(.35)
            self.assertIn(b' 400 ', client.recv(1024))
            self.assertEqual(select.select((self.upstream,), (), (), .02)[0], [])

    def test_stalled_client_headers_have_bounded_handlers_and_gate_cut_is_prompt(self):
        clients = []
        for _ in range(32):
            client = self.connect()
            clients.append(client)
            client.sendall(b'C')
        end = time.monotonic() + 1
        while time.monotonic() < end and sum(t.name == 'RelayClient' for t in threading.enumerate()) < 32:
            time.sleep(.01)
        self.assertEqual(sum(t.name == 'RelayClient' for t in threading.enumerate()), 32)
        excess = self.connect()
        excess.sendall(b'C')
        excess.settimeout(.5)
        # Windows may report RST when the rejected peer still has unread data.
        try:
            self.assertEqual(excess.recv(1024), b'')
        except (ConnectionResetError, ConnectionAbortedError):
            pass
        self.assertLessEqual(sum(t.name == 'RelayClient' for t in threading.enumerate()), 32)
        start = time.monotonic()
        self.manager.set_gate(False)
        self.assertLess(time.monotonic() - start, .5)
        self.assertEqual(self.manager.status()['gate'], 'closed')
        for client in clients:
            self.assertEqual(client.recv(1024), b'')

    def test_slow_trickle_upstream_response_has_absolute_header_deadline(self):
        with mock.patch.object(relay, '_HEADER_TIMEOUT', .3, create=True):
            client = self.connect()
            client.sendall(REQUEST)
            upstream, _ = self.upstream.accept()
            self.addCleanup(upstream.close)
            upstream.settimeout(1)
            self.assertIn(REQUEST, upstream.recv(4096))
            upstream.sendall(b'H')
            time.sleep(.12)
            upstream.sendall(b'T')
            time.sleep(.12)
            upstream.sendall(b'T')
            time.sleep(.12)
            client.settimeout(.35)
            self.assertIn(b' 502 ', client.recv(1024))

    def test_valid_dns_tunnel_is_cut_when_lease_expires(self):
        self.manager.lease_seconds = .35
        self.manager.set_gate(True)
        client = self.connect()
        client.sendall(REQUEST)
        upstream, _ = self.upstream.accept()
        self.addCleanup(upstream.close)
        upstream.settimeout(1)
        self.assertEqual(upstream.recv(4096), REQUEST)
        upstream.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        self.assertIn(b' 200 ', client.recv(1024))
        time.sleep(.45)
        self.assertEqual(self.manager.status()['gate'], 'closed')
        self.assertEqual(client.recv(1024), b'')

    def test_unavailable_upstream_fails_closed_without_direct_connection(self):
        self.upstream.close()
        client = self.connect()
        client.sendall(REQUEST)
        client.settimeout(5)
        self.assertIn(b' 502 ', client.recv(1024))
        self.assertEqual(self.manager.connections(), [])


if __name__ == '__main__':
    unittest.main()
