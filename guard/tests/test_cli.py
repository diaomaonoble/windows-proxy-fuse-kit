"""Offline CLI acceptance tests; temp data only; no real controller or registry."""
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from guard import guard as cli
from guard import relay

ROOT = Path(__file__).resolve().parents[1]

class Workflow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT / 'test-results')
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name) / 'data'

    def call(self, *args):
        return cli.main(['--data-dir', str(self.data), *args])

    def test_init_has_blank_unapproved_template(self):
        self.assertEqual(self.call('init'), 0)
        config = json.loads((self.data / 'guard.json').read_text())
        self.assertEqual(config['expected_ip'], '')
        self.assertEqual(config['expected_dns_ips'], [])
        self.assertFalse((self.data / 'approved.json').exists())
        self.assertNotIn('controller_secret', config)
        self.assertNotIn('台湾', str(config))

    def test_no_implicit_action_and_no_baseline(self):
        self.assertEqual(self.call(), 2)
        self.assertFalse(self.data.exists())
        with mock.patch.object(cli.policy, 'inspect', side_effect=AssertionError('must not probe')):
            self.assertEqual(self.call('check'), 2)

    def test_stage_then_explicit_approve_with_live_recheck(self):
        self.call('init')
        with mock.patch.object(cli.policy, 'stage_candidate', return_value={'stage_ok': True, 'reasons': [], 'observed': {}, 'candidate': {'fingerprint': 'abc', 'expected_ip': '203.0.113.5', 'expected_dns_ips': ['1.1.1.1']}}), mock.patch.object(cli.windows_target, 'check_target_quiescent', return_value={'safe': True, 'reasons': []}):
            self.assertEqual(self.call('stage'), 0)
            candidate = self.data / 'candidate.json'
            digest = json.loads(candidate.read_text())['approve_fingerprint']
            self.assertEqual(self.call('approve', '--candidate', str(candidate), '--approve-fingerprint', 'wrong'), 2)
            self.assertFalse((self.data / 'approved.json').exists())
            self.assertEqual(self.call('approve', '--candidate', str(candidate), '--approve-fingerprint', digest), 0)
            baseline = json.loads((self.data / 'approved.json').read_text())
            self.assertEqual(baseline['expected_ip'], '203.0.113.5')
            self.assertEqual(baseline['expected_dns_ips'], ['1.1.1.1'])
            self.assertEqual(baseline['fingerprint'], 'abc')

    def test_active_target_blocks_approve(self):
        self.call('init')
        with mock.patch.object(cli.policy, 'stage_candidate', return_value={'stage_ok': True, 'reasons': [], 'observed': {}, 'candidate': {'fingerprint': 'abc', 'expected_ip': '203.0.113.5', 'expected_dns_ips': ['1.1.1.1']}}):
            self.call('stage')
        candidate = self.data / 'candidate.json'
        digest = json.loads(candidate.read_text())['approve_fingerprint']
        with mock.patch.object(cli.windows_target, 'check_target_quiescent', return_value={'safe': False, 'reasons': ['active']}):
            self.assertEqual(self.call('approve', '--candidate', str(candidate), '--approve-fingerprint', digest), 2)
        self.assertFalse((self.data / 'approved.json').exists())

    def test_approve_guard_lock_denied(self):
        self.call('init')
        with mock.patch.object(cli.policy, 'stage_candidate', return_value={'stage_ok': True, 'reasons': [], 'observed': {}, 'candidate': {'fingerprint': 'abc', 'expected_ip': '203.0.113.5', 'expected_dns_ips': ['1.1.1.1']}}):
            self.call('stage')
            candidate = self.data / 'candidate.json'
            digest = json.loads(candidate.read_text())['approve_fingerprint']
            with cli.guard_lock(self.data):
                with mock.patch.object(cli.windows_target, 'check_target_quiescent', return_value={'safe': True, 'reasons': []}):
                    self.assertEqual(self.call('approve', '--candidate', str(candidate), '--approve-fingerprint', digest), 2)

    def test_stage_failure_does_not_write_candidate(self):
        self.call('init')
        with mock.patch.object(cli.policy, 'stage_candidate', return_value={'stage_ok': False, 'reasons': ['canary'], 'candidate': None, 'observed': {}}):
            self.assertEqual(self.call('stage'), 2)
        self.assertFalse((self.data / 'candidate.json').exists())

    def test_approve_replacement_after_config_change_preserves_prior_baseline(self):
        self.call('init')
        with mock.patch.object(cli.policy, 'stage_candidate', return_value={'stage_ok': True, 'reasons': [], 'observed': {}, 'candidate': {'fingerprint': 'old', 'expected_ip': '203.0.113.5', 'expected_dns_ips': ['1.1.1.1']}}), mock.patch.object(cli.windows_target, 'check_target_quiescent', return_value={'safe': True, 'reasons': []}):
            self.assertEqual(self.call('stage'), 0)
            candidate = self.data / 'candidate.json'
            self.assertEqual(self.call('approve', '--candidate', str(candidate), '--approve-fingerprint', json.loads(candidate.read_text())['approve_fingerprint']), 0)
        old = json.loads((self.data / 'approved.json').read_text())
        cfg = self.data / 'guard.json'
        item = json.loads(cfg.read_text())
        item['leaf'] = 'different-node'
        cfg.write_text(json.dumps(item))
        with mock.patch.object(cli.policy, 'stage_candidate', return_value={'stage_ok': True, 'reasons': [], 'observed': {}, 'candidate': {'fingerprint': 'new', 'expected_ip': '203.0.113.6', 'expected_dns_ips': ['9.9.9.9']}}), mock.patch.object(cli.windows_target, 'check_target_quiescent', return_value={'safe': True, 'reasons': []}):
            self.assertEqual(self.call('stage'), 0)
            candidate = self.data / 'candidate.json'
            self.assertEqual(self.call('approve', '--candidate', str(candidate), '--approve-fingerprint', json.loads(candidate.read_text())['approve_fingerprint']), 0)
        self.assertEqual(json.loads((self.data / 'approved.json').read_text())['fingerprint'], 'new')
        backups = list(self.data.glob('approved-backup-*.json'))
        self.assertEqual(len(backups), 1)
        self.assertEqual(json.loads(backups[0].read_text()), old)

    def test_check_rejects_machine_policy_tier_even_if_network_inspection_would_pass(self):
        self.call('init')
        cfg = self.data / 'guard.json'
        orig = cfg.read_text()
        base = {'version': 1, 'fingerprint': 'abc', 'expected_ip': '203.0.113.5',
                'expected_dns_ips': ['1.1.1.1'], 'config_sha256': cli._file_digest(cfg)}
        (self.data / 'approved.json').write_text(json.dumps(base))
        with mock.patch.object(cli.policy, 'validate', return_value={'fingerprint': 'abc'}), mock.patch.object(cli.policy, 'inspect', side_effect=AssertionError('must not inspect')), mock.patch.object(cli.windows_target, 'check_policy_preflight', return_value={'safe': False, 'reasons': ['HKLM other policy'] }):
            self.assertEqual(self.call('check'), 2)

    def test_dirty_data_dir_never_overwritten(self):
        self.data.mkdir()
        (self.data / 'guard.json').write_text('dirty')
        self.assertEqual(self.call('init'), 2)
        self.assertEqual((self.data / 'guard.json').read_text(), 'dirty')

    def test_status_never_reports_stale_open_for_expired_lease_or_pid_reuse(self):
        self.data.mkdir()
        (self.data / '.guard.lock').write_text('123')
        (self.data / 'runtime.json').write_text(json.dumps({'pid': 123, 'nonce': 'x',
            'gate': 'open', 'lease_until': time.time() - 5, 'process_create_time': 300.0}))
        fake = mock.Mock()
        fake.create_time.return_value = 300.0
        with mock.patch('psutil.Process', return_value=fake), mock.patch('psutil.pid_exists', return_value=True):
            self.assertEqual(self.call('status'), 2)
        (self.data / 'runtime.json').write_text(json.dumps({'pid': 123, 'nonce': 'x',
            'gate': 'open', 'lease_until': time.time() + 100, 'process_create_time': 300.0}))
        fake.create_time.return_value = 301.0
        with mock.patch('psutil.Process', return_value=fake), mock.patch('psutil.pid_exists', return_value=True):
            self.assertEqual(self.call('status'), 2)

    def test_relay_lease_closes_existing_socket_and_no_direct(self):
        upstream = socket.socket()
        upstream.bind(('127.0.0.1', 0))
        upstream.listen(1)
        upstream.settimeout(2)
        accepted = []
        def serve():
            try:
                sock, _ = upstream.accept()
                accepted.append(sock)
                sock.recv(4096)
                sock.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                time.sleep(.5)
                sock.close()
            except OSError:
                pass
        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        r = relay.RelayManager('http://127.0.0.1:' + str(upstream.getsockname()[1]), 0, .25)
        r.start(tun=False)
        try:
            port = r.status()['ports']['proxy']
            with socket.create_connection(('127.0.0.1', port), timeout=2) as client:
                client.sendall(b'CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n')
                self.assertIn(b' 503 ', client.recv(1024))
            r.set_gate(True)
            with socket.create_connection(('127.0.0.1', port), timeout=2) as client:
                client.sendall(b'CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n')
                self.assertIn(b' 200 ', client.recv(1024))
                time.sleep(.35)
                self.assertEqual(r.status()['gate'], 'closed')
                self.assertEqual(client.recv(1024), b'')
        finally:
            r.stop()
            upstream.close()

if __name__ == '__main__':
    unittest.main()
