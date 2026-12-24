"""Offline fixtures only: no production proxy, controller or Internet is contacted."""
import copy
from contextlib import ExitStack
import json
import struct
import sys
import tempfile
import traceback
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import policy

ROOT = Path(__file__).resolve().parents[1]


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / 'test-results')
        self.addCleanup(self.temp.cleanup)
        path = Path(self.temp.name) / 'config.yaml'
        self.config = {
            'config_path': str(path), 'controller_url': 'http://127.0.0.1:9090',
            'controller_secret': 'SECRET_NEVER_LEAK',
            'listener': {'name': 'fuse-in', 'type': 'http', 'listen': '127.0.0.1', 'port': 18194, 'proxy': 'Guard'},
            'group': 'Guard', 'leaf': 'node-a', 'protected_domains': ['example.org'],
            'doh_url': 'https://resolver.example/dns-query', 'expected_ip': '203.0.113.22',
            'expected_dns_ips': ['1.1.1.1'], 'relay_port': 18195,
            'check_interval': 5, 'lease_seconds': 15, 'canary_host': 'example.org',
            'trace_url': 'https://example.org/cdn-cgi/trace',
        }
        self.disk = {
            'mode': 'rule', 'rules': ['MATCH,DIRECT'],
            'dns': {'enable': True, 'nameserver-policy': {'+.example.org': ['https://resolver.example/dns-query#Guard']}},
            'listeners': [self.config['listener']],
            'proxy-groups': [{'name': 'Guard', 'type': 'select', 'proxies': ['node-a']}],
            'proxies': [{'name': 'node-a', 'type': 'trojan', 'server': 'proxy.example', 'port': 443,
                         'password': 'LEAF_NEVER_LEAK'}],
        }
        self.save()

    def save(self):
        Path(self.config['config_path']).write_text(yaml.safe_dump(self.disk, allow_unicode=True), encoding='utf8')

    @staticmethod
    def dns_answer(query, *, flags=0x8180, owner=b'\xc0\x0c', rdata=b'\xcb\x00\x71\x16'):
        header = query[:2] + struct.pack('!HHHHH', flags, 1, 1, 0, 0)
        return header + query[12:] + owner + struct.pack('!HHIH', 1, 1, 60, len(rdata)) + rdata

    def baseline(self):
        return {'fingerprint': policy.validate(self.config)['fingerprint'],
                'expected_ip': self.config['expected_ip'],
                'expected_dns_ips': self.config['expected_dns_ips']}

    def live(self, *, runtime_type='Trojan', chain=None, exit_ip='203.0.113.22',
             dns_ips=None, ownership=123):
        """Offline stand-ins at the I/O boundary, driven by current fixture."""
        stack = ExitStack()
        stack.enter_context(mock.patch.object(policy, '_ownership', return_value=ownership))
        def controller(cfg, path):
            if path == '/configs':
                return {'mode': 'rule', 'tun': {'enable': True}, 'dns': {'enable': True}}
            return {'proxies': {cfg['group']: {'type': 'Selector', 'all': [cfg['leaf']], 'now': cfg['leaf']},
                                cfg['leaf']: {'type': runtime_type}}}
        stack.enter_context(mock.patch.object(policy, '_controller_get', side_effect=controller))
        stack.enter_context(mock.patch.object(policy, '_tls_canary',
                                              return_value=chain if chain is not None else
                                              [self.config['leaf'], self.config['group']]))
        stack.enter_context(mock.patch.object(policy, '_trace_probe', return_value=exit_ip))
        stack.enter_context(mock.patch.object(policy, '_doh_probe', return_value=
                                              ['1.1.1.1'] if dns_ips is None else dns_ips))
        return stack

    def test_validate_returns_exact_contract_without_secrets(self):
        result = policy.validate(self.config)
        self.assertEqual(set(result), {'fingerprint', 'leaf_digest', 'config_path', 'listener', 'group', 'leaf', 'doh_url'})
        self.assertEqual(result['leaf'], 'node-a')
        self.assertEqual(result['listener'], self.config['listener'])
        self.assertNotIn('LEAF_NEVER_LEAK', str(result))
        self.assertNotIn('SECRET_NEVER_LEAK', str(result))

    def test_supported_leaf_types_and_credential_rotation_changes_fingerprint(self):
        digests = set()
        for kind in ('http', 'socks5', 'ss', 'vmess', 'vless', 'trojan'):
            self.disk['proxies'][0]['type'] = kind
            self.save()
            digests.add(policy.validate(self.config)['fingerprint'])
        self.assertEqual(len(digests), 6)
        old = policy.validate(self.config)['fingerprint']
        self.disk['proxies'][0]['password'] = 'rotated'
        self.save()
        self.assertNotEqual(old, policy.validate(self.config)['fingerprint'])

    def test_missing_or_duplicate_yaml_keys_fail_closed(self):
        Path(self.config['config_path']).write_text('dns:\n  enable: true\ndns:\n  enable: true\n', encoding='utf8')
        with self.assertRaises(ValueError):
            policy.validate(self.config)

    def test_invalid_disk_yaml_exception_does_not_expose_secret(self):
        Path(self.config['config_path']).write_text('password: [LEAF_NEVER_LEAK\n', encoding='utf8')
        with self.assertRaises(ValueError) as caught:
            policy.validate(self.config)
        self.assertNotIn('LEAF_NEVER_LEAK', ''.join(traceback.format_exception(caught.exception)))

    def test_disk_dns_must_be_explicitly_enabled(self):
        self.disk['dns']['enable'] = False
        self.save()
        with self.assertRaises(ValueError):
            policy.validate(self.config)

    def test_dns_policy_must_be_exact_doh_via_group(self):
        self.disk['dns']['nameserver-policy']['+.example.org'] = ['https://resolver.example/dns-query']
        self.save()
        with self.assertRaises(ValueError):
            policy.validate(self.config)

    def test_shadowing_protected_dns_policy_is_rejected_before_approval(self):
        for key in ('sub.example.org', '+.sub.example.org', '.sub.example.org',
                    'EXAMPLE.ORG', 'geosite:example'):
            with self.subTest(key=key):
                self.disk['dns']['nameserver-policy'][key] = ['https://other.example/dns-query']
                self.save()
                with self.assertRaises(ValueError) as caught:
                    policy.validate(self.config)
                self.assertNotIn('LEAF_NEVER_LEAK', str(caught.exception))
                del self.disk['dns']['nameserver-policy'][key]

    def test_dns_and_routing_settings_drift_requires_reapproval_before_network(self):
        changes = (
            lambda d: d['dns']['nameserver-policy'].update({'+.unrelated.example': ['9.9.9.9']}),
            lambda d: d['dns'].update(nameserver=['9.9.9.9']),
            lambda d: d['dns'].update(**{'enhanced-mode': 'fake-ip'}),
            lambda d: d.update(mode='global'),
            lambda d: d['rules'].insert(0, 'DOMAIN-SUFFIX,example.org,DIRECT'),
            lambda d: d.update(**{'rule-providers': {'custom': {'type': 'http', 'url': 'https://rules.example/'}}}),
        )
        for change in changes:
            with self.subTest(change=change):
                baseline = self.baseline()
                original = copy.deepcopy(self.disk)
                change(self.disk)
                self.save()
                with mock.patch.object(policy, '_ownership', side_effect=AssertionError('must not contact live')):
                    result = policy.inspect(self.config, baseline)
                self.assertFalse(result['gate_ok'])
                self.assertEqual(result['reasons'], ['fingerprint_mismatch'])
                self.disk = original
                self.save()

    def test_runtime_mode_drift_or_unknown_fails_closed(self):
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        for mode in ('global', None):
            with self.subTest(mode=mode), self.live():
                def controller(_cfg, path):
                    if path == '/configs':
                        return {'mode': mode, 'tun': {'enable': True}, 'dns': {'enable': True}}
                    return {'proxies': {'Guard': {'type': 'Selector', 'all': ['node-a'], 'now': 'node-a'},
                                        'node-a': {'type': 'Trojan'}}}
                with mock.patch.object(policy, '_controller_get', side_effect=controller):
                    staged = policy.stage_candidate(cfg)
                self.assertFalse(staged['stage_ok'])
                self.assertIsNone(staged['candidate'])

    def test_runtime_mode_change_mid_probe_never_stages_candidate(self):
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        calls = 0
        def controller(_cfg, path):
            nonlocal calls
            if path == '/configs':
                calls += 1
                return {'mode': 'rule' if calls == 1 else 'direct',
                        'tun': {'enable': True}, 'dns': {'enable': True}}
            return {'proxies': {'Guard': {'type': 'Selector', 'all': ['node-a'], 'now': 'node-a'},
                                'node-a': {'type': 'Trojan'}}}
        with self.live(), mock.patch.object(policy, '_controller_get', side_effect=controller):
            staged = policy.stage_candidate(cfg)
        self.assertGreaterEqual(calls, 2)
        self.assertFalse(staged['stage_ok'])
        self.assertIsNone(staged['candidate'])

    def test_listener_conflicts_and_non_singleton_group_fail(self):
        for mutation in (
            lambda d: d['listeners'].append(dict(d['listeners'][0])),
            lambda d: d['proxy-groups'][0]['proxies'].append('backup'),
            lambda d: d['proxies'][0].update(type='unknown'),
        ):
            original = copy.deepcopy(self.disk)
            mutation(self.disk)
            self.save()
            with self.assertRaises(ValueError):
                policy.validate(self.config)
            self.disk = original

    def test_nonloopback_controller_and_missing_contract_fail(self):
        for value in ('http://localhost:9090', 'http://127.0.0.2:9090', 'https://127.0.0.1:9090',
                      'http://user@127.0.0.1:9090', 'http://127.0.0.1:9090/path'):
            cfg = dict(self.config, controller_url=value)
            with self.assertRaises(ValueError):
                policy.validate(cfg)
        cfg = dict(self.config)
        del cfg['expected_dns_ips']
        with self.assertRaises(ValueError):
            policy.validate(cfg)

    def test_blank_template_validates_but_inspect_requires_approved_expectations(self):
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        identity = policy.validate(cfg)
        baseline = {'fingerprint': identity['fingerprint'], 'expected_ip': '', 'expected_dns_ips': []}
        with mock.patch.object(policy, '_ownership', side_effect=AssertionError('no live checks')):
            result = policy.inspect(cfg, baseline)
        self.assertFalse(result['gate_ok'])
        self.assertIn('baseline_unapproved', result['reasons'])

    def test_partial_blank_template_is_invalid(self):
        for ip, dns in (('', ['1.1.1.1']), ('203.0.113.22', [])):
            with self.subTest(ip=ip, dns=dns), self.assertRaises(ValueError):
                policy.validate(dict(self.config, expected_ip=ip, expected_dns_ips=dns))

    def test_stage_candidate_measures_live_from_blank_template_without_approval(self):
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        with self.live():
            staged = policy.stage_candidate(cfg)
        self.assertEqual(set(staged), {'stage_ok', 'reasons', 'observed', 'candidate'})
        self.assertTrue(staged['stage_ok'], staged['reasons'])
        self.assertEqual(staged['reasons'], [])
        self.assertEqual(staged['observed'], {
            'exit_ip': '203.0.113.22', 'dns_ips': ['1.1.1.1'], 'tun': True,
            'chain': ['node-a', 'Guard'], 'fingerprint': policy.validate(cfg)['fingerprint'],
            'runtime_dns_exposed': True})
        candidate = staged['candidate']
        self.assertEqual(set(candidate), {'fingerprint', 'leaf_digest', 'config_path', 'listener',
                                          'group', 'leaf', 'doh_url', 'expected_ip',
                                          'expected_dns_ips', 'tun_required', 'credentials'})
        self.assertEqual(candidate['fingerprint'], policy.validate(cfg)['fingerprint'])
        self.assertEqual(candidate['expected_ip'], '203.0.113.22')
        self.assertEqual(candidate['expected_dns_ips'], ['1.1.1.1'])
        self.assertNotIn('approved', json.dumps(staged).lower())
        body = json.dumps(staged)
        self.assertNotIn('LEAF_NEVER_LEAK', body)
        self.assertNotIn('SECRET_NEVER_LEAK', body)

    def test_stage_changes_name_port_and_doh_have_distinct_verified_fingerprints(self):
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        fingerprints = set()
        with self.live():
            fingerprints.add(policy.stage_candidate(cfg)['candidate']['fingerprint'])
        for change in ('name', 'port', 'doh'):
            old_disk = copy.deepcopy(self.disk)
            old_config = copy.deepcopy(self.config)
            if change == 'name':
                self.disk['proxy-groups'][0]['proxies'] = ['node-b']
                self.disk['proxies'][0]['name'] = 'node-b'
                self.config['leaf'] = 'node-b'
            elif change == 'port':
                self.disk['proxies'][0]['port'] = 8443
            else:
                self.config['doh_url'] = 'https://second.example/dns-query'
                self.disk['dns']['nameserver-policy']['+.example.org'] = [self.config['doh_url'] + '#Guard']
            self.save()
            with self.subTest(change=change), self.live():
                staged = policy.stage_candidate(dict(self.config, expected_ip='', expected_dns_ips=[]))
                self.assertTrue(staged['stage_ok'], staged['reasons'])
                fingerprints.add(staged['candidate']['fingerprint'])
            self.disk, self.config = old_disk, old_config
            self.save()
        self.assertEqual(len(fingerprints), 4)

    def test_stage_unverified_ownership_canary_or_dns_never_yields_candidate(self):
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        with self.live(ownership=None):
            result = policy.stage_candidate(cfg)
        self.assertFalse(result['stage_ok'])
        self.assertIsNone(result['candidate'])
        with self.live(chain=['other', 'Guard']):
            result = policy.stage_candidate(cfg)
        self.assertFalse(result['stage_ok'])
        self.assertIn('chain_mismatch', result['reasons'])
        self.assertIsNone(result['candidate'])
        with self.live(dns_ips=[]):
            result = policy.stage_candidate(cfg)
        self.assertFalse(result['stage_ok'])
        self.assertIn('dns_unverified', result['reasons'])
        self.assertIsNone(result['candidate'])

    def test_stage_secret_exception_is_redacted(self):
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        with mock.patch.object(policy, '_ownership', side_effect=RuntimeError('SECRET_NEVER_LEAK')):
            result = policy.stage_candidate(cfg)
        self.assertEqual(result['reasons'], ['inspection_unverified:RuntimeError'])
        self.assertIsNone(result['candidate'])
        self.assertNotIn('SECRET_NEVER_LEAK', json.dumps(result))

    def test_stage_fails_when_disk_changes_mid_probe(self):
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        def mutate(_):
            self.disk['proxies'][0]['port'] = 8443
            self.save()
            return '203.0.113.22'
        with self.live(), mock.patch.object(policy, '_trace_probe', side_effect=mutate):
            staged = policy.stage_candidate(cfg)
        self.assertFalse(staged['stage_ok'])
        self.assertIsNone(staged['candidate'])
        self.assertIn('identity_changed_during_inspection', staged['reasons'])

    def test_group_must_be_a_select_even_if_singleton(self):
        for kind in ('url-test', 'fallback', 'load-balance'):
            with self.subTest(kind=kind):
                self.disk['proxy-groups'][0]['type'] = kind
                self.save()
                with self.assertRaises(ValueError):
                    policy.validate(self.config)

    def test_runtime_group_must_be_selector_even_if_single_leaf(self):
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        def controller(_cfg, path):
            if path == '/configs':
                return {'mode': 'rule', 'tun': {'enable': True}, 'dns': {'enable': True}}
            return {'proxies': {'Guard': {'type': 'Fallback', 'all': ['node-a'], 'now': 'node-a'},
                                'node-a': {'type': 'Trojan'}}}
        with self.live(), mock.patch.object(policy, '_controller_get', side_effect=controller):
            staged = policy.stage_candidate(cfg)
        self.assertFalse(staged['stage_ok'])
        self.assertIn('runtime_proxy_mismatch', staged['reasons'])
        self.assertIsNone(staged['candidate'])

    def test_runtime_leaf_type_variants_match_disk_types(self):
        runtime = {'http': 'HTTP', 'socks5': 'Socks5', 'ss': 'Shadowsocks',
                   'vmess': 'Vmess', 'vless': 'Vless', 'trojan': 'Trojan'}
        cfg = dict(self.config, expected_ip='', expected_dns_ips=[])
        for disk_type, runtime_type in runtime.items():
            with self.subTest(disk_type=disk_type):
                self.disk['proxies'][0]['type'] = disk_type
                self.save()
                with self.live(runtime_type=runtime_type):
                    self.assertTrue(policy.stage_candidate(cfg)['stage_ok'])
        with self.live(runtime_type='Fallback'):
            self.assertFalse(policy.stage_candidate(cfg)['stage_ok'])

    def test_inspect_rejects_approved_expectation_mismatch_before_network(self):
        baseline = self.baseline()
        baseline['expected_dns_ips'] = ['9.9.9.9']
        with mock.patch.object(policy, '_ownership', side_effect=AssertionError('no live checks')):
            result = policy.inspect(self.config, baseline)
        self.assertEqual(result['reasons'], ['approved_expectations_mismatch'])

    def test_inspect_without_baseline_never_uses_network(self):
        with mock.patch.object(policy, '_controller_get', side_effect=AssertionError('network')):
            result = policy.inspect(self.config)
        self.assertFalse(result['gate_ok'])
        self.assertIn('baseline_unapproved', result['reasons'])
        self.assertEqual(set(result['observed']), {'exit_ip', 'dns_ips', 'tun', 'chain', 'fingerprint'})

    def test_inspect_drift_fails_before_network(self):
        baseline = self.baseline()
        self.disk['proxies'][0]['password'] = 'changed'
        self.save()
        with mock.patch.object(policy, '_controller_get', side_effect=AssertionError('network')):
            result = policy.inspect(self.config, baseline)
        self.assertFalse(result['gate_ok'])
        self.assertIn('fingerprint_mismatch', result['reasons'])

    def test_inspect_positive_mocked_checks(self):
        baseline = self.baseline()
        with mock.patch.object(policy, '_ownership', return_value=123), \
             mock.patch.object(policy, '_controller_get', side_effect=lambda c, p: {
                 '/configs': {'mode': 'rule', 'tun': {'enable': True}, 'dns': {'enable': True}},
                 '/proxies': {'proxies': {'Guard': {'type': 'Selector', 'all': ['node-a'], 'now': 'node-a'},
                                         'node-a': {'type': 'Trojan'}}}}[p]), \
             mock.patch.object(policy, '_tls_canary', return_value=['node-a', 'Guard']), \
             mock.patch.object(policy, '_trace_probe', return_value='203.0.113.22'), \
             mock.patch.object(policy, '_doh_probe', return_value=['1.1.1.1']):
            result = policy.inspect(self.config, baseline)
        self.assertTrue(result['gate_ok'], result['reasons'])
        self.assertEqual(result['observed']['chain'], ['node-a', 'Guard'])
        self.assertNotIn('SECRET_NEVER_LEAK', str(result))

    def test_inspect_tun_unknown_or_off_fails_except_explicit_opt_out(self):
        baseline = self.baseline()
        for tun in ({}, {'tun': {'enable': False}}):
            with self.subTest(tun=tun), mock.patch.object(policy, '_ownership', return_value=123), \
                 mock.patch.object(policy, '_controller_get', return_value=tun):
                result = policy.inspect(self.config, baseline)
                self.assertFalse(result['gate_ok'])
                self.assertIn('tun_unverified', result['reasons'])
        cfg = dict(self.config, tun_required=False)
        with mock.patch.object(policy, '_ownership', return_value=123), \
             mock.patch.object(policy, '_controller_get', side_effect=lambda c, p: {
                 '/configs': {'mode': 'rule', 'tun': {'enable': False}, 'dns': {'enable': True}},
                 '/proxies': {'proxies': {'Guard': {'type': 'Selector', 'all': ['node-a'], 'now': 'node-a'},
                                         'node-a': {'type': 'Trojan'}}}}[p]), \
             mock.patch.object(policy, '_tls_canary', return_value=['node-a', 'Guard']), \
             mock.patch.object(policy, '_trace_probe', return_value='203.0.113.22'), \
             mock.patch.object(policy, '_doh_probe', return_value=['1.1.1.1']):
            self.assertTrue(policy.inspect(cfg, self.baseline())['gate_ok'])

    def test_explicit_tun_opt_out_does_not_turn_unknown_into_pass(self):
        cfg = dict(self.config, tun_required=False)
        with mock.patch.object(policy, '_ownership', return_value=123), \
             mock.patch.object(policy, '_controller_get', return_value={}):
            result = policy.inspect(cfg, self.baseline())
        self.assertFalse(result['gate_ok'])
        self.assertIn('tun_unverified', result['reasons'])

    def test_unverified_canary_result_never_opens_gate(self):
        with mock.patch.object(policy, '_ownership', return_value=123), \
             mock.patch.object(policy, '_controller_get', side_effect=lambda c, p: {
                 '/configs': {'mode': 'rule', 'tun': {'enable': True}, 'dns': {'enable': True}},
                 '/proxies': {'proxies': {'Guard': {'type': 'Selector', 'all': ['node-a'], 'now': 'node-a'},
                                         'node-a': {'type': 'Trojan'}}}}[p]), \
             mock.patch.object(policy, '_tls_canary', return_value=None), \
             mock.patch.object(policy, '_trace_probe', side_effect=AssertionError('must not probe')):
            result = policy.inspect(self.config, self.baseline())
        self.assertFalse(result['gate_ok'])
        self.assertIn('chain_mismatch', result['reasons'])

    def test_dns_response_rejects_wrong_question_or_id(self):
        query = policy._dns_query('abc.dns.ainetid.com')
        response = bytearray(self.dns_answer(query))
        policy._dns_response(query, bytes(response))
        response[0] ^= 1
        with self.assertRaises(ValueError):
            policy._dns_response(query, bytes(response))
        response[0] ^= 1
        response[15] ^= 1
        with self.assertRaises(ValueError):
            policy._dns_response(query, bytes(response))

    def test_dns_response_requires_positive_matching_answer_and_safe_compression(self):
        query = policy._dns_query('abc.dns.ainetid.com')
        policy._dns_response(query, self.dns_answer(query))
        owner = query[12:-4]
        policy._dns_response(query, self.dns_answer(query, owner=owner))
        malformed = (
            self.dns_answer(query, flags=0x8183),  # NXDOMAIN with an answer
            self.dns_answer(query, flags=0x8380),  # truncated
            self.dns_answer(query)[:len(query)],  # no RR despite declared answer
            self.dns_answer(query, owner=b'\xc0\xff'),  # pointer out of bounds
            self.dns_answer(query, owner=b'\xc0\x0c')[:-2],  # truncated RDATA
            self.dns_answer(query, owner=b'\xc0\x0c', rdata=b'\x01\x02'),
            self.dns_answer(query, owner=b'\x03bad\x00'),  # unrelated owner
            query[:2] + struct.pack('!HHHHH', 0x8180, 1, 0, 0, 0) + query[12:],
            query[:2] + struct.pack('!HHHHH', 0x8183, 1, 0, 0, 0) + query[12:],
        )
        for response in malformed:
            with self.subTest(response=response), self.assertRaises(ValueError):
                policy._dns_response(query, response)

    def test_dns_response_rejects_pointer_loop_and_malformed_second_rr(self):
        query = policy._dns_query('abc.dns.ainetid.com')
        answer_offset = len(query)
        loop = bytes((0xc0, answer_offset))
        with self.assertRaises(ValueError):
            policy._dns_response(query, self.dns_answer(query, owner=loop))
        valid = bytearray(self.dns_answer(query))
        valid[6:8] = struct.pack('!H', 2)
        with self.assertRaises(ValueError):
            policy._dns_response(query, bytes(valid) + b'\xc0\x0c\x00')

    def test_doh_requires_authoritative_record_and_fresh_probe(self):
        started = json.dumps({'hostname': 'fresh.dns.ainetid.com', 'id': 'only_this'}).encode()
        missing = json.dumps({'resolvers': []}).encode()
        def fake_curl(cfg, url, **kwargs):
            if url.endswith('/dns/start'):
                return started
            if url == cfg['doh_url']:
                packet = kwargs['packet']
                return self.dns_answer(packet)
            return missing
        with mock.patch.object(policy, '_curl', side_effect=fake_curl) as curl, \
             mock.patch.object(policy.time, 'sleep'):
            with self.assertRaises(ValueError):
                policy._doh_probe(self.config)
            self.assertEqual(curl.call_count, 6)

    def test_doh_nxdomain_never_polls_authoritative_resolvers(self):
        started = json.dumps({'hostname': 'fresh.dns.ainetid.com', 'id': 'only_this'}).encode()
        def fake_curl(cfg, url, **kwargs):
            if url.endswith('/dns/start'):
                return started
            if url == cfg['doh_url']:
                packet = kwargs['packet']
                return packet[:2] + struct.pack('!HHHHH', 0x8183, 1, 0, 0, 0) + packet[12:]
            self.fail('NXDOMAIN must stop before observing resolvers')
        with mock.patch.object(policy, '_curl', side_effect=fake_curl) as curl:
            with self.assertRaises(ValueError):
                policy._doh_probe(self.config)
        self.assertEqual(curl.call_count, 2)

    def test_inspect_resolver_subset_and_ip_strict(self):
        baseline = self.baseline()
        for dns in ([], ['9.9.9.9'], ['1.1.1.1', '9.9.9.9']):
            with self.subTest(dns=dns), mock.patch.object(policy, '_ownership', return_value=123), \
                 mock.patch.object(policy, '_controller_get', side_effect=lambda c, p: {
                     '/configs': {'mode': 'rule', 'tun': {'enable': True}, 'dns': {'enable': True}},
                     '/proxies': {'proxies': {'Guard': {'type': 'Selector', 'all': ['node-a'], 'now': 'node-a'},
                                             'node-a': {'type': 'Trojan'}}}}[p]), \
                 mock.patch.object(policy, '_tls_canary', return_value=['node-a', 'Guard']), \
                 mock.patch.object(policy, '_trace_probe', return_value='203.0.113.23'), \
                 mock.patch.object(policy, '_doh_probe', return_value=dns):
                result = policy.inspect(self.config, baseline)
                self.assertFalse(result['gate_ok'])
                self.assertIn('exit_ip_mismatch', result['reasons'])
                self.assertIn('dns_mismatch', result['reasons'])

    def test_invalid_paths_and_unhashable_resolvers_raise_value_error(self):
        for cfg in (dict(self.config, config_path=str(Path(self.temp.name) / 'missing.yaml')),
                    dict(self.config, expected_dns_ips=[{}]),
                    dict(self.config, expected_dns_ips=['1.1.1.1', {}])):
            with self.subTest(cfg=list(cfg)), self.assertRaises(ValueError):
                policy.validate(cfg)

    def test_controller_get_whitelist_and_redirect_disabled(self):
        with mock.patch('urllib.request.urlopen', side_effect=AssertionError('unexpected direct urlopen')):
            for path in ('/connections', '/rules', 'http://evil.test', '/configs/other', '//evil.test'):
                with self.assertRaises(ValueError):
                    policy._controller_get(self.config, path)
        self.assertFalse(policy._NoRedirect().redirect_request(None, None, None, None, None, None))

    def test_canary_requires_source_tuple_and_exact_inbound_chain(self):
        meta = {'sourceIP': '127.0.0.1', 'sourcePort': '51724', 'destinationPort': '443',
                'host': 'example.org', 'network': 'tcp', 'inboundIP': '127.0.0.1',
                'inboundPort': '18194', 'inboundName': 'fuse-in', 'specialProxy': 'Guard'}
        entry = {'metadata': meta, 'chains': ['node-a', 'Guard']}
        self.assertTrue(policy._matching_connection(self.config, {'connections': [entry]}, ('127.0.0.1', 51724)))
        for field in ('sourcePort', 'inboundName', 'inboundPort', 'specialProxy', 'destinationPort'):
            changed = copy.deepcopy(entry)
            changed['metadata'][field] = 'wrong'
            self.assertFalse(policy._matching_connection(self.config, {'connections': [changed]}, ('127.0.0.1', 51724)))
        self.assertFalse(policy._matching_connection(self.config, {'connections': [entry, entry]}, ('127.0.0.1', 51724)))
        changed = copy.deepcopy(entry)
        changed['chains'] = ['node-a']
        self.assertFalse(policy._matching_connection(self.config, {'connections': [changed]}, ('127.0.0.1', 51724)))


if __name__ == '__main__':
    unittest.main()
