"""Offline preparation tests; all YAML fixtures and candidates stay under test-results."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare import prepare_mihomo

ROOT = Path(__file__).resolve().parents[1]


class PrepareTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / 'test-results')
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.data = self.work / 'data'
        self.data.mkdir()
        self.source = self.work / 'recipient.yaml'
        self.original = {
            'mixed-port': 17890,
            'allow-lan': False,
            'mode': 'rule',
            'proxies': [
                {'name': 'real-leaf', 'type': 'trojan', 'server': 'node.example',
                 'port': 443, 'password': 'NEVER_PRINT_LEAF_SECRET', 'sni': 'node.example'},
                {'name': 'other-leaf', 'type': 'ss', 'server': 'other.example',
                 'port': 443, 'cipher': 'aes-128-gcm', 'password': 'OTHER_SECRET'},
            ],
            'proxy-groups': [{'name': 'Existing', 'type': 'select', 'proxies': ['other-leaf', 'DIRECT']}],
            'listeners': [{'name': 'existing-http', 'type': 'http', 'listen': '127.0.0.1',
                           'port': 18001, 'proxy': 'Existing'}],
            'rules': ['DOMAIN-SUFFIX,example.net,Existing', 'MATCH,DIRECT'],
            'dns': {'enable': False, 'nameserver': ['1.1.1.1'],
                    'fallback': ['8.8.8.8'], 'nameserver-policy': {'+.untouched.example': ['9.9.9.9']}},
            'secret': 'NEVER_PRINT_CONTROLLER_SECRET',
        }
        self.source.write_text(yaml.safe_dump(self.original, allow_unicode=True), encoding='utf-8')

    def args(self, **changes):
        values = dict(source_yaml=self.source, output_yaml=self.data / 'candidate.yaml',
                      leaf_name='real-leaf', group_name='Dedicated', listener_name='dedicated-http',
                      listener_port=18194, doh_url='https://resolver.example/dns-query',
                      protected_domains=['example.org'])
        values.update(changes)
        return values

    def test_import_as_package_from_parent_without_flat_policy_module(self):
        import_script = (
            'from guard.prepare import prepare_mihomo; import sys; '
            'prepare_mihomo(sys.argv[1],sys.argv[2],"real-leaf","Dedicated",'
            '"dedicated-http",18194,"https://resolver.example/dns-query",["example.org"])'
        )
        proc = subprocess.run([sys.executable, '-c', import_script, str(self.source),
                               str(self.data / 'package.yaml')], cwd=ROOT.parent,
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((self.data / 'package.yaml').exists())

    def test_two_independent_parameter_sets_and_preserved_existing_routing(self):
        variants = [
            ('first.yaml', 'ClaudeGuard', 'claude-in', 18194,
             'https://one.example/dns-query', ['example.org', 'login.example.net']),
            ('second.yaml', 'OtherGuard', 'other-in', 28195,
             'https://two.example/dns-query', ['another.example']),
        ]
        original_bytes = self.source.read_bytes()
        for filename, group, listener, port, doh, domains in variants:
            with self.subTest(filename=filename):
                out = self.data / filename
                result = prepare_mihomo(**self.args(output_yaml=out, group_name=group,
                    listener_name=listener, listener_port=port, doh_url=doh,
                    protected_domains=domains))
                doc = yaml.safe_load(out.read_text(encoding='utf-8'))
                self.assertEqual(original_bytes, self.source.read_bytes())
                self.assertEqual(doc['proxies'], self.original['proxies'])
                self.assertEqual(doc['proxy-groups'][:-1], self.original['proxy-groups'])
                self.assertEqual(doc['proxy-groups'][-1],
                                 {'name': group, 'type': 'select', 'proxies': ['real-leaf']})
                self.assertEqual(doc['listeners'][:-1], self.original['listeners'])
                self.assertEqual(doc['listeners'][-1], {'name': listener, 'type': 'http',
                                 'listen': '127.0.0.1', 'port': port, 'proxy': group})
                self.assertEqual(doc['rules'], self.original['rules'])
                self.assertEqual(doc['dns']['fallback'], self.original['dns']['fallback'])
                self.assertEqual(doc['dns']['nameserver'], self.original['dns']['nameserver'])
                self.assertTrue(doc['dns']['enable'])
                for domain in domains:
                    self.assertEqual(doc['dns']['nameserver-policy'][f'+.{domain}'], [f'{doh}#{group}'])
                self.assertEqual(doc['dns']['nameserver-policy']['+.untouched.example'], ['9.9.9.9'])
                self.assertEqual(doc['secret'], self.original['secret'])
                self.assertEqual(result['sha256'], hashlib.sha256(out.read_bytes()).hexdigest())
                self.assertNotIn(str(self.work), str(result))
                self.assertNotIn('SECRET', str(result))

    def test_sensitive_values_only_inside_output_not_return(self):
        result = prepare_mihomo(**self.args())
        rendered = json.dumps(result)
        self.assertEqual(set(result), {'output_path', 'sha256'})
        self.assertEqual(result['output_path'], '<redacted>')
        self.assertNotIn('NEVER_PRINT', rendered)
        self.assertIn('NEVER_PRINT_LEAF_SECRET', (self.data / 'candidate.yaml').read_text(encoding='utf-8'))

    def test_rejects_existing_output_and_same_input_even_if_path_alias(self):
        out = self.data / 'candidate.yaml'
        out.write_text('SENTINEL', encoding='utf-8')
        with self.assertRaises((FileExistsError, ValueError)):
            prepare_mihomo(**self.args())
        self.assertEqual(out.read_text(encoding='utf-8'), 'SENTINEL')
        source_before = self.source.read_bytes()
        with self.assertRaises(ValueError):
            prepare_mihomo(**self.args(output_yaml=self.source.parent / 'data' / '..' / self.source.name))
        self.assertEqual(self.source.read_bytes(), source_before)

    def test_rejects_name_and_port_conflicts(self):
        changes = [
            {'group_name': 'Existing'}, {'group_name': 'real-leaf'},
            {'listener_name': 'existing-http'}, {'listener_name': 'Dedicated'},
            {'listener_port': 18001}, {'listener_port': 17890},
            {'group_name': 'same', 'listener_name': 'same'},
        ]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                prepare_mihomo(**self.args(**change))
        self.assertFalse((self.data / 'candidate.yaml').exists())

    def test_rejects_missing_or_non_leaf_proxy_and_policy_collision(self):
        for change in ({'leaf_name': 'Existing'}, {'leaf_name': 'DIRECT'},
                       {'leaf_name': 'missing'}, {'protected_domains': ['untouched.example']}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                prepare_mihomo(**self.args(**change))
        self.assertFalse((self.data / 'candidate.yaml').exists())

    def test_rejects_case_insensitive_dns_policy_and_controller_port_conflict(self):
        self.original['dns']['nameserver-policy'] = {'+.EXAMPLE.ORG': ['9.9.9.9']}
        self.source.write_text(yaml.safe_dump(self.original), encoding='utf-8')
        with self.assertRaises(ValueError):
            prepare_mihomo(**self.args())
        self.original['dns']['nameserver-policy'] = {}
        self.original['external-controller'] = '127.0.0.1:18194'
        self.source.write_text(yaml.safe_dump(self.original), encoding='utf-8')
        with self.assertRaises(ValueError):
            prepare_mihomo(**self.args())
        self.assertFalse((self.data / 'candidate.yaml').exists())

    def test_rejects_malformed_yaml_duplicate_keys_and_invalid_parameters(self):
        cases = [
            'proxies: [\n',
            'proxies: []\nproxies: []\n',
            'proxies: oops\n',
        ]
        for text in cases:
            self.source.write_text(text, encoding='utf-8')
            with self.subTest(text=text), self.assertRaises(ValueError):
                prepare_mihomo(**self.args())
        self.assertFalse((self.data / 'candidate.yaml').exists())
        self.source.write_text(yaml.safe_dump(self.original), encoding='utf-8')
        for change in ({'listener_port': 0}, {'listener_port': 65536},
                       {'doh_url': 'http://resolver.example/query'},
                       {'protected_domains': []}, {'protected_domains': ['bad/domain']}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                prepare_mihomo(**self.args(**change))
        self.assertFalse((self.data / 'candidate.yaml').exists())

    def test_complete_candidate_passes_offline_policy_validate(self):
        import policy
        out = self.data / 'candidate.yaml'
        prepare_mihomo(**self.args())
        config = {
            'config_path': str(out), 'controller_url': 'http://127.0.0.1:9090',
            'listener': {'name': 'dedicated-http', 'type': 'http',
                         'listen': '127.0.0.1', 'port': 18194, 'proxy': 'Dedicated'},
            'group': 'Dedicated', 'leaf': 'real-leaf',
            'protected_domains': ['example.org'],
            'doh_url': 'https://resolver.example/dns-query',
            'expected_ip': '', 'expected_dns_ips': [], 'relay_port': 18195,
            'check_interval': 5, 'lease_seconds': 15,
            'canary_host': 'example.org', 'trace_url': 'https://example.org/trace',
        }
        validated = policy.validate(config)
        self.assertEqual(validated['group'], 'Dedicated')
        self.assertNotIn('NEVER_PRINT', str(validated))

    def test_candidate_file_is_private_on_this_platform(self):
        prepare_mihomo(**self.args())
        candidate = self.data / 'candidate.yaml'
        if os.name != 'nt':
            self.assertEqual(candidate.stat().st_mode & 0o777, 0o600)
            return
        # Inspect the real security descriptor, not Python's Windows st_mode.
        import ctypes
        from ctypes import wintypes
        advapi = ctypes.WinDLL('advapi32', use_last_error=True)
        advapi.GetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPVOID,
                                            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        advapi.GetFileSecurityW.restype = wintypes.BOOL
        advapi.GetSecurityDescriptorControl.argtypes = [wintypes.LPVOID,
            ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD)]
        advapi.GetSecurityDescriptorControl.restype = wintypes.BOOL
        needed = wintypes.DWORD()
        advapi.GetFileSecurityW(str(candidate), 4, None, 0, ctypes.byref(needed))
        descriptor = ctypes.create_string_buffer(needed.value)
        self.assertTrue(advapi.GetFileSecurityW(str(candidate), 4, descriptor,
                                                needed.value, ctypes.byref(needed)))
        control, revision = wintypes.WORD(), wintypes.DWORD()
        self.assertTrue(advapi.GetSecurityDescriptorControl(descriptor,
            ctypes.byref(control), ctypes.byref(revision)))
        self.assertTrue(control.value & 0x1000, 'DACL must be protected from broad inheritance')
        advapi.GetSecurityDescriptorDacl.argtypes = [wintypes.LPVOID,
            ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL)]
        advapi.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        present, dacl, defaulted = wintypes.BOOL(), ctypes.c_void_p(), wintypes.BOOL()
        self.assertTrue(advapi.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present),
                                            ctypes.byref(dacl), ctypes.byref(defaulted)))
        self.assertTrue(present.value and dacl.value, 'NULL DACL grants everyone access')
        # ACL layout: revision, sbz1, size, ACE count, sbz2. Only SYSTEM + owner.
        ace_count = int.from_bytes(ctypes.string_at(dacl.value + 4, 2), 'little')
        self.assertEqual(ace_count, 2)

    def test_keyboard_interrupt_during_write_leaves_no_candidate_or_stage(self):
        before = self.source.read_bytes()
        with mock.patch('prepare.os.fsync', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                prepare_mihomo(**self.args())
        self.assertEqual(list(self.data.iterdir()), [])
        self.assertEqual(self.source.read_bytes(), before)

    def test_race_to_create_candidate_does_not_replace_it_or_leave_stage(self):
        original_link = os.link
        candidate = self.data / 'candidate.yaml'
        def competitor(source, destination):
            candidate.write_text('SENTINEL', encoding='utf-8')
            return original_link(source, destination)
        with mock.patch('prepare.os.link', side_effect=competitor):
            with self.assertRaises(FileExistsError):
                prepare_mihomo(**self.args())
        self.assertEqual(candidate.read_text(encoding='utf-8'), 'SENTINEL')
        self.assertEqual(list(self.data.iterdir()), [candidate])

    def test_dns_shadow_and_unverifiable_selector_fail_before_candidate(self):
        for index, key in enumerate(('sub.example.org', '+.sub.example.org', '.sub.example.org',
                                     'geosite:example', 5)):
            with self.subTest(key=key):
                self.original['dns']['nameserver-policy'][key] = ['9.9.9.9']
                self.source.write_text(yaml.safe_dump(self.original), encoding='utf-8')
                candidate = self.data / f'shadow-{index}.yaml'
                try:
                    with self.assertRaises(ValueError):
                        prepare_mihomo(**self.args(output_yaml=candidate))
                    self.assertFalse(candidate.exists())
                finally:
                    candidate.unlink(missing_ok=True)
                    del self.original['dns']['nameserver-policy'][key]

    def test_rejects_guard_invalid_names_domains_and_leaf_shape(self):
        changes = ({'group_name': ' Dedicated'}, {'listener_name': 'dedicated-http '},
                   {'group_name': 'real-leaf'}, {'protected_domains': ['EXAMPLE.ORG']},
                   {'protected_domains': ['-bad.example.org']})
        for index, change in enumerate(changes):
            candidate = self.data / f'name-{index}.yaml'
            with self.subTest(change=change):
                try:
                    with self.assertRaises(ValueError):
                        prepare_mihomo(**self.args(output_yaml=candidate, **change))
                    self.assertFalse(candidate.exists())
                finally:
                    candidate.unlink(missing_ok=True)
        for index, leaf_change in enumerate(({'type': 'unknown'}, {'type': 'Trojan'}, {'server': '  '},
                                             {'port': True}, {'port': 0}, {'port': 65536})):
            candidate = self.data / f'leaf-{index}.yaml'
            with self.subTest(leaf_change=leaf_change):
                self.original['proxies'][0].update(leaf_change)
                self.source.write_text(yaml.safe_dump(self.original), encoding='utf-8')
                try:
                    with self.assertRaises(ValueError):
                        prepare_mihomo(**self.args(output_yaml=candidate))
                    self.assertFalse(candidate.exists())
                finally:
                    candidate.unlink(missing_ok=True)
                    self.original['proxies'][0] = {'name': 'real-leaf', 'type': 'trojan',
                        'server': 'node.example', 'port': 443,
                        'password': 'NEVER_PRINT_LEAF_SECRET', 'sni': 'node.example'}
        self.assertEqual(list(self.data.iterdir()), [])

    def test_rejects_invalid_existing_inbound_and_controller_ports(self):
        for index, (key, value) in enumerate((('mixed-port', True), ('mixed-port', 65536),
                                              ('external-controller', '127.0.0.1:0'),
                                              ('external-controller-tls', '127.0.0.1:65536'))):
            candidate = self.data / f'port-{index}.yaml'
            with self.subTest(key=key, value=value):
                self.original[key] = value
                self.source.write_text(yaml.safe_dump(self.original), encoding='utf-8')
                try:
                    with self.assertRaises(ValueError):
                        prepare_mihomo(**self.args(output_yaml=candidate))
                    self.assertFalse(candidate.exists())
                finally:
                    candidate.unlink(missing_ok=True)
                    if key == 'mixed-port':
                        self.original[key] = 17890
                    else:
                        del self.original[key]
        self.assertEqual(list(self.data.iterdir()), [])

    def test_rejects_doh_endpoints_guard_would_reject(self):
        for index, endpoint in enumerate(('https://resolver.example./dns-query',
                                          'https://resolver.example\\evil/dns-query')):
            candidate = self.data / f'doh-{index}.yaml'
            with self.subTest(index=index):
                try:
                    with self.assertRaises(ValueError):
                        prepare_mihomo(**self.args(output_yaml=candidate, doh_url=endpoint))
                    self.assertFalse(candidate.exists())
                finally:
                    candidate.unlink(missing_ok=True)

    def test_cli_requires_explicit_prepare_flag(self):
        command = [sys.executable, str(ROOT / 'prepare.py'), '--source-yaml', str(self.source),
                   '--output-yaml', str(self.data / 'candidate.yaml'), '--leaf-name', 'real-leaf',
                   '--group-name', 'Dedicated', '--listener-name', 'dedicated-http',
                   '--listener-port', '18194', '--doh-url', 'https://resolver.example/dns-query',
                   '--protected-domain', 'example.org']
        refusal = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(refusal.returncode, 0)
        self.assertFalse((self.data / 'candidate.yaml').exists())
        result = subprocess.run(command + ['--prepare'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['output_path'], '<redacted>')
        self.assertTrue((self.data / 'candidate.yaml').exists())
        self.assertNotIn('SECRET', result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
