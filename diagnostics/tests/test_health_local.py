"""Local metadata and fake-CDP fixtures; these are NOT live-browser acceptance tests."""
import json
import unittest
from unittest.mock import patch
from netguard import health_local as h


def by_id(items):
    return {item['id']: item for item in items}


class LocalHealth(unittest.TestCase):
    def test_offline_only_local_metadata_and_json_contract(self):
        with patch.object(h, '_inventory', return_value=[]), patch.object(h, '_browser') as browser:
            result = h.collect_local(timeout=1, offline=True)
        browser.assert_not_called()
        ids = by_id(result)
        self.assertEqual(ids['browser.transport']['status'], 'unknown')
        self.assertEqual(ids['client.inventory']['status'], 'not_applicable')
        self.assertEqual(ids['client.signature']['status'], 'not_applicable')
        self.assertTrue({'local.timezone', 'client.preferences', 'client.local_data', 'local.protocol'} <= ids.keys())
        for item in result:
            self.assertEqual(set(item), {'id', 'title', 'category', 'status', 'value', 'evidence', 'reason_code', 'summary', 'next_action'})
            self.assertIn(item['status'], {'pass', 'warn', 'fail', 'unknown', 'not_applicable', 'info'})
        json.dumps(result, allow_nan=False)

    def test_valid_signed_package_is_not_latest_or_all_users(self):
        fixture = [{'name': 'Anthropic.Claude', 'version': '1.2.3', 'publisher_ok': True,
                    'exe_present': True, 'signature_status': 'Valid', 'signer_ok': True}]
        with patch.object(h, '_inventory', return_value=fixture):
            items = by_id(h.collect_local(timeout=1, offline=True))
        self.assertEqual(items['client.inventory']['status'], 'pass')
        self.assertEqual(items['client.signature']['status'], 'pass')
        self.assertEqual(items['client.inventory']['value']['version'], '1.2.3')
        self.assertNotIn('最新', json.dumps(items, ensure_ascii=False))
        self.assertNotIn('所有用户', json.dumps(items, ensure_ascii=False))


    def test_invalid_signature_not_green(self):
        fixture = [{'name': 'Anthropic.Claude', 'version': '1.2.3', 'publisher_ok': True,
                    'exe_present': True, 'signature_status': 'NotSigned', 'signer_ok': False}]
        with patch.object(h, '_inventory', return_value=fixture):
            items = by_id(h.collect_local(timeout=1, offline=True))
        self.assertEqual(items['client.signature']['status'], 'fail')

    def test_browser_timezone_same_offset_is_info_not_failure(self):
        echo = {'id': 'browser.transport', 'title': 'public echo', 'category': 'browser',
                'status': 'pass', 'value': {'ip': '198.51.100.2', 'loc': 'SG',
                'timezone': 'Asia/Singapore', 'utc_offset_minutes': 480},
                'evidence': {}, 'reason_code': 'PUBLIC_ECHO', 'summary': '', 'next_action': ''}
        with patch.object(h, '_inventory', return_value=[]), patch.object(h, '_browser', return_value=echo):
            items = by_id(h.collect_local(timeout=2,cdp_origin='http://127.0.0.1:19999'))
        self.assertEqual(items['browser.timezone']['status'], 'info')
        self.assertEqual(items['browser.timezone']['value']['same_offset'], True)

    def test_package_absence_is_not_a_breakage(self):
        with patch.object(h, '_inventory', return_value=[]):
            items = by_id(h.collect_local(timeout=1, offline=True))
        self.assertNotEqual(items['client.inventory']['status'], 'fail')
        self.assertNotEqual(items['client.signature']['status'], 'fail')

    def test_cdp_discovery_rejects_other_browser_on_edge_port(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *_): pass
            def read(self, _):
                return b'{"Browser":"Chrome/153.0.0.0","webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/test"}'
        class Opener:
            def open(self, *_args, **_kwargs): return Response()
        with patch.object(h, 'build_opener', return_value=Opener()), patch('websocket.create_connection') as connect:
            with self.assertRaises(ValueError):
                h._connect_browser(h.time.monotonic() + 2, 'http://127.0.0.1:9222')
            connect.assert_not_called()

    def test_browser_ownership_collision_never_navigates_or_closes(self):
        class Conn:
            def __init__(self):
                self.commands = []
            def send(self, text):
                self.commands.append(json.loads(text))
            def recv(self):
                cmd = self.commands[-1]
                method = cmd['method']
                if method == 'Target.getTargets':
                    n = sum(c['method'] == method for c in self.commands)
                    targets = [{'targetId': 'prior', 'type': 'page', 'url': 'https://private.invalid', 'title': 'private'}] if n == 1 else [{'targetId': 'prior', 'type': 'page', 'url': 'about:blank', 'title': ''}]
                    return json.dumps({'id': cmd['id'], 'result': {'targetInfos': targets}})
                if method == 'Target.createTarget':
                    return json.dumps({'id': cmd['id'], 'result': {'targetId': 'prior'}})
                raise AssertionError('unsafe command: ' + method)
            def settimeout(self, seconds):
                pass
            def close(self):
                pass
        conn = Conn()
        with patch.object(h, '_connect_browser', return_value=conn):
            result = h._browser(h.time.monotonic() + 2)
        self.assertEqual(result['status'], 'unknown')
        self.assertEqual([x['method'] for x in conn.commands],
                         ['Target.getTargets', 'Target.createTarget'])

    def test_browser_reserves_budget_to_close_owned_page_on_evaluation_timeout(self):
        class Conn:
            def __init__(self):
                self.commands = []
                self.timeout = 0
            def send(self, text):
                self.commands.append(json.loads(text))
            def settimeout(self, seconds):
                self.timeout = seconds
            def recv(self):
                cmd = self.commands[-1]
                method = cmd['method']
                if method == 'Runtime.evaluate':
                    h.time.sleep(self.timeout)
                    raise TimeoutError()
                if method == 'Target.getTargets':
                    n = sum(c['method'] == method for c in self.commands)
                    targets = [] if n == 1 else [{'targetId': 'own', 'type': 'page', 'url': 'about:blank', 'title': ''}]
                    if any(c['method'] == 'Target.closeTarget' for c in self.commands):
                        targets = []
                    result = {'targetInfos': targets}
                elif method == 'Target.createTarget':
                    result = {'targetId': 'own'}
                elif method == 'Target.attachToTarget':
                    result = {'sessionId': 's1'}
                else:
                    result = {'success': True}
                return json.dumps({'id': cmd['id'], 'result': result})
            def close(self):
                pass
        conn = Conn()
        with patch.object(h, '_connect_browser', return_value=conn):
            h._browser(h.time.monotonic() + .6)
        self.assertEqual([c['method'] for c in conn.commands].count('Target.closeTarget'), 1)

    def test_browser_only_own_echo_and_async_close(self):
        class Conn:
            def __init__(self):
                self.commands = []
            def send(self, text):
                self.commands.append(json.loads(text))
            def recv(self):
                cmd = self.commands[-1]
                method = cmd['method']
                if method == 'Target.getTargets':
                    n = sum(c['method'] == method for c in self.commands)
                    infos = ([{'targetId': 'existing', 'type': 'page', 'url': 'https://private.invalid', 'title': 'private'}]
                             if n == 1 else [{'targetId': 'existing', 'type': 'page', 'url': 'https://private.invalid', 'title': 'private'},
                                              {'targetId': 'own', 'type': 'page',
                                               'url': 'about:blank' if n == 2 else h.TRACE_URL,
                                               'title': ''}])
                    if n > 5: infos = [{'targetId': 'existing', 'type': 'page', 'url': 'https://private.invalid', 'title': 'private'}]
                    result = {'targetInfos': infos}
                elif method == 'Target.createTarget':
                    self.assert_target_create(cmd)
                    result = {'targetId': 'own'}
                elif method == 'Target.attachToTarget':
                    result = {'sessionId': 's1'}
                elif method == 'Page.navigate':
                    assert cmd.get('sessionId') == 's1'
                    assert cmd['params']['url'] == h.TRACE_URL
                    result = {'frameId': 'f1'}
                elif method == 'Runtime.evaluate':
                    assert cmd.get('sessionId') == 's1'
                    result = {'result': {'value': {'url': h.TRACE_URL, 'ip': '198.51.100.2',
                                                    'loc': 'SG', 'timezone': 'Asia/Singapore'}}}
                elif method == 'Target.closeTarget':
                    result = {'success': True}
                else:
                    raise AssertionError(method)
                return json.dumps({'id': cmd['id'], 'result': result})
            def assert_target_create(self, cmd):
                assert cmd['params'] == {'url': 'about:blank', 'background': True}
            def settimeout(self, seconds):
                pass
            def close(self):
                pass
        conn = Conn()
        with patch.object(h, '_connect_browser', return_value=conn):
            result = h._browser(h.time.monotonic() + 3)
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(result['value']['ip'], '198.51.100.2')
        self.assertEqual([x['method'] for x in conn.commands].count('Target.closeTarget'), 1)
        self.assertGreaterEqual([x['method'] for x in conn.commands].count('Target.getTargets'), 6)
        self.assertNotIn('private.invalid', json.dumps(result))


if __name__ == '__main__':
    unittest.main()
