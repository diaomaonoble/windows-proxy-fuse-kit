"""Fixture-only tests; no real controller or external network access."""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import unittest
from unittest.mock import patch

from netguard import health_network as n


class NetworkTests(unittest.TestCase):
    def test_no_commandline_never_assumes_private_app_directory(self):
        conf = 'external-controller: 127.0.0.1:31234\nmixed-port: 31235\nsecret: SENTINEL\n'
        with patch.dict(os.environ, {'APPDATA':'C:/fixture/Roaming'}), \
             patch.object(n, '_running_cores', return_value=[{'ProcessId':42,'CommandLine':None}]), patch.object(n, '_listener_ports', return_value=[31234,31235]), \
             patch.object(n.Path, 'is_file', return_value=True), \
             patch.object(n.Path, 'read_text', return_value=conf):
            with self.assertRaises(n.ApiError): n._discover(2)
        with patch.dict(os.environ, {'APPDATA':'C:/fixture/Roaming'}), \
             patch.object(n, '_running_cores', return_value=[{'ProcessId':42,'CommandLine':None}]), patch.object(n, '_listener_ports', return_value=[11111]), \
             patch.object(n.Path, 'is_file', return_value=True), \
             patch.object(n.Path, 'read_text', return_value=conf):
            with self.assertRaises(n.ApiError): n._discover(2)

    def test_offline_never_discovers_or_contacts_network(self):
        with patch.object(n, '_discover', side_effect=AssertionError('IO')):
            rows = n.collect_network(offline=True)
        self.assertEqual({x['id'] for x in rows}, set(n.CHECKS))
        self.assertTrue(all(x['status'] == 'unknown' for x in rows))
        json.dumps(rows)

    def test_controller_must_be_literal_loopback_http(self):
        for bad in ('https://127.0.0.1:9090', 'http://example.com:9090',
                    'http://user:pass@127.0.0.1:9090', 'http://127.0.0.1:9090/x',
                    'http://localhost:9090', 'http://127.0.0.1:9090/?token=x'):
            with self.subTest(bad=bad), patch.object(n, '_discover', side_effect=AssertionError('IO')):
                rows = n.collect_network(controller=bad)
                self.assertEqual(rows[0]['status'], 'unknown')
                self.assertNotIn(bad, json.dumps(rows))

    def test_redirect_is_not_followed_with_authorization(self):
        observed = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                observed.append(self.path)
                self.send_response(302)
                self.send_header('Location','http://example.org/credentials')
                self.end_headers()
            def log_message(self, *args): pass
        with HTTPServer(('127.0.0.1',0),Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            with self.assertRaises(n.ApiError) as cm:
                n._api({'controller':f'http://127.0.0.1:{server.server_port}',
                        'secret':'SENTINEL'}, '/configs', 1)
            server.shutdown()
            thread.join(timeout=2)
        self.assertEqual(cm.exception.kind,'redirect_blocked')
        self.assertEqual(observed,['/configs'])

    def test_override_controller_does_not_reuse_discovered_secret(self):
        secrets_used = []
        def api(ctx,path,timeout):
            secrets_used.append(ctx.get('secret'))
            return {'mode':'rule'} if path == '/configs' else {}
        with patch.object(n,'_discover',return_value={'controller':'http://127.0.0.1:4001',
                                                     'secret':'SENTINEL','mixed':None,'tun':False}), \
             patch.object(n,'_api',side_effect=api), \
             patch.object(n,'_dns',return_value={'status':'unknown'}), \
             patch.object(n,'_ipv6',return_value={'status':'unknown'}), \
             patch.object(n,'_udp',return_value={'status':'unknown'}):
            n.collect_network(timeout=10,controller='http://127.0.0.1:4002')
        self.assertTrue(secrets_used)
        self.assertEqual(secrets_used,['']*len(secrets_used))

    def test_global_nested_selector_direct_is_not_pass(self):
        groups = {'GLOBAL':{'type':'Selector','now':'Auto'},
                  'Auto':{'type':'Selector','now':'DIRECT'}}
        self.assertFalse(n._proxy_leaf_is_non_direct(groups))
        groups['Auto']['now'] = 'Node'
        groups['Node'] = {'type':'Vmess'}
        self.assertTrue(n._proxy_leaf_is_non_direct(groups))

    def test_rule_does_not_use_global_selection(self):
        with patch.object(n, '_discover', return_value={'controller':'http://127.0.0.1:1234', 'secret':'SENTINEL', 'mixed':4567, 'tun':False}), \
             patch.object(n, '_api', side_effect=lambda c,p,t: {'mode':'rule'} if p=='/configs' else {'proxies':{'GLOBAL':{'type':'Selector','now':'US'}}}), \
             patch.object(n, '_echo', return_value={'ip':'198.51.100.3','http_status':200}), \
             patch.object(n, '_tls', return_value={'verified':True}), \
             patch.object(n, '_dns', return_value={'status':'pass','rcode':3}), \
             patch.object(n, '_ipv6', return_value={'status':'unknown'}), \
             patch.object(n, '_udp', return_value={'status':'unknown'}):
            rows = n.collect_network(timeout=15)
        by = {x['id']:x for x in rows}
        self.assertEqual(by['core.routing']['status'], 'unknown')
        self.assertEqual(by['dns.fresh']['status'], 'pass')
        self.assertEqual(by['route.tun_sample']['status'], 'unknown')
        self.assertNotIn('SENTINEL', json.dumps(rows))
        self.assertEqual(by['egress.samples']['status'], 'pass')

    def test_dns_nxdomain_is_response_not_upstream_proof_and_500_failure(self):
        start={'hostname':'unit.dns.ainetid.com','id':'fixture'}
        with patch.object(n,'_authority_start',return_value=start), patch.object(n,'_authority_result',return_value={'resolvers':[]}):
            with patch.object(n,'_api',return_value={'Status':3,'Question':[{'name':'unit.dns.ainetid.com.','type':1}]}):
                self.assertEqual(n._dns({'controller':'http://127.0.0.1:9'},2)['status'],'unknown')
            with patch.object(n,'_api',side_effect=n.ApiError('http_error',500)):
                self.assertEqual(n._dns({'controller':'http://127.0.0.1:9'},2)['status'],'fail')

    def test_no_global_ipv6_route_is_not_applicable(self):
        with patch.object(n, '_local_command', return_value={'routes':[]}):
            x = n._ipv6(2)
        self.assertEqual(x['status'], 'not_applicable')
        self.assertIs(x['available_global_route'], False)
        self.assertTrue(x['applicability_reason'])

    def test_direct_chain_cannot_count_as_tun_routed_pass(self):
        conns={'connections':[{'metadata':{'sourcePort':'55200','sourceIP':'198.18.0.1','destinationPort':'443','destinationIP':'198.18.0.2','host':'claude.ai','network':'tcp','type':'Tun'},'chains':['DIRECT']}]}
        def sample(host,timeout,observer):
            return {'verified':True,'source_ip':'198.18.0.1','source_port':55200,'destination_ip':'198.18.0.2','connections':observer(55200)}
        with patch.object(n,'_native_tls',side_effect=sample),patch.object(n,'_api',return_value=conns):
            x=n._tun({'controller':'http://127.0.0.1:9'},2)
        self.assertEqual(x['status'],'fail')

    def test_stun_timeout_cannot_prove_fail_closed(self):
        with patch.object(n, '_resolve_stun', return_value='1.2.3.4'), \
             patch.object(n.socket, 'socket') as factory:
            factory.return_value.__enter__.return_value.recvfrom.side_effect = TimeoutError()
            x = n._udp(2)
        self.assertEqual(x['status'], 'unknown')

    def test_tun_sample_requires_matching_port_and_tun_type(self):
        conns={'connections':[{'metadata':{'sourcePort':'55200','sourceIP':'198.18.0.1','destinationPort':'443','destinationIP':'198.18.0.2','host':'claude.ai','network':'tcp','type':'Tun'},'chains':['Node']}]}
        def sample(port):
            return lambda host,timeout,observer:{'verified':True,'source_ip':'198.18.0.1','source_port':port,'destination_ip':'198.18.0.2','connections':observer(port)}
        with patch.object(n,'_native_tls',side_effect=sample(55200)),patch.object(n,'_api',return_value=conns):
            self.assertEqual(n._tun({},2)['status'],'pass')
        with patch.object(n,'_native_tls',side_effect=sample(55201)),patch.object(n,'_api',return_value=conns):
            self.assertEqual(n._tun({},2)['status'],'unknown')


if __name__ == '__main__':
    unittest.main()
