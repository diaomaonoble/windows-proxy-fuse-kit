"""Parent-discovered reliability regressions; all I/O here is explicitly fixture-only."""
import time
import unittest
from unittest.mock import patch
from websocket import WebSocketTimeoutException
from netguard import health_network as n, health_local as h

class Reliability(unittest.TestCase):
    def test_connect_eof_stops_after_first_empty_read(self):
        class Socket:
            def __enter__(self): return self
            def __exit__(self,*a): pass
            def settimeout(self,*a): pass
            def sendall(self,*a): pass
            reads=0
            def recv(self,*a):
                self.reads+=1
                if self.reads>1:raise RuntimeError('fixture caught repeated EOF')
                return b''
        sock=Socket()
        with patch.object(n.socket,'create_connection',return_value=sock):
            try:r=n._tls('claude.ai',9999,.1)
            except RuntimeError:r={'reason':'looped_after_eof'}
        self.assertEqual(r.get('reason'),'connect_eof')
        self.assertEqual(sock.reads,1)

    def test_fresh_dns_needs_authority_observation_not_reserved_nxdomain(self):
        with patch.object(n,'_authority_start',return_value={'hostname':'unit.dns.ainetid.com','id':'fixture'},create=True), \
             patch.object(n,'_authority_result',return_value={'resolvers':[]},create=True), \
             patch.object(n,'_api',return_value={'Status':3,'Answer':[]}):
            result=n._dns({'controller':'http://127.0.0.1:9'},2)
        self.assertEqual(result['status'],'unknown')

    def test_positive_dns_without_authority_receipt_not_green(self):
        with patch.object(n,'_authority_start',return_value={'hostname':'unit.dns.ainetid.com','id':'fixture'},create=True), \
             patch.object(n,'_authority_result',return_value={'resolvers':[]},create=True), \
             patch.object(n,'_api',return_value={'Status':0,'Question':[{'name':'unit.dns.ainetid.com.','type':1}],'Answer':[{'type':1,'data':'1.1.1.1'}]}):
            result=n._dns({'controller':'http://127.0.0.1:9'},2)
        self.assertEqual(result['status'],'unknown')

    def test_full_fresh_dns_evidence_can_pass(self):
        with patch.object(n,'_authority_start',return_value={'hostname':'unit.dns.ainetid.com','id':'fixture'},create=True), \
             patch.object(n,'_authority_result',return_value={'resolvers':[{'ip':'1.1.1.1'}]},create=True), \
             patch.object(n,'_api',return_value={'Status':0,'Question':[{'name':'unit.dns.ainetid.com.','type':1}],'Answer':[{'type':1,'data':'1.1.1.1'}]}):
            result=n._dns({'controller':'http://127.0.0.1:9'},2)
        self.assertEqual(result['status'],'pass')
        self.assertTrue(result.get('authority_observed'))

    def test_websocket_timeout_after_navigation_closes_own_page(self):
        class Conn:
            def close(self):pass
        state={'created':False,'navigated':False,'closed':False};calls=[]
        def cdp(conn,method,deadline,**params):
            calls.append(method)
            if method=='Target.getTargets':
                infos=[]
                if state['created'] and not state['closed']:
                    infos=[{'targetId':'own','type':'page','url':h.TRACE_URL if state['navigated'] else 'about:blank','title':'public trace' if state['navigated'] else ''}]
                return {'targetInfos':infos}
            if method=='Target.createTarget':state['created']=True;return {'targetId':'own'}
            if method=='Target.attachToTarget':return {'sessionId':'s1'}
            if method=='Page.navigate':state['navigated']=True;return {'frameId':'f1'}
            if method=='Runtime.evaluate':raise WebSocketTimeoutException('fixture transport timeout')
            if method=='Target.closeTarget':state['closed']=True;return {'success':True}
            raise AssertionError(method)
        with patch.object(h,'_connect_browser',return_value=Conn()),patch.object(h,'_cdp',side_effect=cdp):
            try:r=h._browser(time.monotonic()+3)
            except WebSocketTimeoutException:r={'status':'threw_transport_error'}
        self.assertEqual(r['status'],'unknown')
        self.assertTrue(state['closed'])
        self.assertTrue(r['evidence']['resource_cleanup']['closed_readback'])

    def test_blank_title_may_be_about_blank_not_only_empty(self):
        class Conn:
            def close(self):pass
        state={'created':False,'closed':False};calls=[]
        def cdp(conn,method,deadline,**params):
            calls.append(method)
            if method=='Target.getTargets':return {'targetInfos':[] if not state['created'] or state['closed'] else [{'targetId':'own','type':'page','url':'about:blank','title':'about:blank'}]}
            if method=='Target.createTarget':state['created']=True;return {'targetId':'own'}
            if method=='Target.attachToTarget':raise WebSocketTimeoutException('fixture attach failure')
            if method=='Target.closeTarget':state['closed']=True;return {'success':True}
            raise AssertionError(method)
        with patch.object(h,'_connect_browser',return_value=Conn()),patch.object(h,'_cdp',side_effect=cdp):
            try:r=h._browser(time.monotonic()+3)
            except WebSocketTimeoutException:r={'status':'threw'}
        self.assertIn('Target.attachToTarget',calls)
        self.assertTrue(state['closed'])

class ReviewAdditional(unittest.TestCase):
    def test_local_evidence_has_measurement_time(self):
        with patch.object(h,'_inventory',return_value=[]):
            rows=h.collect_local(timeout=1,offline=True)
        self.assertTrue(all(isinstance(x['evidence'].get('measured_at'),str) for x in rows))

    def test_local_metadata_survives_browser_library_failure(self):
        package={'name':'Claude','version':'1.2.3','publisher_ok':True,'exe_present':True,'signature_status':'Valid','signer_ok':True}
        with patch.object(h,'_inventory',return_value=[package]),patch.object(h,'_browser',side_effect=WebSocketTimeoutException('fixture')):
            try:rows=h.collect_local(timeout=3)
            except WebSocketTimeoutException:rows=[]
        self.assertTrue(any(x['id']=='client.signature' and x['status']=='pass' for x in rows))

    def test_tun_same_port_other_destination_is_not_ours(self):
        sample={'verified':True,'source_ip':'198.18.0.1','source_port':55000,'destination_ip':'198.18.0.20'}
        conns={'connections':[{'metadata':{'sourcePort':'55000','sourceIP':'198.18.0.1','destinationPort':'443','destinationIP':'198.18.0.99','host':'other.test','network':'tcp','type':'Tun'},'chains':['Node']}]}
        with patch.object(n,'_native_tls',side_effect=lambda host, timeout, observer:dict(sample,connections=observer(sample['source_port']))),patch.object(n,'_api',return_value=conns):
            self.assertEqual(n._tun({},2)['status'],'unknown')

    def test_tun_matching_host_never_overrides_destination_ip(self):
        # Fixture-only counterexamples: an SNI label cannot identify a TCP peer.
        for observed,peer,host in [('198.18.0.99','198.18.0.20','claude.ai'),
                                   (None,'198.18.0.20','claude.ai'),
                                   ('198.18.0.20',None,'claude.ai'),
                                   (None,None,'')]:
            with self.subTest(observed=observed,peer=peer,host=host):
                sample={'verified':True,'source_ip':'198.18.0.1','source_port':55000,'destination_ip':peer}
                c={'metadata':{'sourcePort':'55000','sourceIP':'198.18.0.1','destinationPort':'443','destinationIP':observed,'host':host,'network':'tcp','type':'Tun'},'chains':['Node']}
                with patch.object(n,'_native_tls',side_effect=lambda h,t,observer:dict(sample,connections=observer(sample['source_port']))),patch.object(n,'_api',return_value={'connections':[c]}):
                    result=n._tun({},2)
                self.assertEqual(result['status'],'unknown')
                self.assertFalse(result['matched'])

    def test_tun_requires_unique_full_tuple(self):
        sample={'verified':True,'source_ip':'198.18.0.1','source_port':55000,'destination_ip':'198.18.0.20'}
        c={'metadata':{'sourcePort':'55000','sourceIP':'198.18.0.1','destinationPort':'443','destinationIP':'198.18.0.20','host':'claude.ai','network':'tcp','type':'Tun'},'chains':['Node']}
        with patch.object(n,'_native_tls',side_effect=lambda host, timeout, observer:dict(sample,connections=observer(sample['source_port']))),patch.object(n,'_api',return_value={'connections':[c,c]}):
            self.assertEqual(n._tun({},2)['status'],'unknown')
        with patch.object(n,'_native_tls',side_effect=lambda host, timeout, observer:dict(sample,connections=observer(sample['source_port']))),patch.object(n,'_api',return_value={'connections':[c]}):
            self.assertEqual(n._tun({},2)['status'],'pass')

    def test_authority_schema_accepts_valid_public_challenge(self):
        with patch.object(n,'_authority_request',return_value={'hostname':'unit.dns.ainetid.com','id':'fixture'}):
            result=n._authority_start(1)
        self.assertEqual(result['hostname'],'unit.dns.ainetid.com')

    def test_connect_request_and_response_use_real_crlf(self):
        class Sock:
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def settimeout(self,*a):pass
            def sendall(self,data):self.sent=data
            def recv(self,*a):
                if getattr(self,'read',False):return b''
                self.read=True;return b'HTTP/1.1 200 OK\r\n\r\n'
            def version(self):return 'TLSv1.3'
        sock=Sock()
        class Context:
            def wrap_socket(self,*a,**k):return sock
        with patch.object(n.socket,'create_connection',return_value=sock),patch.object(n.ssl,'create_default_context',return_value=Context()):
            result=n._tls('claude.ai',9999,1)
        self.assertTrue(result['verified'])
        self.assertTrue(sock.sent.endswith(b'\r\n\r\n'))

    def test_dns_go_question_field_names_are_supported(self):
        with patch.object(n,'_authority_start',return_value={'hostname':'unit.dns.ainetid.com','id':'fixture'}),patch.object(n,'_authority_result',return_value={'resolvers':[{'ip':'1.1.1.1'}]}),patch.object(n,'_api',return_value={'Status':0,'Question':[{'Name':'unit.dns.ainetid.com.','Qtype':1,'Qclass':1}],'Answer':[{'type':1,'data':'1.1.1.1'}]}):
            self.assertEqual(n._dns({},2)['status'],'pass')

    def test_cdp_short_receive_timeout_keeps_waiting_same_rpc(self):
        class Conn:
            reads=0
            sends=0
            def send(self,text):self.sends+=1
            def settimeout(self,*a):pass
            def recv(self):
                self.reads+=1
                if self.reads==1:raise WebSocketTimeoutException('fixture short timeout')
                return '{"id":1,"result":{"ok":true}}'
        conn=Conn()
        try:result=h._cdp(conn,'Target.getTargets',time.monotonic()+1)
        except WebSocketTimeoutException:result={'ok':False}
        self.assertTrue(result['ok'])
        self.assertEqual(conn.sends,1)

    def test_native_discovery_does_not_require_powershell_startup(self):
        from types import SimpleNamespace
        fn=getattr(n,'_running_cores',None)
        self.assertTrue(callable(fn),'native read-only discovery helper missing')
        proc=SimpleNamespace(info={'pid':42,'name':'mihomo.exe'},cmdline=lambda:['mihomo.exe','-d','C:/fixture/mihomo-party/work'])
        with patch('psutil.process_iter',return_value=[proc]),patch.object(n,'_local_command',side_effect=AssertionError('PowerShell must not run')):
            self.assertEqual(fn(1)[0]['ProcessId'],42)

    def test_native_listener_ownership_filters_exact_pid(self):
        from types import SimpleNamespace
        fn=getattr(n,'_listener_ports',None)
        self.assertTrue(callable(fn),'native listener helper missing')
        data=[SimpleNamespace(pid=42,status='LISTEN',laddr=SimpleNamespace(port=1234)),SimpleNamespace(pid=7,status='LISTEN',laddr=SimpleNamespace(port=9999))]
        with patch('psutil.net_connections',return_value=data):
            self.assertEqual(fn(42,1),[1234])

    def test_direct_adapter_alias_not_green(self):
        groups={'GLOBAL':{'type':'Selector','now':'Alias'},'Alias':{'type':'Direct'}}
        self.assertFalse(n._proxy_leaf_is_non_direct(groups))

if __name__=='__main__':unittest.main()
