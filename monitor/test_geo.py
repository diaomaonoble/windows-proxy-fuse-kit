"""出口地址归属：分类、驻留时长、24小时抖动、离线富化。"""
import importlib,json,pathlib,tempfile,time,unittest
E=importlib.import_module('envjournal')
G=importlib.import_module('geo_enrich')

TW=dict(ok=True,country='Taiwan',country_code='TW',region='Changhua',city='Changhua',asn='AS3462',as_name='HINET',org='Chunghwa Telecom')
TW2=dict(TW,city='Taichung')
US=dict(ok=True,country='United States',country_code='US',region='Colorado',city='Denver',asn='AS46844',as_name='SHARKTECH',org='Sharktech')
US2=dict(US,asn='AS27284',as_name='FOURPLEX-ASN',org='Fourplex Telecom',city='Secaucus')

class Classify(unittest.TestCase):
    def test_same_asn_same_country_is_low(self):
        r=E.classify_geo(TW,TW2);self.assertEqual(r['scope'],'same_asn_same_country');self.assertEqual(r['risk'],'low')
    def test_cross_asn_same_country_is_medium(self):
        r=E.classify_geo(US,US2);self.assertEqual(r['scope'],'cross_asn_same_country');self.assertEqual(r['risk'],'medium')
    def test_cross_country_is_high(self):
        r=E.classify_geo(TW,US);self.assertEqual(r['scope'],'cross_country');self.assertEqual(r['risk'],'high')
    def test_missing_geo_is_unknown(self):
        self.assertEqual(E.classify_geo(None,US)['risk'],'unknown')
    def test_prefixes(self):
        self.assertTrue(E.same_prefix('1.2.3.44','1.2.3.9'))
        self.assertFalse(E.same_prefix('1.2.3.44','1.2.4.9'))
        self.assertTrue(E.same_prefix('2610:150:c001:15::5ce','2610:150:c001:16::a19d'))
        self.assertFalse(E.same_prefix('2610:150:c001:15::1','2610:151:c001:15::1'))
        self.assertFalse(E.same_prefix('1.2.3.4','2610:150:c001::1'))
    def test_family(self):
        self.assertEqual(E.ip_family('1.2.3.4'),'4');self.assertEqual(E.ip_family('2610:150::1'),'6')

class Detail(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name);self.logs=self.root/'logs';self.state=self.root/'state.json'
    def rec(self,d,geo=None):
        return E.record(d,log_dir=self.logs,state_path=self.state,geo=geo)
    def events(self):
        out=[]
        for p in sorted(self.logs.glob('claude-env-*.jsonl')):
            out+=[json.loads(x) for x in p.read_text(encoding='utf-8').splitlines() if x.strip()]
        return out
    def doc(self,ts,ip,**kw):
        row={'runtime_node':'TW - 台湾 04','exit_ips':{'4':ip},'resolvers':['9.9.9.9'],'gate':'open','guard_pid':1,
             'guard_created':100.,'probe_ok':True,'dns_ok':True,'dns_approved':True,'binding_ok':True,'frozen_ok':True,'errors':[]}
        row.update(kw)
        return {'schema':'claude-fuse-monitor/1','seq':1,'sampled_at':ts,'instances':{'native':row}}
    def test_exit_change_records_dwell_and_flap_count(self):
        self.rec(self.doc(1000.,'1.2.3.4'))
        self.rec(self.doc(1100.,'1.2.3.5'),geo={'1.2.3.4':TW,'1.2.3.5':TW2})
        self.rec(self.doc(1200.,'1.2.3.6'),geo={'1.2.3.5':TW2,'1.2.3.6':TW})
        ev=[e for e in self.events() if e['kind']=='exit_ip_changed']
        self.assertEqual(len(ev),2)
        self.assertGreaterEqual(ev[0]['detail']['dwell_seconds'],99)
        self.assertEqual(ev[1]['detail']['changes_24h'],2)
        self.assertEqual(ev[0]['detail']['same_prefix'],True)
    def test_transient_unobservable_exit_is_not_an_ip_change(self):
        self.rec(self.doc(1000.,'1.2.3.4'))
        blank=self.doc(1100.,'1.2.3.4');blank['instances']['native']['exit_ips']={}
        self.rec(blank)
        kinds=[e['kind'] for e in self.events()]
        self.assertIn('exit_unobservable',kinds);self.assertNotIn('exit_ip_changed',kinds)
    def test_known_geo_yields_scope_and_risk_on_the_change_event(self):
        self.rec(self.doc(1000.,'1.2.3.4'))
        self.rec(self.doc(1100.,'5.6.7.8'),geo={'1.2.3.4':TW,'5.6.7.8':US})
        ev=[e for e in self.events() if e['kind']=='exit_ip_changed'][0]
        self.assertEqual(ev['detail']['scope'],'cross_country');self.assertEqual(ev['detail']['risk'],'high')
        self.assertEqual(ev['detail']['geo_after']['asn'],'AS46844')
    def test_unknown_geo_is_marked_for_later_enrichment(self):
        self.rec(self.doc(1000.,'1.2.3.4'))
        self.rec(self.doc(1100.,'5.6.7.8'))
        ev=[e for e in self.events() if e['kind']=='exit_ip_changed'][0]
        self.assertEqual(ev['detail']['scope'],'unknown');self.assertTrue(ev['detail']['geo_pending'])
    def test_events_carry_stable_ids(self):
        self.rec(self.doc(1000.,'1.2.3.4'))
        ev=self.events()
        self.assertTrue(all('eid' in e for e in ev))
    def test_exit_since_is_kept_in_state(self):
        self.rec(self.doc(1000.,'1.2.3.4'))
        st=json.loads(self.state.read_text(encoding='utf-8'))
        self.assertEqual(st['instances']['native']['exit_since'],1000.)

class Enrich(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name);self.logs=self.root/'logs';self.state=self.root/'state.json'
        self.cache=self.root/'ip-geo-cache.json'
        E.record(self.doc(1000.,'1.2.3.4'),log_dir=self.logs,state_path=self.state)
        E.record(self.doc(1100.,'5.6.7.8'),log_dir=self.logs,state_path=self.state)
    def doc(self,ts,ip):
        return {'schema':'claude-fuse-monitor/1','seq':1,'sampled_at':ts,'instances':{'native':{
            'runtime_node':'TW - 台湾 04','exit_ips':{'4':ip},'resolvers':[],'gate':'open','guard_pid':1,
            'guard_created':100.,'probe_ok':True,'dns_ok':True,'dns_approved':True,'binding_ok':True,'frozen_ok':True,'errors':[]}}}
    def fetcher(self,ip):
        return TW if ip=='1.2.3.4' else US
    def events(self):
        out=[]
        for p in sorted(self.logs.glob('claude-env-*.jsonl')):
            out+=[json.loads(x) for x in p.read_text(encoding='utf-8').splitlines() if x.strip()]
        return out
    def test_enrich_annotates_and_flags_region_change(self):
        r=G.enrich(log_dir=self.logs,state_path=self.state,cache_path=self.cache,fetcher=self.fetcher,now=time.time())
        kinds=[e['kind'] for e in self.events()]
        self.assertIn('geo_annotation',kinds);self.assertIn('exit_region_changed',kinds)
        self.assertEqual(r['lookups'],2)
        ann=[e for e in self.events() if e['kind']=='geo_annotation'][0]
        self.assertEqual(ann['detail']['scope'],'cross_country');self.assertEqual(ann['detail']['risk'],'high')
    def test_enrich_is_idempotent(self):
        G.enrich(log_dir=self.logs,state_path=self.state,cache_path=self.cache,fetcher=self.fetcher,now=time.time())
        n=len(self.events())
        G.enrich(log_dir=self.logs,state_path=self.state,cache_path=self.cache,fetcher=self.fetcher,now=time.time())
        self.assertEqual(len(self.events()),n)
    def test_cache_is_written_and_reused(self):
        G.enrich(log_dir=self.logs,state_path=self.state,cache_path=self.cache,fetcher=self.fetcher,now=time.time())
        cache=json.loads(self.cache.read_text(encoding='utf-8'))
        self.assertEqual(cache['1.2.3.4']['asn'],'AS3462')
        calls=[]
        G.enrich(log_dir=self.logs,state_path=self.state,cache_path=self.cache,
                 fetcher=lambda ip:(calls.append(ip) or TW),now=time.time())
        self.assertEqual(calls,[])
    def test_stale_cache_entry_is_refetched(self):
        self.cache.write_text(json.dumps({'1.2.3.4':{'ok':True,'asn':'AS0','fetched_at':1.0}}),encoding='utf-8')
        calls=[]
        G.enrich(log_dir=self.logs,state_path=self.state,cache_path=self.cache,
                 fetcher=lambda ip:(calls.append(ip) or TW),now=time.time())
        self.assertIn('1.2.3.4',calls)
    def test_failed_lookup_does_not_break_and_is_not_cached_forever(self):
        def bad(ip):raise OSError('net down')
        r=G.enrich(log_dir=self.logs,state_path=self.state,cache_path=self.cache,fetcher=bad,now=time.time())
        self.assertGreaterEqual(r['failed'],2)
        self.assertFalse([e for e in self.events() if e['kind']=='geo_annotation'])
    def test_seed_prefetches_current_exit_ips(self):
        state=self.root/'seed-state.json'
        state.write_text(json.dumps({'instances':{'native':{'exit_ips':{'4':'1.2.3.4'}},
                                                  'sandbox1':{'exit_ips':{'6':'2602::1'}}}}),encoding='utf-8')
        calls=[]
        r=G.seed_from_state(state_path=state,cache_path=self.cache,fetcher=lambda ip:(calls.append(ip) or US),now=time.time())
        self.assertEqual(r['ips'],2);self.assertEqual(sorted(calls),['1.2.3.4','2602::1'])
        cache=json.loads(self.cache.read_text(encoding='utf-8'))
        self.assertEqual(cache['2602::1']['asn'],'AS46844')
    def test_markdown_translates_geo_detail_to_chinese(self):
        J_events=self.events()
        J=importlib.import_module('envjournal')
        J.render_recent(log_dir=self.logs)
        md=(self.logs/'最近变动.md').read_text(encoding='utf-8')
        self.assertIn('exit_ip_changed',md)

if __name__=='__main__':unittest.main(verbosity=2)
