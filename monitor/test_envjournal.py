"""环境变动日志：只读、追加式、可离线复算。"""
import importlib,json,pathlib,tempfile,time,unittest
try:J=importlib.import_module('envjournal')
except ModuleNotFoundError:J=None

def doc(ts=1000.,**over):
    base={'schema':'claude-fuse-monitor/1','seq':1,'sampled_at':ts,'instances':{
        'native':{'runtime_node':'TW - 台湾 04','approved_node':'TW - 台湾 04','exit_ips':{'4':'1.1.1.1'},
                  'resolvers':['9.9.9.9'],'gate':'open','guard_pid':10,'guard_created':100.,'probe_ok':True,
                  'dns_ok':True,'dns_approved':True,'binding_ok':True,'frozen_ok':True,'errors':[]},
        'sandbox1':{'runtime_node':'US - 纽约 - 10','approved_node':'US - 纽约 - 10','exit_ips':{'6':'2602::1'},
                  'resolvers':['8.8.8.8'],'gate':'open','guard_pid':11,'guard_created':101.,'probe_ok':True,
                  'dns_ok':True,'dns_approved':True,'binding_ok':True,'frozen_ok':True,'errors':[]}}}
    for k,v in over.items():
        if k=='instances':
            for i,row in v.items():base['instances'][i].update(row)
        else:base[k]=v
    return base

class Base(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.tmp.name);self.addCleanup(self.tmp.cleanup)
        self.logs=self.root/'logs';self.state=self.root/'state.json'
    def j(self):self.assertIsNotNone(J,'envjournal 未实现');return J
    def rec(self,d):return self.j().record(d,log_dir=self.logs,state_path=self.state)
    def events(self):
        out=[]
        for p in sorted(self.logs.glob('claude-env-*.jsonl')):
            out+= [json.loads(x) for x in p.read_text(encoding='utf-8').splitlines() if x.strip()]
        return out
    def kinds(self):return [e['kind'] for e in self.events()]

class FirstSightTests(Base):
    def test_first_record_marks_observer_and_baseline(self):
        self.rec(doc())
        ks=self.kinds()
        self.assertIn('observer_started',ks)
        self.assertEqual(ks.count('instance_first_seen'),2)
    def test_first_sight_captures_full_context(self):
        self.rec(doc())
        ev=[e for e in self.events() if e['kind']=='instance_first_seen' and e['instance']=='native'][0]
        for key in ('node','exit_ips','resolvers','gate','guard_pid'):
            self.assertIn(key,ev['after'])
    def test_identical_document_adds_nothing(self):
        self.rec(doc())
        n=len(self.events())
        self.rec(doc())
        self.assertEqual(len(self.events()),n)

class ChangeTests(Base):
    def setUp(self):super().setUp();self.rec(doc())
    def test_exit_ip_rotation_is_recorded(self):
        self.rec(doc(ts=1010.,instances={'native':{'exit_ips':{'4':'2.2.2.2'}}}))
        ev=[e for e in self.events() if e['kind']=='exit_ip_changed']
        self.assertEqual(len(ev),1);self.assertEqual(ev[0]['before']['4'],'1.1.1.1');self.assertEqual(ev[0]['after']['4'],'2.2.2.2')
    def test_resolver_set_change_records_added_and_removed(self):
        self.rec(doc(ts=1000.+J.RESOLVER_LOG_INTERVAL+10,instances={'sandbox1':{'resolvers':['4.4.4.4']}}))
        ev=[e for e in self.events() if e['kind']=='resolver_set_changed'][0]
        self.assertEqual(ev['detail']['removed'],['8.8.8.8']);self.assertEqual(ev['detail']['added'],['4.4.4.4'])
    def test_gate_close_and_open_are_two_events(self):
        self.rec(doc(ts=1010.,instances={'native':{'gate':'closed'}}))
        self.rec(doc(ts=1020.,instances={'native':{'gate':'open'}}))
        ks=self.kinds();self.assertIn('gate_closed',ks);self.assertIn('gate_opened',ks)
    def test_guard_restart_is_recorded(self):
        self.rec(doc(ts=1010.,instances={'sandbox1':{'guard_pid':99,'guard_created':200.}}))
        ev=[e for e in self.events() if e['kind']=='guard_restarted'][0]
        self.assertEqual(ev['before']['pid'],11);self.assertEqual(ev['after']['pid'],99)
    def test_protected_file_change_is_recorded(self):
        self.rec(doc(ts=1010.,instances={'native':{'frozen_ok':False}}))
        self.assertIn('frozen_files_changed',self.kinds())
    def test_binding_lost_and_restored(self):
        self.rec(doc(ts=1010.,instances={'native':{'binding_ok':False}}))
        self.rec(doc(ts=1020.,instances={'native':{'binding_ok':True}}))
        ks=self.kinds();self.assertIn('binding_lost',ks);self.assertIn('binding_restored',ks)
    def test_dns_outside_approval_then_back(self):
        self.rec(doc(ts=1010.,instances={'sandbox1':{'dns_approved':False}}))
        self.rec(doc(ts=1020.,instances={'sandbox1':{'dns_approved':True}}))
        ks=self.kinds();self.assertIn('dns_outside_approval',ks);self.assertIn('dns_approved_again',ks)
    def test_probe_recovery_records_failure_duration(self):
        self.rec(doc(ts=1010.,instances={'native':{'probe_ok':False,'errors':['native.tls_failed']}}))
        self.rec(doc(ts=1060.,instances={'native':{'probe_ok':True,'errors':[]}}))
        ev=[e for e in self.events() if e['kind']=='probe_recovered'][0]
        self.assertTrue(50<=ev['detail']['failed_seconds']<=51)
    def test_node_change_is_recorded(self):
        self.rec(doc(ts=1010.,instances={'sandbox1':{'runtime_node':'US - 洛杉矶 - 02'}}))
        ev=[e for e in self.events() if e['kind']=='node_changed'][0]
        self.assertEqual(ev['after'],'US - 洛杉矶 - 02')

class HygieneTests(Base):
    def test_gap_in_collection_is_recorded(self):
        self.rec(doc(ts=1000.));self.rec(doc(ts=1400.))
        ev=[e for e in self.events() if e['kind']=='observer_gap'][0]
        self.assertGreaterEqual(ev['detail']['gap_seconds'],399)
    def test_periodic_context_snapshot_even_without_changes(self):
        self.rec(doc(ts=1000.));self.rec(doc(ts=1000.+J.SNAPSHOT_EVERY_SECONDS+1))
        self.assertIn('context_snapshot',self.kinds())
    def test_unknown_error_text_is_not_copied_verbatim(self):
        self.rec(doc(ts=1000.,instances={'native':{'probe_ok':False,'errors':['SECRET_TOKEN http://x/?token=1']}}))
        raw=''.join(p.read_text(encoding='utf-8') for p in self.logs.glob('*.jsonl'))
        self.assertNotIn('SECRET_TOKEN',raw);self.assertNotIn('token=1',raw)
    def test_day_rollover_uses_separate_files(self):
        self.rec(doc(ts=1000.));self.rec(doc(ts=1000.+86500.))
        self.assertGreaterEqual(len(list(self.logs.glob('claude-env-*.jsonl'))),2)
    def test_recent_markdown_is_written_and_readable(self):
        self.rec(doc(ts=1000.))
        self.rec(doc(ts=1010.,instances={'native':{'exit_ips':{'4':'3.3.3.3'}}}))
        md=(self.logs/'最近变动.md').read_text(encoding='utf-8')
        self.assertIn('Claude 环境变动',md);self.assertIn('exit_ip_changed',md)
    def test_state_file_keeps_last_seen_values(self):
        self.rec(doc(ts=1000.,instances={'native':{'exit_ips':{'4':'4.4.4.4'}}}))
        st=json.loads(self.state.read_text(encoding='utf-8'))
        self.assertEqual(st['instances']['native']['exit_ips'],{'4':'4.4.4.4'})
    def test_very_old_daily_files_are_pruned(self):
        self.logs.mkdir(parents=True,exist_ok=True)
        old=self.logs/'claude-env-2000-01-01.jsonl';old.write_text('{"kind":"x"}\n',encoding='utf-8')
        self.rec(doc(ts=time.time()))
        self.assertFalse(old.exists())
    def test_manual_note_is_recorded_and_sanitised(self):
        ev=self.j().annotate('A 出口 1.1.1.1 -> 2.2.2.2\n第二行', instance='native', log_dir=self.logs, now=1000000000.)
        self.assertEqual(ev['kind'],'manual_note');self.assertEqual(ev['instance'],'native')
        self.assertNotIn('\n',ev['detail']['text']);self.assertLessEqual(len(ev['detail']['text']),500)
        saved=[e for e in self.events() if e['kind']=='manual_note']
        self.assertEqual(len(saved),1)
    def test_manual_note_rejects_empty_text(self):
        with self.assertRaises(ValueError):self.j().annotate('   ',log_dir=self.logs,now=1000000000.)
    def test_resolver_churn_within_window_is_coalesced(self):
        self.rec(doc(ts=1000.))
        self.rec(doc(ts=1010.,instances={'sandbox1':{'resolvers':['4.4.4.4']}}))
        self.rec(doc(ts=1020.,instances={'sandbox1':{'resolvers':['5.5.5.5']}}))
        self.rec(doc(ts=1030.,instances={'sandbox1':{'resolvers':['6.6.6.6']}}))
        n=len([e for e in self.events() if e['kind']=='resolver_set_changed' and e.get('instance')=='sandbox1'])
        self.assertEqual(n,0)
    def test_resolver_change_after_window_is_logged_again(self):
        self.rec(doc(ts=1000.))
        self.rec(doc(ts=1010.,instances={'sandbox1':{'resolvers':['4.4.4.4']}}))
        self.rec(doc(ts=1000.+J.RESOLVER_LOG_INTERVAL+20,instances={'sandbox1':{'resolvers':['5.5.5.5']}}))
        n=len([e for e in self.events() if e['kind']=='resolver_set_changed' and e.get('instance')=='sandbox1'])
        self.assertEqual(n,1)
    def test_dns_leaving_approval_is_never_throttled(self):
        self.rec(doc(ts=1000.))
        self.rec(doc(ts=1010.,instances={'sandbox1':{'resolvers':['4.4.4.4']}}))
        self.rec(doc(ts=1020.,instances={'sandbox1':{'resolvers':['5.5.5.5'],'dns_approved':False}}))
        kinds=[e['kind'] for e in self.events()]
        self.assertIn('dns_outside_approval',kinds)
    def test_implausible_gap_is_not_reported_as_a_real_outage(self):
        self.rec(doc(ts=1000.))
        self.rec(doc(ts=1000.+8*86400))
        ev=[e for e in self.events() if e['kind']=='state_jump_ignored']
        self.assertEqual(len(ev),1)
        self.assertNotIn('observer_gap',self.kinds())
if __name__=='__main__':unittest.main(verbosity=2)
