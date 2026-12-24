"""Offline display policy tests; no process, registry or network actions."""
import copy, importlib, math, unittest
try:
    model=importlib.import_module('monitor_model')
except ModuleNotFoundError:
    model=None

IDS=('native','sandbox1','sandbox2','sandbox3','sandbox4','antigravity')
def fixture(now=1000.0):
    return {'schema':'claude-fuse-monitor/1','seq':1,'sampled_at':now,'instances':{
      ident:{'id':ident,'approved_node':'TW - 台湾 04' if ident=='native' else 'US - 纽约 - 10',
       'runtime_node':'TW - 台湾 04' if ident=='native' else 'US - 纽约 - 10',
       'guard_pid':123,'guard_created':100.,'guard_enabled':True,
       'binding_ok':True,'frozen_ok':True,'heartbeat_at':now-1,
       'heartbeat_ttl':60. if ident=='native' else 6.,'network_at':now-5,
       'network_ttl':45.,'dns_at':now-5,'dns_ttl':90. if ident=='native' else 120.,
       'gate':'open','decision_ok':True,'node_ok':True,'probe_ok':True,
       'dns_ok':True,'dns_approved':True,'exit_ok':True,'chain_ok':True,'errors':[]}
      for ident in IDS}}

class ModelTests(unittest.TestCase):
    def view(self,d=None,now=1000.,stagnant_seconds=0.):
        self.assertIsNotNone(model,'display policy is not implemented yet')
        return model.make_view(fixture() if d is None else d,now,stagnant_seconds)
    def row(self,d=None,ident='sandbox1',**kwargs):
        return next(x for x in self.view(d,**kwargs)['rows'] if x['id']==ident)
    def test_all_six_rows_have_fixed_identity_and_all_healthy_are_green(self):
        v=self.view();self.assertEqual([x['id'] for x in v['rows']],list(IDS))
        self.assertEqual([x['color'] for x in v['rows']],['green']*6)
    def test_closed_guard_alive_is_amber_not_dead(self):
        d=fixture();r=d['instances']['sandbox1'];r.update(gate='closed',decision_ok=False,probe_ok=False,dns_ok=False,errors=['TLS:SSLEOFError'])
        v=self.row(d);self.assertEqual(v['color'],'amber');self.assertIn('守护在线',v['headline']);self.assertIn('TLS',v['detail'])
    def test_dns_resolver_outside_approval_is_visible_amber_when_closed(self):
        d=fixture();d['instances']['sandbox3'].update(gate='closed',decision_ok=False,dns_approved=False,errors=['resolvers.outside_approved_networks'])
        v=self.row(d,'sandbox3');self.assertEqual(v['color'],'amber');self.assertIn('批准',v['dns']);self.assertIn('DNS',v['detail'])
    def test_stale_fast_heartbeat_is_red(self):
        d=fixture();d['instances']['sandbox1']['heartbeat_at']=990.;self.assertEqual(self.row(d)['color'],'red')
    def test_native_heartbeat_has_independent_twenty_second_cadence_ttl(self):
        d=fixture();d['instances']['native']['heartbeat_at']=975.;self.assertEqual(self.row(d,'native')['color'],'green')
    def test_native_stale_heartbeat_is_red(self):
        d=fixture();d['instances']['native']['heartbeat_at']=939.;self.assertEqual(self.row(d,'native')['color'],'red')
    def test_future_guard_time_cannot_be_green(self):
        d=fixture();d['instances']['sandbox1']['heartbeat_at']=1005.;self.assertEqual(self.row(d)['color'],'red')
    def test_missing_instance_remains_a_red_row(self):
        for missing in ('sandbox2','sandbox4','antigravity'):
            with self.subTest(missing=missing):
                d=fixture();del d['instances'][missing];v=self.view(d)
                self.assertEqual([row['id'] for row in v['rows']],list(IDS))
                self.assertEqual(next(row['color'] for row in v['rows'] if row['id']==missing),'red')
    def test_wrong_schema_has_six_red_rows(self):
        d=fixture();d['schema']='unknown';self.assertEqual([x['color'] for x in self.view(d)['rows']],['red']*6)
    def test_no_document_has_six_red_rows(self):
        self.assertEqual([x['color'] for x in self.view({})['rows']],['red']*6)
    def test_old_collector_document_must_not_stay_green(self):
        self.assertTrue(all(x['color']=='red' for x in self.view(now=1016.)['rows']))
    def test_future_collector_document_is_invalid(self):
        d=fixture(1010.);self.assertFalse(self.view(d)['observer']['ok'])
    def test_monotonic_collector_stagnation_rejects_green_even_if_clock_still_fresh(self):
        self.assertTrue(all(x['color']=='red' for x in self.view(stagnant_seconds=16.)['rows']))
    def test_missing_heartbeat_ttl_is_not_a_default_healthy(self):
        d=fixture();del d['instances']['sandbox1']['heartbeat_ttl'];self.assertEqual(self.row(d)['color'],'red')
    def test_nonfinite_timestamps_are_rejected(self):
        for value in (float('nan'),float('inf'),True,None,'1000'):
            d=fixture();d['sampled_at']=value;self.assertFalse(self.view(d)['observer']['ok'])
    def test_listener_identity_failure_is_red(self):
        d=fixture();d['instances']['sandbox1']['binding_ok']=False;self.assertEqual(self.row(d)['color'],'red')
    def test_protected_file_drift_is_red_without_adoption(self):
        d=fixture();d['instances']['sandbox1']['frozen_ok']=False;self.assertEqual(self.row(d)['color'],'red')
    def test_manual_guard_pause_is_not_reported_healthy(self):
        d=fixture();d['instances']['sandbox1']['guard_enabled']=False;self.assertEqual(self.row(d)['color'],'red')
    def test_open_gate_with_negative_decision_is_red(self):
        d=fixture();d['instances']['sandbox1']['decision_ok']=False;self.assertEqual(self.row(d)['color'],'red')
    def test_open_gate_with_dns_outside_approval_is_red(self):
        d=fixture();d['instances']['sandbox1']['dns_approved']=False;self.assertEqual(self.row(d)['color'],'red')
    def test_open_gate_with_stale_dns_is_red(self):
        d=fixture();d['instances']['sandbox1']['dns_at']=800.;self.assertEqual(self.row(d)['color'],'red')
    def test_open_gate_with_stale_network_proof_is_red(self):
        d=fixture();d['instances']['sandbox1']['network_at']=900.;self.assertEqual(self.row(d)['color'],'red')
    def test_same_missing_evidence_cannot_validate_open_gate(self):
        for key in ('decision_ok','node_ok','probe_ok','dns_ok','dns_approved','exit_ok','chain_ok'):
            d=fixture();d['instances']['sandbox1'].pop(key);self.assertEqual(self.row(d)['color'],'red',key)
    def test_no_secret_or_unknown_source_text_is_mirrored_to_ui(self):
        d=fixture();d['instances']['sandbox1'].update(gate='closed',errors=['SECRET_token_VALUE http://example.invalid/?secret=1'])
        self.assertNotIn('SECRET',str(self.row(d)));self.assertNotIn('secret=',str(self.row(d)))
    def test_typical_unknown_read_failure_is_red(self):
        d=fixture();d['instances']['sandbox1']={'error_type':'ConnectionRefusedError'};self.assertEqual(self.row(d)['color'],'red')
    def test_diagnostic_fields_are_present_for_window_and_tooltip(self):
        v=self.view();self.assertIn('更新',v['tooltip']);self.assertEqual(v['observer']['sequence'],1)
        self.assertTrue({'name','node','color','headline','heartbeat','dns','uptime','pid','detail','checked_time'}<=set(v['rows'][0]))
    def test_model_does_not_mutate_source_document(self):
        d=fixture();before=copy.deepcopy(d);self.view(d);self.assertEqual(d,before)
if __name__=='__main__':unittest.main(verbosity=2)
