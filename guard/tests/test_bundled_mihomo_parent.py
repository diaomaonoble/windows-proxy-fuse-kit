import copy
from pathlib import Path
import sys
import unittest
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_policy as fixtures
import policy

class BundledMihomoApiTests(unittest.TestCase):
    def setUp(self):
        self.case=fixtures.PolicyTest('runTest');self.case.setUp();self.addCleanup(self.case.doCleanups)
    def live_without_dns(self):
        original=policy._controller_get.side_effect
        def get(cfg,path):
            result=copy.deepcopy(original(cfg,path))
            if path=='/configs':result.pop('dns',None)
            return result
        return mock.patch.object(policy,'_controller_get',side_effect=get)
    def test_absent_api_field_preserves_disk_chain_doh_checks(self):
        c=self.case
        with c.live(),self.live_without_dns():
            result=policy.stage_candidate(c.config)
        self.assertTrue(result['stage_ok'],result)
        self.assertIs(result['observed']['runtime_dns_exposed'],False)
    def test_absent_api_dns_cannot_hide_disabled_disk_dns(self):
        c=self.case;c.disk['dns']['enable']=False;c.save()
        with c.live(),self.live_without_dns():
            result=policy.stage_candidate(c.config)
        self.assertFalse(result['stage_ok'])
    def test_absent_api_dns_cannot_hide_failed_fresh_probe(self):
        c=self.case
        with c.live(),self.live_without_dns(),mock.patch.object(policy,'_doh_probe',side_effect=ValueError('not_verified')):
            result=policy.stage_candidate(c.config)
        self.assertFalse(result['stage_ok'])

if __name__=='__main__':unittest.main(verbosity=2)
