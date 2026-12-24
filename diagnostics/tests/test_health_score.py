"""Fixed-rule scoring contract; fixture-only, without network or environment access."""
import copy
import importlib
import importlib.util
import json
import math
import unittest


RULES = {
    'core.reachable': 8, 'core.routing': 8, 'egress.samples': 8,
    'route.tun_sample': 10, 'dns.fresh': 12, 'tls.claude': 12,
    'tls.auth': 6, 'tls.challenge': 4, 'client.signature': 8,
    'browser.transport': 6, 'protocol.ipv6': 4, 'protocol.udp': 4,
    'client.inventory': 6, 'snapshot.integrity': 4,
}


def row(ident, status='pass', **extra):
    item = dict(id=ident, title=ident, category='untrusted_input', status=status,
                value={'source': 'fixture'}, evidence={'source': 'fixture'},
                reason_code='observed', summary='fixture', next_action='none')
    item.update(extra)
    return item


def full():
    return [row(ident) for ident in RULES]


class ScoreContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Intentional spec assertion: missing feature is a meaningful RED, not an import typo.
        cls_spec = importlib.util.find_spec('netguard.health_score')
        if cls_spec is None:
            raise AssertionError('RED: netguard.health_score does not exist yet')
        cls.score = staticmethod(importlib.import_module('netguard.health_score').score_checks)

    def test_all_pass_is_fully_covered_and_green(self):
        result = self.score(full())
        self.assertEqual(result['rules_version'], 'v1')
        self.assertEqual((result['confirmed_health_score'], result['earned_points'],
                          result['applicable_points'], result['coverage_percent']),
                         (100, 100, 100, 100))
        self.assertEqual(result['counts']['pass'], 14)
        self.assertEqual(result['decision'], 'checks_passed')
        self.assertEqual((result['critical_failures'], result['critical_unknown']), ([], []))
        self.assertEqual(len(result['checks']), 14)
        self.assertEqual(sum(result['categories'][k]['applicable_points']
                             for k in result['categories']), 100)

    def test_missing_fixed_id_is_unknown_not_collected(self):
        result = self.score(full()[:-1])
        last = next(x for x in result['checks'] if x['id'] == 'snapshot.integrity')
        self.assertEqual((last['status'], last['reason_code']), ('unknown', 'not_collected'))
        self.assertEqual((result['confirmed_health_score'], result['coverage_percent']), (96, 96))
        self.assertEqual(result['critical_unknown'], ['snapshot.integrity'])
        self.assertEqual(result['decision'], 'incomplete')
        self.assertEqual(self.score([])['coverage_percent'], 0)
        self.assertEqual(self.score([])['confirmed_health_score'], 0)
        self.assertEqual(self.score([])['decision'], 'incomplete')

    def test_critical_failure_blocks_even_with_unknowns(self):
        result = self.score([row('dns.fresh', 'fail')])
        self.assertEqual(result['critical_failures'], ['dns.fresh'])
        self.assertEqual(result['decision'], 'blocked')
        self.assertEqual(result['coverage_percent'], 12)
        self.assertEqual(result['confirmed_health_score'], 0)

    def test_noncritical_failure_leaves_gaps(self):
        rows = full()
        rows[2]['status'] = 'fail'
        result = self.score(rows)
        self.assertEqual(result['decision'], 'checks_passed_with_gaps')
        self.assertEqual(result['confirmed_health_score'], 92)
        self.assertEqual(result['coverage_percent'], 100)
        self.assertEqual(result['critical_failures'], [])

    def test_warning_earns_half_with_complete_coverage(self):
        rows = full()
        rows[0]['status'] = 'warn'
        result = self.score(rows)
        self.assertEqual(result['confirmed_health_score'], 96)
        self.assertEqual(result['earned_points'], 96)
        self.assertEqual(result['coverage_percent'], 100)
        self.assertEqual(result['decision'], 'checks_passed_with_gaps')

    def test_info_is_unscored_and_locale_differences_do_not_reduce_health(self):
        rows = full() + [row('local.timezone', 'info'), row('local.region', 'info')]
        rows[-2]['summary'] = '中文、Asia/Singapore 与时区差异仅作信息'
        rows[-1]['value'] = {'region': 'SG'}
        result = self.score(rows)
        self.assertEqual((result['confirmed_health_score'], result['applicable_points']), (100, 100))
        self.assertEqual(result['decision'], 'checks_passed')
        self.assertEqual(result['counts']['info'], 2)
        self.assertEqual([x['weight'] for x in result['checks'][-2:]], [0, 0])

    def test_valid_ipv6_na_changes_applicable_denominator(self):
        rows = full()
        rows[10]['status'] = 'not_applicable'
        rows[10]['value'] = {'available_global_route': False, 'applicability_reason': 'no_global_route'}
        result = self.score(rows)
        self.assertEqual((result['earned_points'], result['applicable_points']), (96, 96))
        self.assertEqual((result['confirmed_health_score'], result['coverage_percent']), (100, 100))
        self.assertEqual(result['decision'], 'checks_passed')
        self.assertEqual(result['counts']['not_applicable'], 1)

    def test_fake_na_cannot_lift_score_or_skip_critical(self):
        for ident, value in [('core.reachable', {'available_global_route': False}),
                             ('protocol.ipv6', {'available_global_route': 0, 'applicability_reason': 'fake'}),
                             ('protocol.ipv6', {'available_global_route': 'false', 'applicability_reason': 'fake'}),
                             ('protocol.ipv6', {'available_global_route': False}),
                             ('protocol.ipv6', {'available_global_route': False, 'applicability_reason': '  '})]:
            with self.subTest(ident=ident, value=value):
                rows = full()
                item = next(x for x in rows if x['id'] == ident)
                item.update(status='not_applicable', value=value)
                result = self.score(rows)
                normalized = next(x for x in result['checks'] if x['id'] == ident)
                self.assertEqual(normalized['status'], 'unknown')
                self.assertEqual(normalized['reason_code'], 'invalid_not_applicable')
                self.assertEqual(result['applicable_points'], 100)
                self.assertLess(result['confirmed_health_score'], 100)
                if ident == 'core.reachable':
                    self.assertEqual(result['decision'], 'incomplete')

    def test_duplicate_bad_status_and_malformed_inputs_are_rejected(self):
        bad = [[row('core.reachable'), row('core.reachable')],
               [row('core.reachable', 'green')],
               [{'id': 'core.reachable', 'status': 'pass'}],
               [{'id': 'core.reachable'}],
               [row('core.reachable', value=float('nan'))],
               [row('core.reachable', evidence={'x': float('inf')})],
               [row('core.reachable', value=object())], None, {}, [None]]
        for items in bad:
            with self.subTest(items=repr(items)), self.assertRaises((TypeError, ValueError)):
                self.score(items)

    def test_adversarial_weight_and_critical_are_not_authority(self):
        rows = full()
        rows[0].update(weight=1000, critical=False, category='fake')
        rows.append(row('extra.passed', weight=1000, critical=True))
        result = self.score(rows)
        self.assertEqual((result['earned_points'], result['applicable_points']), (100, 100))
        self.assertEqual((result['checks'][0]['weight'], result['checks'][0]['critical']), (8, True))
        self.assertEqual(result['checks'][-1]['weight'], 0)
        self.assertNotIn('fake', result['categories'])

    def test_required_info_is_unknown_and_cannot_raise_coverage(self):
        rows = full()
        rows[0]['status'] = 'info'
        result = self.score(rows)
        self.assertEqual(result['critical_unknown'], ['core.reachable'])
        self.assertEqual(result['coverage_percent'], 92)
        self.assertEqual(result['decision'], 'incomplete')

    def test_extra_failure_and_unknown_are_visible_gaps_without_score_weight(self):
        for status in ('fail', 'unknown'):
            with self.subTest(status=status):
                result = self.score(full() + [row('other.observation', status)])
                self.assertEqual(result['confirmed_health_score'], 100)
                self.assertEqual(result['applicable_points'], 100)
                self.assertEqual(result['critical_failures'], [])
                self.assertEqual(result['decision'], 'checks_passed_with_gaps')

    def test_extra_na_must_be_unknown_not_a_bypass(self):
        result = self.score(full() + [row('extra.skipped', 'not_applicable',
                                           value={'available_global_route': False,
                                                  'applicability_reason': 'plausible'})])
        self.assertEqual(result['checks'][-1]['status'], 'unknown')
        self.assertEqual(result['decision'], 'checks_passed_with_gaps')

    def test_non_json_native_values_and_keys_are_rejected(self):
        for value in ({1: 'not a JSON object key'}, ('tuple', 'is not a list')):
            with self.subTest(value=value), self.assertRaises((TypeError, ValueError)):
                self.score([row('core.reachable', value=value)])

    def test_deterministic_order_input_unchanged_and_evidence_preserved(self):
        rows = list(reversed(full()))
        rows[0]['value'] = {'nested': ['original', {'n': 3.5}]}
        rows[0]['evidence'] = {'source': 'measurement', 'observed': False}
        before = copy.deepcopy(rows)
        result = self.score(rows)
        self.assertEqual(rows, before)
        self.assertEqual(result, self.score(list(reversed(rows))))
        self.assertEqual(result['checks'][-1]['value'], rows[0]['value'])
        self.assertEqual(result['checks'][-1]['evidence'], rows[0]['evidence'])
        json.dumps(result, allow_nan=False, ensure_ascii=False)
        result['checks'][-1]['value']['nested'][0] = 'changed'
        self.assertEqual(rows[0]['value']['nested'][0], 'original')


if __name__ == '__main__':
    unittest.main()
