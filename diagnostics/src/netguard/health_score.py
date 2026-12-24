"""Deterministic, offline engineering score; never a ban probability or login permit."""

import json


RULES_VERSION = 'v1'
# Immutable registry: id, weight, critical, scoring category. Input metadata is not authority.
_RULES = (
    ('core.reachable', 8, True, 'network'),
    ('core.routing', 8, True, 'network'),
    ('egress.samples', 8, False, 'network'),
    ('route.tun_sample', 10, True, 'network'),
    ('dns.fresh', 12, True, 'dns_tls'),
    ('tls.claude', 12, True, 'dns_tls'),
    ('tls.auth', 6, False, 'dns_tls'),
    ('tls.challenge', 4, False, 'dns_tls'),
    ('client.signature', 8, True, 'client'),
    ('browser.transport', 6, False, 'browser_protocol'),
    ('protocol.ipv6', 4, False, 'browser_protocol'),
    ('protocol.udp', 4, False, 'browser_protocol'),
    ('client.inventory', 6, False, 'client'),
    ('snapshot.integrity', 4, True, 'integrity'),
)
_FIELDS = ('id', 'title', 'category', 'status', 'value', 'evidence',
           'reason_code', 'summary', 'next_action')
_STATUSES = ('pass', 'warn', 'fail', 'unknown', 'not_applicable', 'info')


def _json_native(value):
    if isinstance(value, dict):
        return all(isinstance(key, str) and _json_native(part)
                   for key, part in value.items())
    if isinstance(value, list):
        return all(_json_native(part) for part in value)
    return value is None or type(value) in (str, int, float, bool)


def _validated(checks):
    if not isinstance(checks, list):
        raise TypeError('checks must be a list of check dictionaries')
    provided = {}
    for item in checks:
        if not isinstance(item, dict) or not all(key in item for key in _FIELDS):
            raise ValueError('each check needs all required fields')
        ident = item['id']
        if not isinstance(ident, str) or not ident.strip():
            raise ValueError('check id must be a nonempty string')
        if ident in provided:
            raise ValueError('duplicate check id: ' + ident)
        if item['status'] not in _STATUSES or not isinstance(item['status'], str):
            raise ValueError('invalid check status')
        if any(not isinstance(item[key], str) for key in
               ('title', 'category', 'reason_code', 'summary', 'next_action')):
            raise ValueError('check metadata must be strings')
        # JSON round-trip copies nested input and rejects cycles/non-native/NaN/Infinity.
        try:
            clean = json.loads(json.dumps(item, allow_nan=False))
            if not _json_native(item):
                raise ValueError('non-JSON-native value or object key')
        except (TypeError, ValueError, OverflowError, RecursionError) as exc:
            raise ValueError('check must contain only finite JSON-native values') from exc
        provided[ident] = clean
    return provided


def _missing(ident, category):
    return dict(id=ident, title=ident, category=category, status='unknown',
                value=None, evidence=None, reason_code='not_collected',
                summary='本次未采集，不能视为通过。', next_action='补充只读检测证据。')


def _ipv6_na_valid(item):
    value = item['value']
    if not isinstance(value, dict) or value.get('available_global_route') is not False:
        return False
    reason = item.get('applicability_reason', value.get('applicability_reason'))
    return isinstance(reason, str) and bool(reason.strip())


def _counts():
    return {status: 0 for status in _STATUSES}


def score_checks(checks: list[dict]) -> dict:
    """Score fixed checks only; measured coverage includes failures but not unknowns."""
    provided = _validated(checks)
    rows = []
    counts = _counts()
    categories = {category: dict(earned_points=0, applicable_points=0,
                                 measured_points=0, coverage_percent=0,
                                 counts=_counts())
                  for _, _, _, category in _RULES}
    failures, unknowns = [], []
    earned = applicable = measured = 0
    gaps = False
    for ident, weight, critical, category in _RULES:
        item = provided.pop(ident, None) or _missing(ident, category)
        item['category'], item['weight'], item['critical'] = category, weight, critical
        status = item['status']
        if status == 'not_applicable' and not (ident == 'protocol.ipv6' and
                                                 _ipv6_na_valid(item)):
            item.update(status='unknown', reason_code='invalid_not_applicable',
                        summary='不适用条件证据不足；按未知计入。',
                        next_action='补充适用性证据后重新检测。')
            status = 'unknown'
        # A fixed ID reported as info has no measurement; it cannot be green.
        if status == 'info':
            item.update(status='unknown', reason_code='unscored_required_check',
                        summary='必需检测不能仅作信息项；按未知计入。')
            status = 'unknown'
        counts[status] += 1
        group = categories[category]
        group['counts'][status] += 1
        if status != 'not_applicable':
            applicable += weight
            group['applicable_points'] += weight
            if status in ('pass', 'warn', 'fail'):
                measured += weight
                group['measured_points'] += weight
            gained = weight if status == 'pass' else weight / 2 if status == 'warn' else 0
            earned += gained
            group['earned_points'] += gained
            gaps |= status != 'pass'
        if critical and status == 'fail':
            failures.append(ident)
        elif critical and status == 'unknown':
            unknowns.append(ident)
        rows.append(item)
    # Unknown IDs are preserved as non-authoritative observations at zero weight.
    for ident in sorted(provided):
        item = provided[ident]
        item['weight'], item['critical'] = 0, False
        if item['status'] == 'not_applicable':
            item.update(status='unknown', reason_code='invalid_not_applicable',
                        summary='仅IPv6全局路由缺失可不适用；按未知计入。')
        counts[item['status']] += 1
        gaps |= item['status'] in ('warn', 'fail', 'unknown')
        rows.append(item)
    for group in categories.values():
        denominator = group['applicable_points']
        group['coverage_percent'] = round(100 * group['measured_points'] / denominator, 2) if denominator else 100
    decision = ('blocked' if failures else 'incomplete' if unknowns else
                'checks_passed_with_gaps' if gaps else 'checks_passed')
    return dict(checks=rows, rules_version=RULES_VERSION,
                confirmed_health_score=round(100 * earned / applicable, 2) if applicable else 0,
                earned_points=round(earned, 2), applicable_points=applicable,
                coverage_percent=round(100 * measured / applicable, 2) if applicable else 0,
                counts=counts, categories=categories, critical_failures=failures,
                critical_unknown=unknowns, decision=decision)
