"""Read-only, whitelisted environment evidence and per-instance logs.
No approval, launch, restart, external lookup, or raw configuration dump exists.
Scores are local check-pass points, never platform risk or account guarantees.
"""
from __future__ import annotations
import hashlib
import copy
import datetime as dt
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import time

from monitor_model import IDS, NAMES, fresh, safe_node
from collector import approved_exit_ips, approved_resolvers, read_json, listener_identity, stamp, canonical

ROOT = Path(__file__).resolve().parent
REGISTRY = ROOT.parent/'instances.json'
NATIVE_APPROVAL = Path(os.environ.get('FUSE_NATIVE_APPROVAL', str(Path.home() / '.proxy-fuse-kit' / 'native' / 'approval.json')))
PORTS = {'native': 18100, 'sandbox1': 18110, 'sandbox2': 18120, 'sandbox3': 18130}
CHECKS = (
    ('guard_online', '守护已启用并在线', 10, 'guard_enabled'),
    ('identity_ports', '程序、端口与守护归属', 10, 'binding_ok'),
    ('frozen_files', '保护文件与批准快照', 10, 'frozen_ok'),
    ('heartbeat_fresh', '守护心跳新鲜', 5, None),
    ('network_fresh', '网络证明新鲜', 5, None),
    ('dns_fresh', 'DNS 证明新鲜', 5, None),
    ('gate_open', '实际闸门放行', 5, None),
    ('decision_ok', '守护全部硬条件通过', 5, 'decision_ok'),
    ('node_ok', '实际节点符合批准', 5, 'node_ok'),
    ('tls_reachable', '匿名 TLS / 出口可达', 10, 'probe_ok'),
    ('dns_reachable', 'DNS 探测成功', 5, 'dns_ok'),
    ('dns_approved', '解析器符合批准范围', 10, 'dns_approved'),
    ('exit_approved', '出口 IP 在精确批准内', 10, 'exit_ok'),
    ('chain_ok', '专用入口与节点实链', 5, 'chain_ok'),
)
CATEGORIES = ('all', 'environment', 'guard', 'start')


def _id(ident):
    if type(ident) is not str or ident not in IDS:
        raise ValueError('Unknown registered Claude instance')
    return ident


def redact(value, maxlen=2000):
    # Never stringify an arbitrary object into a supposedly scalar safe field.
    if type(value) not in (str, int, float, bool):
        return '未确认'
    text = str(value)
    text = re.sub(r'(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@', r'\1[REDACTED]@', text)
    text = re.sub(r'(?i)\b(Bearer|Basic)\s+[^\s,;，；]+', r'\1 [REDACTED]', text)
    keys = r'(?:[\w-]*(?:token|secret|password|credential|api[_-]?key)[\w-]*|authorization|proxy-authorization|cookie|set-cookie)'
    prefix = r"(\b" + keys + r"[\"']?\s*[:=]\s*)"
    quoted = r"(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
    text = re.sub(prefix+quoted, r'\1[REDACTED]', text, flags=re.I)
    # An unquoted value may contain spaces. Conservatively redact its line /
    # delimited remainder, not merely the first word (including auth schemes).
    text = re.sub(prefix+r'[^\r\n,;，；}]+', r'\1[REDACTED]', text, flags=re.I)
    text = re.sub(r'\bsk-[A-Za-z0-9_-]{8,}', '[REDACTED]', text)
    text = re.sub(r'(https?://[^\s?]+)\?[^\s]+', r'\1?[REDACTED]', text)
    return ''.join(c for c in text if ord(c) >= 32 or c in '\n\t')[:maxlen]


def _ip(value):
    if type(value) is not str or '%' in value:
        return None
    try:
        p = ipaddress.ip_address(value)
        return str(p) if str(p) == value else None
    except ValueError:
        return None


def _ips(value):
    if type(value) is not dict:
        return {}
    return {k: v for k, v in value.items() if k in ('4', '6') and _ip(v) and str(ipaddress.ip_address(v).version) == k}


def _addresses(values):
    return list(dict.fromkeys(v for v in values if _ip(v))) if type(values) is list else []


def _bool(value):
    return value if type(value) is bool else None


def _combine(value, evidence):
    if value is False or evidence is False:
        return False
    if value is True and evidence is True:
        return True
    return None


def _fmt(value):
    if value is None or value == '' or value == [] or value == {}:
        return '未确认 / 无记录'
    if type(value) is dict:
        return '\n'.join(f'{redact(k, 80)}: {_fmt(v)}' for k, v in value.items())
    if type(value) is list:
        return '\n'.join(_fmt(x) for x in value)
    if type(value) is bool:
        return '是' if value else '否'
    return redact(value)


def _iso(value):
    s = stamp(value)
    if s is None or not math.isfinite(s):
        return '未确认'
    try:
        return dt.datetime.fromtimestamp(s).astimezone().isoformat(timespec='seconds')
    except (OSError, OverflowError, ValueError):
        return '未确认'


def _approval(ident, approval):
    a = approval if type(approval) is dict else {}
    if ident == 'native':
        ip = _ip(a.get('expected_ip'))
        primary = {str(ipaddress.ip_address(ip).version): ip} if ip else {}
        allowed = {k: [v] for k, v in primary.items()}
        return {'primary_ips': primary, 'allowed_ips': allowed, 'node': safe_node(a.get('leaf')),
                'dns_exact': _addresses(a.get('expected_dns_ips')), 'dns_networks': [],
                'approved_at': redact(a.get('approved_at')), 'file_modified_at': redact(a.get('_file_modified_at'))}
    b = a.get('baseline') if type(a.get('baseline')) is dict else {}
    primary = _ips(b.get('exit_ips'))
    if 'exit_ip_allowlist' in b:
        raw = b['exit_ip_allowlist']
        allowed = {k: _addresses(v) for k, v in raw.items() if k in ('4', '6')} if type(raw) is dict else {}
    else:
        allowed = {k: [v] for k, v in primary.items()}
    networks = []
    for value in b.get('resolver_networks', []) if type(b.get('resolver_networks')) is list else []:
        try:
            if type(value) is str and str(ipaddress.ip_network(value, strict=True)) == value:
                networks.append(value)
        except ValueError:
            pass
    return {'primary_ips': primary, 'allowed_ips': allowed, 'node': safe_node(b.get('node')),
            'dns_exact': _addresses(b.get('resolvers')), 'dns_networks': networks,
            'approved_at': redact(a.get('approved_at') or '未记录'), 'file_modified_at': redact(a.get('_file_modified_at'))}


def _current(ident, row, live):
    live = live if type(live) is dict else {}
    if ident == 'native':
        report = live.get('report') if type(live.get('report')) is dict else {}
        proxy = live.get('proxy') if type(live.get('proxy')) is dict else {}
        guard = live.get('guard') if type(live.get('guard')) is dict else {}
        ip = _ip((report.get('observed') or {}).get('exit_ip'))
        exits = {str(ipaddress.ip_address(ip).version): ip} if ip else {}
        items = {x.get('key'): x.get('evidence') or {} for x in report.get('items', []) if type(x) is dict}
        dns = (items.get('dns') or {}).get('remote_probe') or {}
        resolvers = _addresses([x.get('ip') for x in dns.get('resolvers', []) if type(x) is dict])
        return {'exit_ips': exits, 'node': safe_node(row.get('runtime_node')),
                'chains': [], 'resolvers': resolvers, 'gate': proxy.get('gate'),
                'guard_pid': live.get('pid') or (live.get('_listener') or {}).get('pid'),
                'core_pid': None, 'checked_at': guard.get('last_check'),
                'network_at': report.get('at'),
                'dns_at': dns.get('at'), 'errors': _codes(row.get('errors'))}
    net = live.get('last_network') if type(live.get('last_network')) is dict else {}
    obs = live.get('observation') if type(live.get('observation')) is dict else {}
    return {'exit_ips': _ips(net.get('exit_ips')), 'node': safe_node(obs.get('runtime_node', row.get('runtime_node'))),
            'chains': [safe_node(x) for x in net.get('chains', []) if safe_node(x) != '未确认'] if type(net.get('chains')) is list else [],
            'resolvers': _addresses(net.get('resolvers')), 'gate': live.get('gate'),
            'guard_pid': live.get('pid'), 'core_pid': (obs.get('core_identity') or {}).get('pid'),
            'checked_at': live.get('checked_at'), 'network_at': net.get('observed_at'),
            'dns_at': net.get('dns_at'), 'errors': _codes((live.get('decision') or {}).get('reasons'))+_codes(net.get('errors'))}


def _codes(value):
    if type(value) is not list:
        return []
    return [v for v in value if type(v) is str and re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}', v)]


def build_details(ident, row, approval, live, *, now=None, source_stamp=None,
                  source_valid=True, geo_cache=None, sources=None, verified_row=None):
    _id(ident)
    now = time.time() if now is None else now
    row = row if type(row) is dict else {}
    live = live if type(live) is dict else {}
    a = _approval(ident, approval)
    v = verified_row
    if v is not None:
        current = {'exit_ips': _ips(v.get('exit_ips')), 'node': safe_node(v.get('runtime_node')),
                   'chains': [safe_node(x) for x in v['chains'] if safe_node(x)!='未确认'] if type(v.get('chains')) is list else [],
                   'resolvers': _addresses(v.get('resolvers')), 'gate': v.get('gate'),
                   'guard_pid': v.get('guard_pid'), 'core_pid': v.get('core_pid'), 'checked_at': v.get('heartbeat_at'),
                   'network_at': v.get('network_at'), 'dns_at': v.get('dns_at'), 'errors': _codes(v.get('errors'))}
    else:
        current = _current(ident, row, live)
    for key in ('guard_pid', 'core_pid'):
        if type(current.get(key)) is not int or current[key] <= 0:
            current[key] = None
    for key in ('checked_at', 'network_at', 'dns_at'):
        current[key] = stamp(current.get(key))
    if current['gate'] not in ('open', 'closed'):
        current['gate'] = None
    row = dict(row)
    for key in ('heartbeat_ttl', 'network_ttl', 'dns_ttl'):
        if type(row.get(key)) not in (int, float) or not math.isfinite(row[key]):
            row[key] = None
    snapshot_ok = (source_valid is True and row.get('id') == ident and fresh(source_stamp, 15., now)
                   and type(current.get('guard_pid')) is int and current['guard_pid'] == row.get('guard_pid'))
    trusted = snapshot_ok and row.get('binding_ok') is True and row.get('frozen_ok') is True
    hb = fresh(row.get('heartbeat_at'), row.get('heartbeat_ttl'), now)
    net = fresh(row.get('network_at'), row.get('network_ttl'), now)
    dns = fresh(row.get('dns_at'), row.get('dns_ttl'), now)
    flags = {cid: _bool(row.get(key)) for cid, _label, _weight, key in CHECKS if key}
    flags.update(heartbeat_fresh=True if hb else None, network_fresh=True if net else None,
                 dns_fresh=True if dns else None,
                 gate_open=True if current['gate'] == 'open' and row.get('gate') == 'open' else
                 False if current['gate'] == 'closed' or row.get('gate') == 'closed' else None)
    if ident == 'native':
        expected = a['primary_ips']
        exit_match = bool(expected) and current['exit_ips'] == expected
        dns_match = approved_resolvers(current['resolvers'], exact=a['dns_exact'])
        decision = (live.get('report') or {}).get('gate_ok')
    else:
        exit_match = approved_exit_ips(current['exit_ips'], (approval or {}).get('baseline') or {})
        dns_match = approved_resolvers(current['resolvers'], a['dns_networks'], a['dns_exact'])
        decision = (live.get('decision') or {}).get('ok')
    if v is not None:
        decision = v.get('decision_ok')
    flags['exit_approved'] = _combine(flags.get('exit_approved'), exit_match if current['exit_ips'] else None)
    flags['dns_approved'] = _combine(flags.get('dns_approved'), dns_match if current['resolvers'] else None)
    flags['node_ok'] = _combine(flags.get('node_ok'), current['node'] == a['node'] and a['node'] != '未确认')
    flags['decision_ok'] = _combine(flags.get('decision_ok'), _bool(decision))
    # A fresh live negative must not be hidden by the previous (up to 15s old)
    # observer green. These comparisons only affect display, never the guard.
    if v is not None:
        for cid, _, _, key in CHECKS:
            if key: flags[cid] = _combine(flags.get(cid), _bool(v.get(key)))
    elif ident == 'native':
        report = live.get('report') or {}
        items = {x.get('key'): x.get('evidence') or {} for x in report.get('items', []) if type(x) is dict}
        proxy = live.get('proxy') or {}
        for evidence in ((live.get('guard') or {}).get('enabled'), proxy.get('running'), proxy.get('api_ok')):
            flags['guard_online'] = _combine(flags.get('guard_online'), _bool(evidence))
        flags['tls_reachable'] = _combine(flags.get('tls_reachable'), _bool((items.get('chain') or {}).get('verified')))
        flags['dns_reachable'] = _combine(flags.get('dns_reachable'), _bool(report.get('dns_ok')))
        chain = _combine(_bool((items.get('chain') or {}).get('verified')),
                         _bool((items.get('tun') or {}).get('chain_matches')))
        flags['chain_ok'] = _combine(flags.get('chain_ok'), chain)
    else:
        proof = live.get('last_network') or {}
        for source_key, cid in (('probe_ok', 'tls_reachable'), ('dns_ok', 'dns_reachable')):
            flags[cid] = _combine(flags.get(cid), _bool(proof.get(source_key)))
        for source_key in ('running', 'api_ok'):
            flags['guard_online'] = _combine(flags.get('guard_online'), _bool(live.get(source_key)))
        expected_core = (approval.get('baseline') or {}).get('core_identity')
        seen_core = (live.get('observation') or {}).get('core_identity')
        core_match = None
        if type(expected_core) is dict and type(seen_core) is dict:
            keys_present = all(type(c.get('pid')) is int and type(c.get('created')) in (int, float)
                               and type(c.get('exe')) is str and bool(c['exe']) for c in (expected_core, seen_core))
            if keys_present:
                core_match = (all(seen_core[k] == expected_core[k] for k in ('pid', 'created'))
                              and canonical(seen_core['exe']) == canonical(expected_core['exe']))
        flags['identity_ports'] = _combine(flags.get('identity_ports'), core_match)
        tag = live.get('guard')
        flags['identity_ports'] = _combine(flags.get('identity_ports'),
                                 tag == {'sandbox1': 'B-only', 'sandbox2': 'C-only', 'sandbox3': 'D-only'}[ident]
                                 if type(tag) is str else None)
        chain = proof.get('chains')
        flags['chain_ok'] = _combine(flags.get('chain_ok'),
                           a['node'] in chain if type(chain) is list else None)
        base_hashes = (approval.get('baseline') or {}).get('fingerprints')
        seen_hashes = (live.get('observation') or {}).get('fingerprints')
        if type(base_hashes) is dict and base_hashes:
            flags['frozen_files'] = _combine(flags.get('frozen_files'),
                                  base_hashes == seen_hashes if type(seen_hashes) is dict else None)
        reasons = _codes((live.get('decision') or {}).get('reasons'))
        if 'fingerprints.content_drift' in reasons or 'fingerprints.keys_drift' in reasons:
            flags['frozen_files'] = False
        if 'core_identity.drift' in reasons:
            flags['identity_ports'] = False
    hb = hb and fresh(stamp(current['checked_at']), row.get('heartbeat_ttl'), now)
    net = net and fresh(stamp(current['network_at']), row.get('network_ttl'), now)
    dns = dns and fresh(stamp(current['dns_at']), row.get('dns_ttl'), now)
    flags.update(heartbeat_fresh=True if hb else None, network_fresh=True if net else None,
                 dns_fresh=True if dns else None)
    trusted = (snapshot_ok and flags.get('identity_ports') is True
               and flags.get('frozen_files') is True and flags.get('guard_online') is True)
    checks = []
    for cid, label, weight, _key in CHECKS:
        value = flags.get(cid)
        available = snapshot_ok
        if cid not in ('guard_online', 'identity_ports', 'frozen_files'):
            available = available and trusted
        if cid in ('tls_reachable', 'exit_approved', 'chain_ok', 'node_ok'):
            available = available and net
        if cid in ('dns_reachable', 'dns_approved'):
            available = available and dns
        if not available or value is None:
            status, color = 'unknown', 'amber'
            detail = '未确认：来源缺失、过期、代际不符，或该项证据不足；不沿用旧绿色。'
        elif value:
            status, color, detail = 'pass', 'green', '本轮证据通过。'
        else:
            status, color = 'fail', 'amber' if cid == 'gate_open' else 'red'
            detail = '守护正在保护关闸，不强制放行。' if cid == 'gate_open' else '本轮明确未通过；查看批准/当前对比和错误码。'
        checks.append({'id': cid, 'label': label, 'weight': weight, 'status': status, 'color': color,
                       'detail': detail, 'source': '只读观察者当前证据 + 本实例状态接口'})
    passed = sum(x['weight'] for x in checks if x['status'] == 'pass')
    failed = sum(x['weight'] for x in checks if x['status'] == 'fail')
    unknown = sum(x['weight'] for x in checks if x['status'] == 'unknown')
    summary = {'score': passed, 'coverage_percent': passed+failed, 'known_pass_weight': passed,
               'known_fail_weight': failed, 'unknown_weight': unknown,
               'decision': '通过' if passed == 100 else '有未通过项' if failed else '证据不完整'}
    by_id = {x['id']: x for x in checks}
    def field(label, approved, actual, check_id, detail=''):
        check = by_id[check_id]
        return {'label': label, 'approved': _fmt(approved), 'current': _fmt(actual),
                'status': check['status'], 'color': check['color'], 'detail': detail or check['detail'],
                'source': check['source']}
    fields = [
        field('出口 IP（精确批准名单）', a['allowed_ips'], current['exit_ips'], 'exit_approved', '原主地址保留；多IP是逐个精确批准，不代表整网段或同ASN获批。'),
        field('原主出口 IP', a['primary_ips'], current['exit_ips'], 'exit_approved', '主地址与当前可能不同；是否通过以完整批准名单为准。'),
        field('出口节点', a['node'], current['node'], 'node_ok'),
        field('DNS 精确地址 / 批准网络', a['dns_networks'] or a['dns_exact'], current['resolvers'], 'dns_approved'),
        field('专用入口实链', a['node'], current['chains'] or '未取得链证据', 'chain_ok'),
        field('闸门状态', 'open 且所有硬条件通过', current['gate'], 'gate_open'),
        field('守护 PID / 核心 PID', '本实例精确程序与端口归属', [current['guard_pid'], current['core_pid']], 'identity_ports'),
        field('守护最后检查', f'允许年龄 ≤ {row.get("heartbeat_ttl", "未知")} 秒', _iso(current['checked_at']), 'heartbeat_fresh'),
        field('出口 / 网络证明时间', f'允许年龄 ≤ {row.get("network_ttl", "未知")} 秒', _iso(current['network_at']), 'network_fresh'),
        field('DNS 证明时间', f'允许年龄 ≤ {row.get("dns_ttl", "未知")} 秒', _iso(current['dns_at']), 'dns_fresh'),
        field('保护文件 / 批准快照', '与已冻结批准完全一致', row.get('frozen_ok'), 'frozen_files'),
    ]
    geo = {}
    wanted = {v for values in a['allowed_ips'].values() for v in values} | set(current['exit_ips'].values())
    for ip in wanted:
        entry = (geo_cache or {}).get(ip)
        if type(entry) is dict:
            geo[ip] = {k: redact(entry[k], 200)
                       for k in ('country', 'region', 'city', 'asn', 'as_name', 'org', 'fetched_at')
                       if type(entry.get(k)) is str or (k in ('asn', 'fetched_at') and type(entry.get(k)) in (int, float))}
    notes = ['本地检查通过分：14项权重合计100；通过项加分，失败项不加分，未知项不加分且降低覆盖率。',
             '这不是平台风控分、封号概率、账号可用性或长期稳定保证；不能据高分绕过安全启动器。',
             '绿=本轮通过；红=明确未通过；黄=未确认/过期，或守护正确保护关闸。',
             '地理/ASN是已有第三方缓存，保留查询时间；同网段、同ASN、同城市均不能证明同机房。',
             '所有详情与日志只读；此处没有批准IP、修改DNS、切节点或强制开闸按钮。']
    if not snapshot_ok:
        notes.insert(0, '当前采集/守护归属未确认：下列旧值仅供排查，不作为当前健康证明。')
    return {'id': ident, 'title': NAMES[ident]+' · 环境详情', 'generated_at': _iso(now),
            'source_time': _iso(source_stamp),
            'source_age_seconds': max(0., now-source_stamp) if type(source_stamp) in (int, float) else None,
            'summary': summary, 'fields': fields, 'checks': checks, 'approval': a, 'current': current,
            'geo': geo, 'notes': notes, 'sources': [redact(x, 500) for x in (sources or [])]}


def build_verified_details(ident, row, approval, current, *, source_valid=True, **kw):
    # Independent reads must belong to the same approved file and both OS generations.
    same = type(row) is dict and type(current) is dict and row.get('id') == current.get('id') == ident
    for key in ('guard_pid', 'guard_created', 'core_pid', 'core_created'):
        value = row.get(key)
        okay = type(value) is int if key.endswith('pid') else type(value) in (float, int)
        same = same and okay and value > 0 and current.get(key) == value
    h = row.get('approval_sha256')
    same = same and type(h) is str and re.fullmatch('[0-9a-f]{64}',h) and current.get('approval_sha256') == h
    return build_details(ident,row,approval,{},verified_row=current,source_valid=bool(source_valid and same),**kw)


def load_verified_row(ident, approval_hash):
    import psutil
    from collector import Collector, REGISTRY as collector_registry
    c = Collector()
    if c.approved_digest(ident) != approval_hash: raise ValueError('Approval changed during read')
    listeners = psutil.net_connections('tcp')
    v = c._native(listeners) if ident == 'native' else c._sandbox(ident,listeners)
    v['approval_sha256'] = c.approved_digest(ident)
    v['frozen_ok'] = v.get('frozen_ok') is True and collector_registry.read_bytes() == c.registry_raw
    return v


def load_details(ident):
    _id(ident)
    now = time.time()
    sources, errors = [], []
    reg = json.loads(REGISTRY.read_text(encoding='utf-8-sig'))
    targets = {x['id']: x for x in reg['instances']}
    target = targets[ident]
    if ident != 'native' and target['ports']['guard_status'] != PORTS[ident]:
        raise ValueError('Registered guard status port differs from approved detail binding')
    approval_path = NATIVE_APPROVAL if ident == 'native' else Path(target['guard_spec'])
    approval_bytes = approval_path.read_bytes()
    approval = json.loads(approval_bytes)
    approval['_file_modified_at'] = _iso(approval_path.stat().st_mtime)
    sources.append(str(approval_path))
    try:
        document = json.loads((ROOT/'state.json').read_text(encoding='utf-8-sig'))
    except (OSError, ValueError):
        document = {}
        errors.append('观察者快照不可读。')
    source_valid = (document.get('schema') == 'claude-fuse-monitor/1'
                    and type(document.get('seq')) is int and document['seq'] > 0)
    row = (document.get('instances') or {}).get(ident) or {}
    sources.append(str(ROOT/'state.json'))
    live = {}
    try:
        live = load_verified_row(ident, hashlib.sha256(approval_bytes).hexdigest())
    except Exception as error:
        source_valid = False
        errors.append('本实例状态接口未确认（'+type(error).__name__+'）。')
    sources.append(f'http://127.0.0.1:{PORTS[ident]}/state')
    try:
        cache = json.loads((ROOT/'state/ip-geo-cache.json').read_text(encoding='utf-8-sig'))
        cache = cache.get('ips', cache)
    except (OSError, ValueError):
        cache = {}
    now = time.time()  # Use the end of bounded reads, not a pre-I/O green timestamp.
    result = build_verified_details(ident, row, approval, live, now=now, source_stamp=document.get('sampled_at'),
                           source_valid=source_valid, geo_cache=cache, sources=sources)
    result['notes'] = errors+result['notes']
    return result


EVENT_LABELS = {
    'exit_ip_changed': '出口 IP 变化', 'exit_unobservable': '出口暂不可观测 / 探测恢复',
    'gate_closed': '保护关闸', 'gate_opened': '检查通过后恢复放行', 'manual_note': '人工批准 / 维护补记',
    'resolver_set_changed': 'DNS 解析器轮换', 'dns_outside_approval': 'DNS 超出批准范围',
    'dns_approved_again': 'DNS 回到批准范围', 'node_changed': '节点观测变化',
    'guard_restarted': '守护代际变化', 'probe_failed': '网络探测失败', 'probe_recovered': '网络探测恢复',
    'binding_lost': '监听 / 程序归属未确认', 'binding_restored': '监听 / 程序归属恢复',
    'frozen_files_changed': '保护文件或批准快照变化', 'frozen_files_restored': '保护文件快照恢复一致',
    'context_snapshot': '本实例环境快照', 'instance_first_seen': '首次观测本实例',
    'observer_gap': '观察者采集中断', 'observer_started': '观察者开始记录',
    'exit_region_changed': '出口归属变化', 'geo_annotation': '出口归属补查',
}


def _snapshot(value):
    value = value if type(value) is dict else {}
    return {'node': safe_node(value.get('node')), 'exit_ips': _ips(value.get('exit_ips')),
            'resolvers': _addresses(value.get('resolvers')), 'gate': value.get('gate') if value.get('gate') in ('open', 'closed') else '未确认',
            'guard_pid': value.get('guard_pid') if type(value.get('guard_pid')) is int else None,
            'errors': _codes(value.get('errors'))}


def _change_value(kind, value):
    # Event-specific primitive projection; never recurse into raw before/after.
    if kind == 'guard_restarted':
        if type(value) is dict:
            return {k: value[k] for k in ('pid', 'created')
                    if type(value.get(k)) in (int, float) and math.isfinite(value[k])}
        if type(value) in (list, tuple) and len(value) == 2:
            return list(value) if all(type(v) in (int, float) and math.isfinite(v) for v in value) else None
    if type(value) is bool:
        return value
    if type(value) in (int, float) and math.isfinite(value):
        return value
    if type(value) is str and value in ('open', 'closed', 'unknown', 'pass', 'fail', 'green', 'amber', 'red'):
        return value
    return None


def _log_event(ident, event, category):
    e = event if type(event) is dict else {}
    kind = e.get('kind')
    if type(kind) is not str:
        return None
    detail = e.get('detail') if type(e.get('detail')) is dict else {}
    if kind == 'context_snapshot':
        row = (detail.get('instances') or {}).get(ident)
        if type(row) is not dict:
            return None
        text = _fmt(_snapshot(row))
    elif e.get('instance') == ident:
        if kind == 'manual_note':
            text = redact(detail.get('text', '人工记录无正文'))
        elif kind == 'instance_first_seen':
            text = _fmt(_snapshot(e.get('after')))
        elif kind in ('exit_ip_changed', 'exit_unobservable'):
            text = '原观测：'+_fmt(_ips(e.get('before')))+'\n新观测：'+_fmt(_ips(e.get('after')))
            if kind == 'exit_unobservable':
                text += '\n单边空值是观测缺失/恢复，不等于已证换地址。'
            if detail.get('scope'):
                text += '\n本地归属变化分类：'+redact(detail['scope'], 100)+'；不是平台风险结论。'
        elif kind in ('resolver_set_changed', 'dns_outside_approval', 'dns_approved_again'):
            text = _fmt({k: _addresses(detail[k]) for k in ('added', 'removed', 'after') if type(detail.get(k)) is list})
            if not text or text == '未确认 / 无记录':
                text = '原：'+_fmt(_addresses(e.get('before')))+'\n现：'+_fmt(_addresses(e.get('after')))
        elif kind == 'node_changed':
            text = safe_node(e.get('before'))+' → '+safe_node(e.get('after'))+'；单边未确认不证明换到了另一节点。'
        else:
            allowed = {k: redact(detail[k], 100) for k in ('scope', 'risk') if type(detail.get(k)) is str}
            if _codes(detail.get('reasons')):
                allowed['reasons'] = _codes(detail['reasons'])
            if type(detail.get('gap_seconds')) in (int, float):
                allowed['gap_seconds'] = detail['gap_seconds']
            text = _fmt(allowed) if allowed else '状态：'+_fmt(_change_value(kind, e.get('before')))+' → '+_fmt(_change_value(kind, e.get('after')))
    elif e.get('instance') is None and kind in ('observer_gap', 'observer_started'):
        text = '公共观察者事件，仅影响观测覆盖。'+_fmt({k: redact(detail[k], 100) for k in ('gap_seconds', 'from', 'to') if type(detail.get(k)) in (str, int, float)})
    else:
        return None
    color = 'green' if kind in ('gate_opened', 'probe_recovered', 'dns_approved_again', 'binding_restored', 'frozen_files_restored') else 'amber'
    if kind in ('dns_outside_approval', 'binding_lost', 'frozen_files_changed'):
        color = 'red'
    return {'at': redact(e.get('at') or _iso(e.get('ts')), 80), 'kind': redact(kind or 'unknown', 80),
            'summary': EVENT_LABELS.get(kind, redact(kind or '未分类事件', 80)), 'color': color,
            'source': redact(e.get('_source') or category, 500), 'detail': redact(text),
            '_sort': e.get('ts') if type(e.get('ts')) in (int, float) else stamp(e.get('at')) or 0}


def logs_from_events(ident, env_events, *, guard_events=None, start_events=None, limit=500, category='all', scope=None, sources=None, errors=None):
    _id(ident)
    if category not in CATEGORIES or type(limit) is not int or not 1 <= limit <= 2000:
        raise ValueError('Invalid bounded log query')
    rows = []
    if category in ('all', 'environment'):
        for event in env_events:
            item = _log_event(ident, event, 'environment')
            if item:
                rows.append(item)
    if category in ('all', 'guard'):
        for event in guard_events or []:
            if event.get('instance', ident) != ident:
                continue
            decision = event.get('decision') if type(event.get('decision')) is dict else {}
            gate = event.get('gate') if event.get('gate') in ('open', 'closed') else '未确认'
            reasons = _codes(decision.get('reasons') or event.get('errors'))
            rows.append({'at': redact(event.get('at') or '未确认', 80), 'kind': 'guard_decision',
                         'summary': '守护判定：'+('放行' if gate == 'open' else '保护关闸' if gate == 'closed' else '未确认'),
                         'color': 'green' if gate == 'open' and decision.get('ok') is True else 'amber',
                         'source': redact(event.get('_source') or 'guard', 500),
                         'detail': '闸门：'+gate+'\n原因码：'+_fmt(reasons), '_sort': stamp(event.get('at')) or 0})
    if category in ('all', 'start'):
        for event in start_events or []:
            r = event.get('result') if type(event.get('result')) is dict else {}
            if r.get('instance_id') != ident:
                continue
            status = r.get('status') if r.get('status') in ('started', 'already_running', 'blocked', 'unknown', 'busy') else 'unknown'
            rows.append({'at': redact(event.get('at') or '未确认', 80), 'kind': 'safe_start',
                         'summary': '按规范安全启动：'+status,
                         'color': 'green' if status in ('started', 'already_running') else 'amber',
                         'source': redact(event.get('_source') or 'start', 500), 'detail': redact(r.get('message') or '无说明'),
                         '_sort': stamp(event.get('at')) or 0})
    rows.sort(key=lambda x: x['_sort'], reverse=True)
    total = len(rows)
    events = [{k: v for k, v in x.items() if k != '_sort'} for x in rows[:limit]]
    return {'id': ident, 'title': NAMES[ident]+' · 实例日志', 'generated_at': _iso(time.time()),
            'events': events, 'total_matches': total, 'limit': limit, 'truncated': total > limit,
            'scope': redact(scope, 2000) if type(scope) is str else '所提供事件范围；不是未读取历史的总数。',
            'sources': [redact(x, 500) for x in sources if type(x) is str] if type(sources) is list else [],
            'errors': [redact(x, 500) for x in errors if type(x) is str] if type(errors) is list else []}


def _read_log(path, cap, errors):
    rows = []
    try:
        size = path.stat().st_size
        if path.suffix.casefold() == '.json':
            if size > cap:
                errors.append(path.name+'：单条JSON超过读取上限，未截断伪解析。')
                return []
            value = json.loads(path.read_text(encoding='utf-8-sig'))
            if type(value) is dict:
                value['_source'] = str(path)
                return [value]
            errors.append(path.name+'：单条JSON不是对象。')
            return []
        with path.open('rb') as handle:
            if size > cap:
                handle.seek(size-cap)
                handle.readline()
                errors.append(path.name+'：仅读取末尾片段。')
            for raw in handle:
                if not raw.strip():
                    continue
                try:
                    row = json.loads(raw.decode('utf-8-sig'))
                    if type(row) is dict:
                        row['_source'] = str(path)
                        rows.append(row)
                except (UnicodeError, ValueError):
                    errors.append(path.name+'：忽略无法解析的记录。')
    except (OSError, ValueError) as error:
        errors.append(path.name+'：'+type(error).__name__)
    return rows


def load_logs(ident, limit=500, category='all'):
    _id(ident)
    if category not in CATEGORIES or type(limit) is not int or not 1 <= limit <= 2000:
        raise ValueError('Invalid bounded log query')
    env, guards, starts, sources, errors = [], [], [], [], []
    if category in ('all', 'environment'):
        for path in sorted((ROOT/'logs').glob('claude-env-*.jsonl'))[-7:]:
            env.extend(_read_log(path, 8*1024*1024, errors))
            sources.append(str(path))
    if category in ('all', 'guard'):
        if ident == 'native':
            # Use the observer's whitelisted native guard evidence, not raw app,
            # authentication or settings logs.
            path = ROOT/'logs/heartbeat.jsonl'
            for event in _read_log(path, 2*1024*1024, errors):
                r = (event.get('instances') or {}).get(ident)
                if type(r) is dict:
                    guards.append({'instance': ident, 'at': event.get('at'), 'gate': r.get('gate'),
                                   'decision': {'ok': r.get('decision_ok'), 'reasons': _codes(r.get('errors'))}, '_source': str(path)})
        else:
            reg = json.loads(REGISTRY.read_text(encoding='utf-8-sig'))
            target = next(x for x in reg['instances'] if x['id'] == ident)
            path = Path(target['guard_control']).parent/'state/events.jsonl'
            guards = _read_log(path, 2*1024*1024, errors)
        sources.append(str(path))
    if category in ('all', 'start'):
        paths = sorted((ROOT/'logs/safe-start').glob('*-'+ident+'-*.json'))[-100:]
        for path in paths:
            starts.extend(_read_log(path, 16384, errors))
        sources.extend(str(p) for p in paths)
    return logs_from_events(ident, env, guard_events=guards, start_events=starts,
                            limit=limit, category=category,
                            scope='环境：最近7个按日文件（每文件最多8MB）；守护：末尾2MB；安全启动：最近100个本实例记录。总匹配数仅指该读取范围。',
                            sources=sources, errors=list(dict.fromkeys(errors)))
