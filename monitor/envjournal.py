"""Claude 环境变动日志（只读观察者侧，追加式）。

只写本目录 logs/ 与 state/；不读取账号、聊天或凭据，不改任何生产配置。
记录：出口 IP、DNS 解析器集合、节点、闸门开关、守护进程代际、保护文件、
绑定丢失、探测失败/恢复、采集中断，以及每15分钟一次的环境快照。
"""
from __future__ import annotations
import datetime as dt
import json
import math
import os
import pathlib
import re
import time

ROOT = pathlib.Path(__file__).resolve().parent
PREFIX = 'claude-env-'
SNAPSHOT_EVERY_SECONDS = 900.0
GAP_SECONDS = 60.0
RESOLVER_LOG_INTERVAL = 1800.0
MAX_PLAUSIBLE_GAP = 7 * 86400
GEO_TTL = 30 * 86400
KEEP_DAYS = 365
RECENT_LIMIT = 100
_CODE = re.compile(r'[A-Za-z0-9_.:\-]{1,80}\Z')
_FIELDS = ('node', 'exit_ips', 'resolvers', 'gate', 'guard_pid', 'guard_created',
           'probe_ok', 'dns_ok', 'dns_approved', 'binding_ok', 'frozen_ok', 'errors')


def _num(value):
    return type(value) in (int, float) and math.isfinite(value)


def _local(ts):
    """Windows 上 fromtimestamp 对 1970 初期的极小值会抛 OSError，这里给纯算术回退。"""
    try:
        return dt.datetime.fromtimestamp(ts).astimezone()
    except (OSError, OverflowError, ValueError):
        return (dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=ts)).astimezone()


def _iso(ts):
    return _local(ts).isoformat(timespec='seconds')


def _day(ts):
    return _local(ts).strftime('%Y-%m-%d')


def _codes(value):
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        if isinstance(item, str) and _CODE.fullmatch(item) and item not in out:
            out.append(item)
    return out[:12]


def ip_family(ip):
    return '6' if isinstance(ip, str) and ':' in ip else '4'


def same_prefix(a, b):
    """是否同一地址池前缀：IPv4 看 /24，IPv6 看 /48。"""
    if not (isinstance(a, str) and isinstance(b, str)) or ip_family(a) != ip_family(b):
        return False
    if ip_family(a) == '6':
        return ':'.join(a.lower().split(':')[:3]) == ':'.join(b.lower().split(':')[:3])
    pa, pb = a.split('.'), b.split('.')
    return len(pa) == 4 and len(pb) == 4 and pa[:3] == pb[:3]


def classify_geo(before, after):
    """按国家/ASN 判定这次换地址的性质与风险等级。"""
    ok = isinstance(before, dict) and isinstance(after, dict) and before.get('ok') and after.get('ok')
    if not ok:
        return {'scope': 'unknown', 'risk': 'unknown', 'reasons': ['geo_missing'], 'asn': None, 'country': None}
    cb, ca = str(before.get('country_code') or ''), str(after.get('country_code') or '')
    ab, aa = str(before.get('asn') or ''), str(after.get('asn') or '')
    reasons = []
    if cb and ca and cb != ca:
        scope, risk = 'cross_country', 'high'
        reasons.append('country:%s->%s' % (cb, ca))
    elif ab and aa and ab != aa:
        scope, risk = 'cross_asn_same_country', 'medium'
        reasons.append('asn:%s->%s' % (ab, aa))
    else:
        scope, risk = 'same_asn_same_country', 'low'
    if ab and aa and ab == aa:
        reasons.append('same_asn:' + ab)
    if cb and ca and cb == ca:
        reasons.append('same_country:' + cb)
    return {'scope': scope, 'risk': risk, 'reasons': reasons, 'asn': aa or ab or None, 'country': ca or cb or None}


def load_geo_cache(path, now=None, ttl=GEO_TTL):
    """只读缓存，绝不联网。过期的条目忽略。"""
    data = _load(path)
    items = data.get('ips') if isinstance(data.get('ips'), dict) else data
    now = time.time() if now is None else float(now)
    out = {}
    if isinstance(items, dict):
        for ip, meta in items.items():
            if not isinstance(meta, dict) or not meta.get('ok'):
                continue
            fetched = meta.get('fetched_at')
            if _num(fetched) and now - fetched > ttl:
                continue
            out[str(ip)] = meta
    return out


def env_row(row):
    """只取白名单字段；任何未知文本都不落盘。"""
    row = row if isinstance(row, dict) else {}
    ips = row.get('exit_ips')
    ips = {str(k): str(v) for k, v in ips.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(ips, dict) else {}
    resolvers = row.get('resolvers')
    resolvers = sorted({x for x in resolvers if isinstance(x, str)}) if isinstance(resolvers, list) else []
    return {
        'node': row.get('runtime_node') if isinstance(row.get('runtime_node'), str) else None,
        'exit_ips': dict(sorted(ips.items())),
        'resolvers': resolvers,
        'gate': row.get('gate') if row.get('gate') in ('open', 'closed') else None,
        'guard_pid': row.get('guard_pid') if type(row.get('guard_pid')) is int else None,
        'guard_created': row.get('guard_created') if _num(row.get('guard_created')) else None,
        'probe_ok': row.get('probe_ok') is True,
        'dns_ok': row.get('dns_ok') is True,
        'dns_approved': row.get('dns_approved') is True,
        'binding_ok': row.get('binding_ok') is True,
        'frozen_ok': row.get('frozen_ok') is True,
        'errors': _codes(row.get('errors')),
    }


def _eid(ts, kind, instance=None):
    return '%d:%s:%s' % (int(round(float(ts) * 1000)), kind, instance or '-')


def _event(ts, seq, kind, instance=None, before=None, after=None, detail=None):
    item = {'at': _iso(ts), 'ts': round(ts, 3), 'seq': seq, 'kind': kind, 'eid': _eid(ts, kind, instance)}
    if instance is not None:
        item['instance'] = instance
    if before is not None:
        item['before'] = before
    if after is not None:
        item['after'] = after
    if detail is not None:
        item['detail'] = detail
    return item


def diff_env(previous, current, geo=None):
    """对比上一份快照与本份快照，返回事件列表（不含 observer 级事件）。"""
    events = []
    geo = geo if isinstance(geo, dict) else {}
    for instance in current:
        now = current[instance]
        before = previous.get(instance)
        if before is None:
            context = {k: v for k, v in now.items() if not k.startswith('_') and k not in ('exit_since', 'exit_changes')}
            events.append(_event(now['_ts'], now['_seq'], 'instance_first_seen', instance, after=context))
            continue
        if before.get('exit_ips') != now['exit_ips']:
            old_ips, new_ips = before.get('exit_ips') or {}, now['exit_ips']
            if not old_ips or not new_ips:
                # 观测失败不是换地址：不重置驻留计时，也不计入抖动次数
                events.append(_event(now['_ts'], now['_seq'], 'exit_unobservable', instance,
                                     before=old_ips, after=new_ips))
                now['_exit_changes'] = before.get('exit_changes') or []
                now['_exit_since'] = before.get('exit_since')
            else:
                old_ip = next(iter(old_ips.values()), None)
                new_ip = next(iter(new_ips.values()), None)
                old_meta, new_meta = geo.get(old_ip), geo.get(new_ip)
                since = before.get('exit_since')
                recent = [t for t in (before.get('exit_changes') or []) if _num(t) and now['_ts'] - t <= 86400]
                recent.append(now['_ts'])
                cls = classify_geo(old_meta, new_meta)
                detail = {'from_ip': old_ip, 'to_ip': new_ip,
                          'family_changed': sorted(old_ips) != sorted(new_ips),
                          'same_prefix': same_prefix(old_ip, new_ip),
                          'dwell_seconds': round(now['_ts'] - since, 1) if _num(since) else None,
                          'changes_24h': len(recent),
                          'scope': cls['scope'], 'risk': cls['risk'], 'reasons': cls['reasons']}
                if cls['scope'] == 'unknown':
                    detail['geo_pending'] = True
                keep = ('country', 'country_code', 'region', 'city', 'asn', 'as_name', 'org')
                if isinstance(old_meta, dict):
                    detail['geo_before'] = {k: old_meta.get(k) for k in keep}
                if isinstance(new_meta, dict):
                    detail['geo_after'] = {k: new_meta.get(k) for k in keep}
                now['_exit_changes'] = recent
                now['_exit_since'] = now['_ts']
                events.append(_event(now['_ts'], now['_seq'], 'exit_ip_changed', instance,
                                     before=old_ips, after=new_ips, detail=detail))
                if cls['scope'] in ('cross_asn_same_country', 'cross_country'):
                    events.append(_event(now['_ts'], now['_seq'], 'exit_region_changed', instance,
                                         detail={'scope': cls['scope'], 'risk': cls['risk'],
                                                 'reasons': cls['reasons'], 'from_ip': old_ip, 'to_ip': new_ip,
                                                 'detected_by': 'observer_cache'}))
        else:
            now['_exit_changes'] = before.get('exit_changes') or []
            now['_exit_since'] = before.get('exit_since')
        if set(before.get('resolvers') or []) != set(now['resolvers']):
            old, new = set(before.get('resolvers') or []), set(now['resolvers'])
            outside = now['dns_ok'] and not now['dns_approved']
            was_outside = before.get('dns_ok') and not before.get('dns_approved')
            last = before.get('_last_resolver_log')
            due = outside != was_outside or not _num(last) or (now['_ts'] - last) >= RESOLVER_LOG_INTERVAL
            if due:
                now['_last_resolver_log'] = now['_ts']
                events.append(_event(now['_ts'], now['_seq'], 'resolver_set_changed', instance,
                                     before=sorted(old), after=now['resolvers'],
                                     detail={'added': sorted(new - old), 'removed': sorted(old - new),
                                             'coalesced_seconds': RESOLVER_LOG_INTERVAL}))
        else:
            now['_last_resolver_log'] = before.get('_last_resolver_log')
        if before.get('node') != now['node']:
            events.append(_event(now['_ts'], now['_seq'], 'node_changed', instance,
                                 before=before.get('node'), after=now['node']))
        if before.get('gate') != now['gate']:
            kind = 'gate_opened' if now['gate'] == 'open' else 'gate_closed'
            events.append(_event(now['_ts'], now['_seq'], kind, instance,
                                 before=before.get('gate'), after=now['gate']))
        old_guard = (before.get('guard_pid'), before.get('guard_created'))
        new_guard = (now['guard_pid'], now['guard_created'])
        if old_guard != new_guard:
            events.append(_event(now['_ts'], now['_seq'], 'guard_restarted', instance,
                                 before={'pid': old_guard[0], 'created': old_guard[1]},
                                 after={'pid': new_guard[0], 'created': new_guard[1]}))
        if before.get('binding_ok') is not now['binding_ok']:
            kind = 'binding_restored' if now['binding_ok'] else 'binding_lost'
            events.append(_event(now['_ts'], now['_seq'], kind, instance))
        if before.get('frozen_ok') is not now['frozen_ok']:
            kind = 'frozen_files_restored' if now['frozen_ok'] else 'frozen_files_changed'
            events.append(_event(now['_ts'], now['_seq'], kind, instance))
        outside = now['dns_ok'] and not now['dns_approved']
        was_outside = before.get('dns_ok') and not before.get('dns_approved')
        if outside != was_outside:
            kind = 'dns_outside_approval' if outside else 'dns_approved_again'
            events.append(_event(now['_ts'], now['_seq'], kind, instance))
        if before.get('probe_ok') and not now['probe_ok']:
            events.append(_event(now['_ts'], now['_seq'], 'probe_failed', instance,
                                 after={'errors': now['errors']}))
        elif (not before.get('probe_ok')) and now['probe_ok']:
            since = before.get('_failed_since')
            detail = {'failed_seconds': round(now['_ts'] - since, 1)} if _num(since) else {}
            events.append(_event(now['_ts'], now['_seq'], 'probe_recovered', instance, detail=detail))
    return events


def _load(path):
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _atomic(path, value):
    path = pathlib.Path(path)
    tmp = path.with_name(path.name + '.new')
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False), encoding='utf-8')
    os.replace(tmp, path)


def _append(log_dir, ts, events):
    if not events:
        return 0
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / (PREFIX + _day(ts) + '.jsonl')
    with path.open('a', encoding='utf-8', newline='\n') as handle:
        for item in events:
            handle.write(json.dumps(item, ensure_ascii=False) + '\n')
    return len(events)


def prune(log_dir, now, keep_days=KEEP_DAYS):
    """只删除匹配本日志命名且超期的日文件；不碰其他文件。"""
    log_dir = pathlib.Path(log_dir)
    if not log_dir.is_dir():
        return []
    limit = _local(now).date() - dt.timedelta(days=keep_days)
    removed = []
    for path in log_dir.glob(PREFIX + '*.jsonl'):
        raw = path.name[len(PREFIX):-len('.jsonl')]
        try:
            day = dt.date.fromisoformat(raw)
        except ValueError:
            continue
        if day < limit:
            try:
                path.unlink()
                removed.append(path.name)
            except OSError:
                pass
    return removed


def record(document, now=None, log_dir=None, state_path=None, geo=None, geo_cache_path=None):
    """把一份观察快照并入日志。返回本次新增事件（供测试/自检）。

    geo 为 ip→归属 的只读缓存；不传则自动读 state 目录旁的 ip-geo-cache.json。
    本函数绝不联网。
    """
    log_dir = pathlib.Path(log_dir) if log_dir else ROOT / 'logs'
    state_path = pathlib.Path(state_path) if state_path else ROOT / 'state' / 'env-journal-state.json'
    document = document if isinstance(document, dict) else {}
    ts = document.get('sampled_at')
    ts = float(ts) if _num(ts) else (time.time() if now is None else float(now))
    seq = document.get('seq') if type(document.get('seq')) is int else 0
    if geo is None:
        geo = load_geo_cache(geo_cache_path or (state_path.parent / 'ip-geo-cache.json'), now=ts)
    previous = _load(state_path)
    prev_instances = previous.get('instances') if isinstance(previous.get('instances'), dict) else {}
    current = {}
    for instance, row in (document.get('instances') or {}).items():
        if not isinstance(instance, str):
            continue
        clean = env_row(row)
        clean['_ts'] = ts
        clean['_seq'] = seq
        clean['_failed_since'] = prev_instances.get(instance, {}).get('_failed_since')
        clean['_last_resolver_log'] = prev_instances.get(instance, {}).get('_last_resolver_log')
        clean['_exit_since'] = prev_instances.get(instance, {}).get('exit_since')
        clean['_exit_changes'] = prev_instances.get(instance, {}).get('exit_changes') or []
        if instance not in prev_instances:
            clean['_last_resolver_log'] = ts
            clean['_exit_since'] = ts
            clean['_exit_changes'] = []
        if clean['probe_ok']:
            clean['_failed_since'] = None
        elif clean['_failed_since'] is None:
            clean['_failed_since'] = ts
        current[instance] = clean
    events = []
    if not previous:
        events.append(_event(ts, seq, 'observer_started', detail={'note': '环境变动日志首次建立'}))
    last_sample = previous.get('last_sampled_at')
    if _num(last_sample):
        gap = ts - last_sample
        if gap > MAX_PLAUSIBLE_GAP:
            events.append(_event(ts, seq, 'state_jump_ignored',
                                 detail={'gap_seconds': round(gap, 1), 'from': _iso(last_sample), 'to': _iso(ts),
                                         'note': '间隔超过7天或时钟跳变，不作为真实中断统计'}))
        elif gap > GAP_SECONDS:
            events.append(_event(ts, seq, 'observer_gap',
                                 detail={'gap_seconds': round(gap, 1), 'from': _iso(last_sample), 'to': _iso(ts)}))
    events.extend(diff_env(prev_instances, current, geo=geo))
    last_snapshot = previous.get('last_snapshot_at')
    if not _num(last_snapshot) or ts - last_snapshot >= SNAPSHOT_EVERY_SECONDS:
        snapshot = {k: {f: v[f] for f in _FIELDS} for k, v in current.items()}
        events.append(_event(ts, seq, 'context_snapshot', detail={'instances': snapshot}))
        last_snapshot = ts
    state = {'schema': 'claude-env-journal/1', 'last_sampled_at': ts, 'last_seq': seq,
             'last_snapshot_at': last_snapshot,
             'instances': {k: {f: v[f] for f in _FIELDS}
                           | {'_failed_since': v.get('_failed_since'), '_last_resolver_log': v.get('_last_resolver_log'),
                              'exit_since': v.get('_exit_since'), 'exit_changes': v.get('_exit_changes')}
                           for k, v in current.items()}}
    _append(log_dir, ts, events)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    _atomic(state_path, state)
    prune(log_dir, ts)
    if events:
        render_recent(log_dir)
    return events


def annotate(text, instance=None, log_dir=None, now=None, kind='manual_note'):
    """人工补记（如维修、换出口、账号动作）。文本洗净、限长，只写本日志目录。"""
    if not isinstance(text, str) or not text.strip():
        raise ValueError('note text required')
    clean = ' '.join(text.replace('\r', ' ').replace('\n', ' ').split())[:500]
    ts = time.time() if now is None else float(now)
    log_dir = pathlib.Path(log_dir) if log_dir else ROOT / 'logs'
    event = _event(ts, 0, kind, instance if isinstance(instance, str) else None,
                   detail={'text': clean, 'source': 'manual'})
    _append(log_dir, ts, [event])
    render_recent(log_dir)
    return event


def read_events(log_dir=None, limit=None):
    log_dir = pathlib.Path(log_dir) if log_dir else ROOT / 'logs'
    rows = []
    for path in sorted(log_dir.glob(PREFIX + '*.jsonl')):
        try:
            for line in path.read_text(encoding='utf-8').splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict):
                    rows.append(item)
        except OSError:
            continue
    rows.sort(key=lambda x: (_num(x.get('ts')) and x['ts'] or 0))
    return rows[-limit:] if limit else rows


def _brief(value, width=90):
    if isinstance(value, dict):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    text = str(value)
    return text if len(text) <= width else text[:width - 1] + '…'


def describe(row):
    """把事件翻译成一眼能看懂的中文摘要（供 最近变动.md）。"""
    kind = row.get('kind')
    detail = row.get('detail') if isinstance(row.get('detail'), dict) else {}
    if kind == 'exit_ip_changed':
        old = next(iter((row.get('before') or {}).values()), '-')
        new = next(iter((row.get('after') or {}).values()), '-')
        geo = detail.get('geo_after') or {}
        bits = ['%s → %s' % (old, new)]
        where = [str(x) for x in (geo.get('country'), geo.get('city'), geo.get('asn')) if x]
        if where:
            bits.append('归属 ' + '/'.join(where))
        if detail.get('scope'):
            bits.append('性质 %s / 风险 %s' % (detail.get('scope'), detail.get('risk')))
        if _num(detail.get('dwell_seconds')):
            bits.append('旧地址只用了 %d 秒' % int(detail['dwell_seconds']))
        if detail.get('changes_24h'):
            bits.append('24小时内第 %s 次' % detail['changes_24h'])
        if detail.get('same_prefix'):
            bits.append('同一地址池前缀')
        if detail.get('family_changed'):
            bits.append('IP 协议族变化')
        if detail.get('geo_pending'):
            bits.append('归属待补查')
        return '；'.join(bits)
    if kind == 'geo_annotation':
        gb, ga = detail.get('geo_before') or {}, detail.get('geo_after') or {}
        return '补查：%s/%s → %s/%s；性质 %s / 风险 %s' % (
            gb.get('country') or '?', gb.get('asn') or '?', ga.get('country') or '?', ga.get('asn') or '?',
            detail.get('scope'), detail.get('risk'))
    if kind == 'exit_region_changed':
        return '高等级：%s → %s；%s（%s）' % (detail.get('from_ip'), detail.get('to_ip'),
                                          detail.get('scope'), '、'.join(detail.get('reasons') or []))
    if kind in ('manual_note',) and detail.get('text'):
        return str(detail['text'])
    if kind == 'context_snapshot':
        return '四实例环境快照（出口/DNS/节点/闸门）'
    if kind == 'observer_gap':
        return '采集中断 %s 秒' % detail.get('gap_seconds')
    if 'before' in row or 'after' in row:
        return _brief(row.get('before')) + ' → ' + _brief(row.get('after'))
    if detail:
        return _brief(detail)
    return ''


def render_recent(log_dir=None, limit=RECENT_LIMIT):
    log_dir = pathlib.Path(log_dir) if log_dir else ROOT / 'logs'
    rows = read_events(log_dir, limit=limit)
    lines = ['# Claude 环境变动（最近 %d 条）' % limit,
             '',
             '生成时间：' + dt.datetime.now().astimezone().isoformat(timespec='seconds'),
             '',
             '| 时间 | 实例 | 类型 | 变化 |',
             '|---|---|---|---|']
    for row in rows:
        change = describe(row)
        lines.append('| %s | %s | %s | %s |' % (str(row.get('at', ''))[11:19], row.get('instance', '-'),
                                                row.get('kind', '?'), change.replace('|', '/')))
    text = '\n'.join(lines) + '\n'
    path = log_dir / '最近变动.md'
    path.write_text(text, encoding='utf-8', newline='\n')
    return path


if __name__ == '__main__':
    import argparse
    import sys
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(description='Claude 环境变动日志（只读）')
    parser.add_argument('--record', help='把一份 state.json 并入日志')
    parser.add_argument('--report', action='store_true', help='输出最近事件')
    parser.add_argument('--limit', type=int, default=30)
    args = parser.parse_args()
    if args.record:
        doc = json.loads(pathlib.Path(args.record).read_text(encoding='utf-8'))
        added = record(doc)
        print(json.dumps({'added': len(added), 'kinds': [x['kind'] for x in added]}, ensure_ascii=False))
    else:
        for row in read_events(limit=args.limit):
            print(json.dumps(row, ensure_ascii=False))
