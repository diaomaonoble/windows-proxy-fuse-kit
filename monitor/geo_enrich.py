"""离线富化：给出口变化补上国家/城市/ASN，并把跨 ASN / 跨国家标成高等级事件。

设计：观察者只发回环请求；联网查询只发生在本脚本里，而且只查事件里出现过的 IP。
结果写入 state/ip-geo-cache.json（30 天有效），随后观察者下一轮就能直接用上。
"""
from __future__ import annotations
import argparse
import datetime as dt
import json
import pathlib
import sys
import time
import urllib.request

import envjournal as J

FIELDS = 'status,country,countryCode,regionName,city,isp,org,as,asname,query'
KEEP = ('country', 'country_code', 'region', 'city', 'asn', 'as_name', 'org')
MUTEX_NAME = 'Local\\FuseGeoEnrich.v1'


def acquire_single_instance():
    """同一时刻只允许一个补查常驻进程；取不到锁返回 None。"""
    try:
        import win32api
        import win32event
        import winerror
        handle = win32event.CreateMutex(None, False, MUTEX_NAME)
        if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
            return None
        return handle
    except Exception:
        return object()


def fetch_ipapi(ip, timeout=8.0):
    url = 'http://ip-api.com/json/' + ip + '?fields=' + FIELDS
    request = urllib.request.Request(url, headers={'User-Agent': 'hermes-envjournal/1'})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=timeout) as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or data.get('status') != 'success':
        raise OSError('lookup_failed')
    asn = (data.get('as') or '').split()
    return {'ok': True, 'country': data.get('country'), 'country_code': data.get('countryCode'),
            'region': data.get('regionName'), 'city': data.get('city'),
            'asn': asn[0] if asn and asn[0].startswith('AS') else None,
            'as_name': data.get('asname'), 'org': data.get('org'), 'query': data.get('query') or ip}


def _cache_load(path):
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        data = {}
    ips = data.get('ips') if isinstance(data, dict) and isinstance(data.get('ips'), dict) else data
    return ips if isinstance(ips, dict) else {}


def _cache_save(path, ips):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.new')
    tmp.write_text(json.dumps(ips, ensure_ascii=False, indent=1, sort_keys=True), encoding='utf-8')
    tmp.replace(path)


def _fresh(meta, now, ttl=J.GEO_TTL):
    return (isinstance(meta, dict) and meta.get('ok') and J._num(meta.get('fetched_at'))
            and now - meta['fetched_at'] <= ttl)


def enrich(log_dir=None, state_path=None, cache_path=None, fetcher=None, now=None, max_lookups=40):
    """补标注。返回统计。绝不改写已有事件，只追加。"""
    log_dir = pathlib.Path(log_dir) if log_dir else J.ROOT / 'logs'
    cache_path = pathlib.Path(cache_path) if cache_path else J.ROOT / 'state' / 'ip-geo-cache.json'
    fetcher = fetcher or fetch_ipapi
    now = time.time() if now is None else float(now)
    events = J.read_events(log_dir)
    cache = _cache_load(cache_path)
    done = {e.get('detail', {}).get('ref') for e in events
            if e.get('kind') in ('geo_annotation', 'exit_region_changed')}
    targets = []
    for event in events:
        detail = event.get('detail') if isinstance(event.get('detail'), dict) else {}
        if event.get('kind') != 'exit_ip_changed' or event.get('eid') in done:
            continue
        if not (event.get('before') and event.get('after')):
            continue  # 单边为空属于观测失败，不是换地址
        if detail.get('scope') and detail.get('scope') != 'unknown':
            continue
        targets.append(event)
    wanted = []
    for event in targets:
        for ip in list((event.get('before') or {}).values()) + list((event.get('after') or {}).values()):
            if isinstance(ip, str) and ip not in wanted:
                wanted.append(ip)
    lookups = failed = 0
    for ip in wanted[:max_lookups]:
        if _fresh(cache.get(ip), now):
            continue
        try:
            meta = fetcher(ip)
            if not isinstance(meta, dict) or not meta.get('ok'):
                raise OSError('lookup_invalid')
            meta['fetched_at'] = now
            cache[ip] = meta
            lookups += 1
        except Exception:
            failed += 1
    _cache_save(cache_path, cache) if (lookups or failed or not cache_path.exists()) else None
    appended = 0
    regions = 0
    for event in targets:
        before_ip = next(iter((event.get('before') or {}).values()), None)
        after_ip = next(iter((event.get('after') or {}).values()), None)
        mb, ma = cache.get(before_ip), cache.get(after_ip)
        if not (_fresh(mb, now) and _fresh(ma, now)):
            continue
        cls = J.classify_geo(mb, ma)
        key = event.get('eid')
        ts = event.get('ts') if J._num(event.get('ts')) else now
        note = J._event(ts, 0, 'geo_annotation', event.get('instance'),
                        detail={'ref': key, 'scope': cls['scope'], 'risk': cls['risk'],
                                'reasons': cls['reasons'],
                                'geo_before': {k: mb.get(k) for k in KEEP},
                                'geo_after': {k: ma.get(k) for k in KEEP},
                                'detected_by': 'offline_enrich'})
        J._append(log_dir, note['ts'], [note])
        appended += 1
        if cls['scope'] in ('cross_asn_same_country', 'cross_country'):
            region = J._event(ts, 0, 'exit_region_changed', event.get('instance'),
                              detail={'ref': key, 'scope': cls['scope'], 'risk': cls['risk'],
                                      'reasons': cls['reasons'], 'from_ip': before_ip, 'to_ip': after_ip,
                                      'detected_by': 'offline_enrich'})
            J._append(log_dir, region['ts'], [region])
            regions += 1
    if appended:
        J.render_recent(log_dir)
    return {'targets': len(targets), 'lookups': lookups, 'failed': failed,
            'annotations': appended, 'region_changes': regions}


def seed_from_state(state_path=None, cache_path=None, fetcher=None, now=None):
    """把当前四个实例的出口 IP 预先查好，下一次真实换地址时可立即判性质。"""
    state_path = pathlib.Path(state_path) if state_path else J.ROOT / 'state.json'
    cache_path = pathlib.Path(cache_path) if cache_path else J.ROOT / 'state' / 'ip-geo-cache.json'
    fetcher = fetcher or fetch_ipapi
    now = time.time() if now is None else float(now)
    try:
        document = json.loads(state_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {'lookups': 0, 'failed': 0, 'ips': 0}
    ips = []
    for row in ((document.get('instances') or {}).values()):
        if not isinstance(row, dict):
            continue
        for ip in (row.get('exit_ips') or {}).values():
            if isinstance(ip, str) and ip not in ips:
                ips.append(ip)
    cache = _cache_load(cache_path)
    lookups = failed = 0
    for ip in ips:
        if _fresh(cache.get(ip), now):
            continue
        try:
            meta = fetcher(ip)
            if not isinstance(meta, dict) or not meta.get('ok'):
                raise OSError('lookup_invalid')
            meta['fetched_at'] = now
            cache[ip] = meta
            lookups += 1
        except Exception:
            failed += 1
    _cache_save(cache_path, cache)
    return {'lookups': lookups, 'failed': failed, 'ips': len(ips)}


def report(limit=30, log_dir=None):
    events = J.read_events(log_dir, limit=limit)
    for event in events:
        if event.get('kind') in ('exit_ip_changed', 'geo_annotation', 'exit_region_changed', 'manual_note'):
            print(json.dumps(event, ensure_ascii=False))


def main(argv=None):
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(description='Claude 出口归属离线富化（只追加，不改历史）')
    parser.add_argument('--once', action='store_true', help='跑一轮（默认）')
    parser.add_argument('--watch', action='store_true', help='常驻，定时补标注')
    parser.add_argument('--interval', type=float, default=1800.0, help='常驻间隔秒，默认1800')
    parser.add_argument('--report', action='store_true', help='打印最近的出口相关事件')
    parser.add_argument('--seed', action='store_true', help='预查当前四个实例的出口 IP')
    parser.add_argument('--limit', type=int, default=30)
    parser.add_argument('--max-lookups', type=int, default=40)
    args = parser.parse_args(argv)
    if args.report:
        report(limit=args.limit)
        return 0
    if args.seed:
        print(json.dumps(seed_from_state(), ensure_ascii=False))
        return 0
    if args.watch:
        guard = acquire_single_instance()
        if guard is None:
            print(json.dumps({'already_running': True}, ensure_ascii=False))
            return 0
        log = J.ROOT / 'logs' / 'geo-enrich.log'
        log.parent.mkdir(parents=True, exist_ok=True)
        while True:
            try:
                stats = enrich(max_lookups=args.max_lookups)
                line = json.dumps({'at': dt.datetime.now().astimezone().isoformat(timespec='seconds'), **stats},
                                  ensure_ascii=False)
                with log.open('a', encoding='utf-8') as handle:
                    handle.write(line + '\n')
            except Exception as exc:
                with log.open('a', encoding='utf-8') as handle:
                    handle.write(json.dumps({'at': dt.datetime.now().astimezone().isoformat(timespec='seconds'),
                                             'error': type(exc).__name__}) + '\n')
            time.sleep(max(60.0, args.interval))
    stats = enrich(max_lookups=args.max_lookups)
    print(json.dumps(stats, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
