"""Observer-owned extra rows (Slot G, Slot H). Primary collector registry and model remain exact six."""
from __future__ import annotations
import time
import monitor_model as primary
try:
    from monitor_la import ID as LA_ID, NAME as LA_NAME, NODE as LA_NODE, CLIENT_TEXT as LA_TEXT, fail as la_fail
except ImportError:
    LA_ID, LA_NAME, LA_NODE, LA_TEXT = 'antigravity_la', 'Slot G · App 2', 'Custom-G', 'Read-only slot'
    def la_fail(): return {'id': LA_ID, 'binding_ok': False}
try:
    from monitor_h import ID as H_ID, NAME as H_NAME, NODE as H_NODE, CLIENT_TEXT as H_TEXT, fail as h_fail
except ImportError:
    H_ID, H_NAME, H_NODE, H_TEXT = 'antigravity_h', 'Slot H · Host', 'Custom-H', 'Guarded host slot'
    def h_fail(): return {'id': H_ID, 'binding_ok': False}

EXTENSION = 'antigravity-multi-display/2'
LEASE = 43.0
EXPECTED = ((LA_ID, LA_NAME, LA_TEXT, la_fail), (H_ID, H_NAME, H_TEXT, h_fail))
FAILS = {LA_ID: la_fail, H_ID: h_fail}
VIEWS = {'antigravity_la': 'la_view', 'antigravity_h': 'h_view'}


def attach(document, adapters):
    """Never mutate/expand primary instances; one bad adapter cannot break primary six."""
    if type(document) is not dict:
        return document
    if isinstance(adapters, dict):
        pairs = list(adapters.items())
    elif adapters is not None and hasattr(adapters, 'collect'):
        pairs = [(getattr(adapters, 'ID', None), adapters)]
    else:
        pairs = []
    out = {}
    for ident, adapter in pairs:
        if ident not in FAILS:
            continue
        try:
            row = adapter.collect()
            if type(row) is not dict or row.get('id') != ident:
                row = FAILS[ident]()
        except Exception:
            row = FAILS[ident]()
        out[ident] = row
    return {**document, 'additional_instances': out}


def _view(ident, name, node, client_text, raw, observer_ok, now, letter, ok_headline, closed_headline, bad_headline):
    row = raw if type(raw) is dict else {}
    binding = row.get('binding_ok') is True
    gate = row.get('gate') if binding and type(row.get('gate')) is str and row['gate'] in ('open', 'closed') else 'unknown'
    color = 'red'; why = f'{letter} 状态/目标归属未确认，不沿用历史绿色'
    hb = row.get('heartbeat_at'); net = row.get('network_at')
    fresh = lambda x: primary.number(x) and primary.number(now) and 0 <= now - x <= LEASE
    if not observer_ok:
        why = f'观察者采集缺失/过期，{letter} 证明未确认'
    elif not binding:
        why = f'{letter} 独占回环、守护/专核代际未确认'
    elif row.get('frozen_ok') is not True:
        why = '原批准固定摘要缺失/不符，未学习或追认当前文件'
    elif row.get('guard_enabled') is not True:
        why = f'{letter} 守护状态 schema 未确认'
    elif not fresh(hb):
        why = f'{letter} 守护心跳缺失/过期/未来时间'
    elif gate == 'closed' and row.get('decision_ok') is False and fresh(net):
        color = 'amber'; why = f'{letter} 守护在线，实际关闸；网络证明未放行'
    elif gate == 'open' and row.get('proofs_ok') is True and fresh(net) and all(
            row.get(k) is True for k in ('decision_ok', 'node_ok', 'probe_ok', 'dns_ok', 'dns_approved', 'exit_ok', 'chain_ok')):
        color = 'green'; why = f'{letter} 网络证据新鲜且符合原批准（不代表账号就绪）'
    else:
        why = f'{letter} 闸门与原批准网络证据不一致/缺失/过期'
    pid = row.get('guard_pid'); created = row.get('guard_created')
    return {'id': ident, 'name': name, 'node': node if row.get('node_ok') is True else '未确认',
            'approved_node': node if row.get('frozen_ok') is True else '未确认', 'gate': gate,
            'color': color, 'headline': ok_headline if color == 'green' else closed_headline if color == 'amber' else bad_headline,
            'heartbeat': f'{now - hb:.1f} 秒前' if fresh(hb) else '未确认 / 过期',
            'dns': '新鲜 · 符合原批准' if color == 'green' else '未确认 / 未放行',
            'uptime': f'{(now - created) / 3600:.1f} 小时' if primary.number(created) and primary.number(now) and created <= now else '未确认',
            'pid': str(pid) if type(pid) is int and pid > 0 else '未确认',
            'detail': f'闸门：{gate}（仅归属已核后的实际读回） | {why} | {client_text}',
            'checked_time': primary.clock_text(hb)}


def la_view(raw, observer_ok, now):
    return _view(LA_ID, LA_NAME, LA_NODE, LA_TEXT, raw, observer_ok, now, 'G',
                 '网络原批准放行 · 客户端未放行', '网络保护关闸 · 客户端未放行', '网络不可确认 · 客户端未放行')


def h_view(raw, observer_ok, now):
    return _view(H_ID, H_NAME, H_NODE, H_TEXT, raw, observer_ok, now, 'H',
                 '网络原批准放行 · 本体可启动', '网络保护关闸', '网络不可确认')


def make_view(document, now=None, stagnant_seconds=0.0):
    now = time.time() if now is None else now
    view = primary.make_view(document, now=now, stagnant_seconds=stagnant_seconds)
    source = document if type(document) is dict else {}
    extra = source.get('additional_instances'); extra = extra if type(extra) is dict else {}
    try:
        row = la_view(extra.get(LA_ID), view['observer']['ok'], now)
    except Exception:
        row = la_view(None, False, now)
    try:
        row2 = h_view(extra.get(H_ID), view['observer']['ok'], now)
    except Exception:
        row2 = h_view(None, False, now)
    return {**view, 'extension': EXTENSION, 'rows': view['rows'] + [row, row2],
            'tooltip': view['tooltip'] + ' G' + {'green': '绿', 'amber': '黄', 'red': '红'}[row['color']]
                       + ' H' + {'green': '绿', 'amber': '黄', 'red': '红'}[row2['color']]}
