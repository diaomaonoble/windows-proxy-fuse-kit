"""Pure display policy. No I/O, baseline learning or control of the fuses."""
from __future__ import annotations
import datetime as dt
import math
import time

IDS=('native','sandbox1','sandbox2','sandbox3','sandbox4','antigravity')
NAMES={'native':'Slot A · Primary','sandbox1':'Slot B · Box 1','sandbox2':'Slot C · Box 2','sandbox3':'Slot D · Box 3','sandbox4':'Slot E · Box 4','antigravity':'Slot F · App 1'}
COLLECTOR_TTL=15.0

def number(x):
    return type(x) in (float,int) and math.isfinite(x) and abs(x)<1e14

def fresh(stamp,ttl,now):
    return number(stamp) and number(ttl) and 0<ttl<=300 and -2<=now-stamp<=ttl

def clock_text(stamp):
    if not number(stamp) or stamp<=0:return '未确认'
    try:return dt.datetime.fromtimestamp(stamp).strftime('%H:%M:%S')
    except (OSError,ValueError,OverflowError):return '未确认'

def safe_node(value):
    # Node identifiers are local names, not arbitrary diagnostic text/URLs.
    if isinstance(value,str) and 0<len(value)<100 and not any(c in value for c in ('\n','\r','http:','https:','?','@','Bearer','token','secret')):
        return value
    return '未确认'

def reason_text(row):
    errors=row.get('errors')
    codes=set(x for x in errors if isinstance(x,str)) if isinstance(errors,list) else set()
    result=[]
    if any(x.startswith('TLS:') or x in ('SSLEOFError','native.tls_failed') for x in codes):result.append('TLS 实链探测失败')
    if 'resolvers.outside_approved_networks' in codes or row.get('dns_ok') is True and row.get('dns_approved') is not True:
        result.append('DNS 解析器超出原批准范围')
    if row.get('probe_ok') is not True:result.append('匿名出口/TLS 未获证明')
    if row.get('dns_ok') is not True:result.append('DNS 证明失败或未确认')
    if row.get('node_ok') is not True:result.append('实际节点与原批准不符/未确认')
    if row.get('exit_ok') is not True:result.append('出口 IP 未获原基准确认')
    if row.get('chain_ok') is not True:result.append('专用入口实链未确认')
    return '；'.join(dict.fromkeys(result)) or '原批准网络证明未全部满足，保持关闸'

def make_view(document,now=None,stagnant_seconds=0.0):
    now=time.time() if now is None else now
    source=document if isinstance(document,dict) else {}
    seq=source.get('seq');stamp=source.get('sampled_at')
    observer_ok=(number(now) and source.get('schema')=='claude-fuse-monitor/1'
        and type(seq) is int and seq>0 and fresh(stamp,COLLECTOR_TTL,now)
        and number(stagnant_seconds) and 0<=stagnant_seconds<=COLLECTOR_TTL)
    rows=[]
    source_rows=source.get('instances') if isinstance(source.get('instances'),dict) else {}
    for ident in IDS:
        raw=source_rows.get(ident);raw=raw if isinstance(raw,dict) else {}
        hb=raw.get('heartbeat_at');hb_fresh=number(now) and fresh(hb,raw.get('heartbeat_ttl'),now)
        age=now-hb if number(now) and number(hb) else None
        created=raw.get('guard_created');uptime=now-created if number(now) and number(created) else None
        dns_fresh=number(now) and fresh(raw.get('dns_at'),raw.get('dns_ttl'),now)
        net_fresh=number(now) and fresh(raw.get('network_at'),raw.get('network_ttl'),now)
        if raw.get('dns_ok') is not True:dns='失败 / 未确认'
        elif raw.get('dns_approved') is not True:dns='有结果 · 超出批准范围'
        elif not dns_fresh:dns='结果过期'
        else:dns='新鲜 · 符合原批准'
        color='red';headline='状态未确认';detail='未获得当前实例的可信状态'
        if not observer_ok:headline='监控采集失联 / 数据过期';detail='最后采集不再前进；不沿用旧绿色，请核监控是否仍在运行'
        elif raw.get('binding_ok') is not True:headline='状态接口失联 / 归属未确认';detail='精确监听、程序或 PID 代际未通过，不表示已自动修复'
        elif raw.get('frozen_ok') is not True:headline='保护文件 / 批准发生变化';detail='未接纳新配置或基准；请按规范复核'
        elif raw.get('guard_enabled') is not True:headline='守护未启用 / 状态未知';detail='可能手动暂停或缺少守护状态，不会替你重新开启'
        elif (ident=='native' and raw.get('live_closed_no_probe') is True and hb is None
              and raw.get('gate')=='closed' and raw.get('decision_ok') is False and fresh(raw.get('gate_read_at'),6.,now)):
            color='amber';headline='已确认关闸 · 不放行';detail='直接读到本体保险丝已关闭；守护未提供巡检时间，出口和 DNS 不能按通过算。'
        elif not hb_fresh:headline='守护心跳过期 / 时间异常';detail='进程或接口存在也不能证明检测循环仍在工作'
        elif raw.get('gate') not in ('open','closed'):headline='闸门状态未知';detail='没有可信的实际开关状态'
        elif raw.get('gate')=='closed':
            color='amber';headline='守护在线 · 已保护关闸';detail=reason_text(raw)
        else:
            checks=('decision_ok','node_ok','probe_ok','dns_ok','dns_approved','exit_ok','chain_ok')
            if all(raw.get(k) is True for k in checks) and dns_fresh and net_fresh:
                color='green';headline='守护在线 · 原基准放行';detail='心跳、监听归属、原批准出口 / DNS 及真实匿名链证据通过'
            else:
                headline='闸门与证明不一致 / 证据过期';detail=reason_text(raw)
                if not dns_fresh:detail+='；DNS 证据过期或缺失'
                if not net_fresh:detail+='；网络证据过期或缺失'
        pid=raw.get('guard_pid')
        rows.append({'id':ident,'name':NAMES[ident],'node':safe_node(raw.get('runtime_node')),
            'approved_node':safe_node(raw.get('approved_node')),'color':color,'headline':headline,
            'heartbeat':f'{max(0.,age):.1f} 秒前' if age is not None and math.isfinite(age) and age>=-2 else '未确认 / 时间异常',
            'dns':dns,'uptime':f'{uptime/3600:.1f} 小时' if uptime is not None and uptime>=0 else '未确认',
            'pid':str(pid) if type(pid) is int and pid>0 else '未确认','detail':detail,
            'checked_time':clock_text(hb),'gate':raw.get('gate') if raw.get('gate') in ('open','closed') else 'unknown'})
    last=clock_text(stamp)
    letters='ABCDEF';colors={'green':'绿','amber':'黄','red':'红'}
    tooltip='Claude 保险丝 | 更新 '+last+' | '+' '.join(letters[i]+colors[r['color']] for i,r in enumerate(rows))
    if not observer_ok:tooltip='Claude 保险丝 · 采集失联/过期 | 最后更新 '+last+' | '+' '.join(l+'红' for l in letters)
    return {'observer':{'ok':bool(observer_ok),'label':'监控在线' if observer_ok else '监控失联 / 数据过期',
                        'last_poll':last,'sequence':seq if type(seq) is int else 0},'tooltip':tooltip,'rows':rows}
