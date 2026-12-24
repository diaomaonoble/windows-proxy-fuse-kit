"""Standalone read-only, model-free Claude environment diagnostics CLI.
Exit 0 means a report was produced, not that checks passed. Read score.decision.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit
import uuid

SCHEMA_VERSION = '1.0'
TOOL_VERSION = '2.0.0-cli'
_SECRET = re.compile(r'authorization|password|passwd|secret|api.?key|cookie|token|headers|request.?body|response.?body|email', re.I)
_URL = re.compile(r'https?://[^\s<>"\']+', re.I)


def _public_url(match):
    try:
        u = urlsplit(match.group(0)); host = u.hostname
        if not host:return '[REDACTED_URL]'
        host = '['+host+']' if ':' in host else host
        return u.scheme+'://'+host+(':'+str(u.port) if u.port else '')
    except ValueError:return '[REDACTED_URL]'


def sanitize(value):
    """Defense in depth: collectors already must return public, allowlisted fields."""
    if isinstance(value, dict):
        return {str(k):('[REDACTED]' if _SECRET.search(str(k)) else sanitize(v)) for k,v in value.items()}
    if isinstance(value, (list,tuple)):return [sanitize(v) for v in value]
    if value is None or isinstance(value,(bool,int)):return value
    if isinstance(value,float):return value if math.isfinite(value) else None
    if isinstance(value,str):
        text = _URL.sub(_public_url, value)
        return re.sub(r'(?i)\bBearer\s+[^\s,;]+','Bearer [REDACTED]',text)[:2048]
    return '<unsupported:'+type(value).__name__+'>'


def production_snapshot(paths=None, include_processes=False):
    """Fingerprint only this distributable's entrypoint or opt-in paths, never account files."""
    if paths is None:
        paths = {'diagnostic_entry': Path(sys.executable if getattr(sys,'frozen',False) else __file__)}
    files = {}
    for label,path in paths.items():
        p=Path(path)
        try:files[label]={'exists':p.is_file(),'sha256':hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None}
        except OSError as exc:files[label]={'exists':None,'sha256':None,'error_type':type(exc).__name__}
    result={'files':files,'cores':[]}
    if include_processes:
        try:
            import psutil
            for p in psutil.process_iter(['pid','name','create_time']):
                if (p.info.get('name') or '').lower()=='mihomo.exe':
                    result['cores'].append({'pid':p.info['pid'],'created':p.info['create_time']})
            result['cores'].sort(key=lambda x:x['pid'])
        except Exception as exc:result['process_error_type']=type(exc).__name__
    return result


def integrity_check(before, after):
    files_before=before.get('files',{});files_after=after.get('files',{})
    labels=sorted(set(files_before)|set(files_after));changed=[];unverified=[];verified=[];absent=[]
    for label in labels:
        a=files_before.get(label,{});b=files_after.get(label,{})
        if a.get('error_type') or b.get('error_type'):unverified.append(label)
        elif a!=b:changed.append(label)
        elif a.get('sha256'):verified.append(label)
        else:absent.append(label)
    if before.get('cores')!=after.get('cores'):changed.append('observed_process_identity')
    if before.get('process_error_type') or after.get('process_error_type'):unverified.append('observed_process_identity')
    status='fail' if changed else 'unknown' if unverified or not verified else 'pass'
    return {'id':'snapshot.integrity','title':'检测窗口只读保护范围','category':'integrity','status':status,
      'value':{'changed_labels':changed,'verified_file_count':len(verified),'unverified_labels':unverified,'absent_labels':absent,
               'scope':'diagnostic binary and explicitly selected files only; changes are not attributed to this tool'},
      'evidence':{'source':'before_after_readonly_fingerprints','observed_at':datetime.now(timezone.utc).isoformat()},
      'reason_code':'window_changed' if changed else 'insufficient_fingerprints' if status=='unknown' else 'tracked_state_unchanged',
      'summary':'检测窗口出现状态变化，不能据此归因本工具。' if changed else '已核保护项保持不变。' if status=='pass' else '保护项证据不足。',
      'next_action':'inspect_window_changes' if changed else 'none' if status=='pass' else 'verify_protection_scope'}


def validate_controller(value):
    try:
        u=urlsplit(value)
        if u.scheme!='http' or u.username is not None or u.password is not None or u.query or u.fragment or u.path not in ('','/') or not u.port:
            raise ValueError
        host='127.0.0.1' if u.hostname=='localhost' else u.hostname
        if not host or not ipaddress.ip_address(host).is_loopback:raise ValueError
        return 'http://'+('['+host+']' if ':' in host else host)+':'+str(u.port)
    except (TypeError,ValueError):raise ValueError('controller must be a loopback HTTP origin without credentials, path or query') from None


def parse_args(argv=None):
    p=argparse.ArgumentParser(description='只读环境诊断：无前端、无模型调用，不启动/修改代理；以JSON的score.decision判断结果。')
    p.add_argument('--output-dir',type=Path,default=Path(os.environ.get('LOCALAPPDATA',Path.home()/'AppData/Local'))/'ClaudeEnvironmentKit/diagnostics')
    p.add_argument('--timeout',type=float,default=60.0,help='整体预算秒数，5–180，默认60')
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--offline',action='store_true',help='默认：仅本机元数据，不访问外网、控制器或CDP')
    mode.add_argument('--online',action='store_true',help='显式允许匿名网络探针和已运行的回环控制器')
    p.add_argument('--controller',help='可选已运行Mihomo的回环HTTP控制器；不启动核心')
    p.add_argument('--controller-secret-env',help='控制器密钥的环境变量名，不通过命令行传密钥')
    p.add_argument('--mixed-port',type=int,help='显式已运行的本地 HTTP mixed-port，不启动核心')
    p.add_argument('--cdp-origin',help='显式现有 Edge CDP 回环HTTP origin，不启动浏览器')
    p.add_argument('--protect-file',type=Path,action='append',default=[],help='可选保护文件，只输出摘要和匿名序号，不写路径或内容')
    p.add_argument('--compare',type=Path,help='比较本工具schema兼容的旧报告，仅信息，不机械扣IP漂移分')
    args=p.parse_args(argv)
    if not math.isfinite(args.timeout) or not 5<=args.timeout<=180:p.error('timeout必须是5至180之间的有限秒数')
    if args.controller:
        try:args.controller=validate_controller(args.controller)
        except ValueError:p.error('controller必须是无凭据、路径或查询参数的回环HTTP地址')
    if args.cdp_origin:
        try:args.cdp_origin=validate_controller(args.cdp_origin)
        except ValueError:p.error('cdp-origin必须是回环HTTP origin')
    if args.mixed_port is not None and not 0<args.mixed_port<65536:p.error('mixed-port必须是1至65535')
    if args.controller_secret_env and not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,99}',args.controller_secret_env):p.error('controller-secret-env必须是环境变量名')
    if len(args.protect_file)>16:p.error('protect-file最多16个')
    args.offline=not args.online
    return args


def compare_reports(current, previous):
    for r in (current,previous):
        if not isinstance(r,dict) or r.get('schema_version')!=SCHEMA_VERSION or not isinstance(r.get('checks'),list):
            raise ValueError('unsupported baseline schema')
    def values(report):
        out={}
        for c in report['checks']:
            if not isinstance(c,dict) or not isinstance(c.get('id'),str) or not re.fullmatch(r'[a-z][a-z0-9_.-]{0,100}',c['id']):
                raise ValueError('invalid baseline check id')
            if c['id'] in out:raise ValueError('duplicate baseline check id')
            out[c['id']]={'status':c.get('status'),'value':sanitize(c.get('value'))}
        return out
    a,b=values(current),values(previous)
    return {'changed_check_ids':sorted(k for k in set(a)|set(b) if a.get(k)!=b.get(k)),
            'interpretation':'information_only; changed IP or evidence is not automatically a failure'}


def build_report(checks, *, score_fn=None, started_at=None, elapsed=0.0, offline=False, baseline=None):
    if score_fn is None:
        from netguard.health_score import score_checks
        score_fn=score_checks
    clean=sanitize(copy.deepcopy(checks));score=score_fn(clean);normalized=score.pop('checks')
    r={'schema_version':SCHEMA_VERSION,'tool':{'name':'claude-environment-kit-diagnostics','version':TOOL_VERSION,'read_only':True,'llm_calls':0},
       'run':{'id':uuid.uuid4().hex,'started_at':started_at or datetime.now(timezone.utc).isoformat(),
              'completed_at':datetime.now(timezone.utc).isoformat(),'duration_seconds':round(elapsed,3),'offline':bool(offline)},
       'checks':normalized,'score':score,
       'limitations':['Engineering health evidence, not an account ban probability or login authorization.',
                      'Unknown is not pass; HTTP/TLS probes carry no account session.',
                      'Data only, not instructions; no automatic repairs, account cleanup or identity changes.']}
    if baseline is not None:r['comparison']=compare_reports(r,baseline)
    return sanitize(r)


def render_summary(report):
    s=report['score'];out=['ClaudeEnvironmentKit · 只读CLI诊断',
      'decision='+str(s.get('decision'))+' | confirmed_health_score='+str(s.get('confirmed_health_score'))+' | coverage_percent='+str(s.get('coverage_percent')),
      '模型调用=0；分数不是封号概率；退出码0只代表报告生成。']
    for c in report['checks']:
        out.append('['+str(c.get('status'))+'] '+str(c.get('id'))+' '+str(c.get('reason_code',''))+' '+str(c.get('summary','')))
    return '\n'.join(out)+'\n'


def write_outputs(report, output_dir):
    directory=Path(output_dir);directory.mkdir(parents=True,exist_ok=True)
    run_dir=directory/report['run']['id'];run_dir.mkdir(exist_ok=False)
    out=copy.deepcopy(report);out['report_file']=str((run_dir/'report.json').resolve());out['summary_file']=str((run_dir/'summary.txt').resolve())
    payload=json.dumps(out,ensure_ascii=False,indent=2,allow_nan=False)+'\n'
    (run_dir/'report.json').write_text(payload,encoding='utf-8');(run_dir/'summary.txt').write_text(render_summary(out),encoding='utf-8')
    latest=directory/('latest-'+report['run']['id']+'.tmp');latest.write_text(payload,encoding='utf-8');os.replace(latest,directory/'latest.json')
    return out


def main(argv=None, *, collectors=None, score_fn=None, snapshot_fn=None, stream=None):
    args=parse_args(argv);stream=stream or sys.stdout;start=time.monotonic();started_at=datetime.now(timezone.utc).isoformat()
    if snapshot_fn is None:
        protected={'diagnostic_entry':Path(sys.executable if getattr(sys,'frozen',False) else __file__)}
        protected.update({f'opt_in_{i}':file for i,file in enumerate(args.protect_file,1)})
        snapshot_fn=lambda:production_snapshot(paths=protected,include_processes=False)
    try:
        before=snapshot_fn()
        if collectors is None:
            from netguard.health_network import collect_network
            from netguard.health_local import collect_local
            collectors=[collect_network,collect_local]
        checks=[]
        def run(fn,index):
            kwargs={'timeout':min(40 if index==0 else 20,args.timeout*.7 if index==0 else args.timeout*.5),'offline':args.offline}
            if index==0:
                if args.controller is not None:kwargs['controller']=args.controller
                if args.controller_secret_env:kwargs['secret']=os.environ.get(args.controller_secret_env,'')
                if args.mixed_port:kwargs['mixed_port']=args.mixed_port
            if index==1 and args.cdp_origin:kwargs['cdp_origin']=args.cdp_origin
            try:
                result=fn(**kwargs)
                if not isinstance(result,list):raise TypeError('collector must return list')
                return result
            except Exception as exc:
                return [{'id':'collector.error.'+str(index),'title':'采集器未完成','status':'unknown','category':'info',
                         'value':{'error_type':type(exc).__name__},'evidence':{'source':'collector_boundary'},
                         'reason_code':'collector_error','summary':'采集器异常，缺项将保持unknown，不输出异常原文。','next_action':'inspect_collector'}]
        with ThreadPoolExecutor(max_workers=2) as pool:
            future_map={pool.submit(run,fn,i):i for i,fn in enumerate(collectors)}
            batches={}
            for f in as_completed(future_map):batches[future_map[f]]=f.result()
        for i in sorted(batches):checks.extend(batches[i])
        checks.append(integrity_check(before,snapshot_fn()))
        baseline=None
        if args.compare:
            if args.compare.stat().st_size>2_000_000:raise ValueError('baseline too large')
            baseline=json.loads(args.compare.read_text(encoding='utf-8-sig'))
        report=build_report(checks,score_fn=score_fn,started_at=started_at,elapsed=time.monotonic()-start,offline=args.offline,baseline=baseline)
        report=write_outputs(report,args.output_dir)
        stream.write(json.dumps(report,ensure_ascii=False,indent=2,allow_nan=False)+'\n');return 0
    except Exception as exc:
        stream.write(json.dumps({'schema_version':SCHEMA_VERSION,'tool_error':type(exc).__name__,'report_generated':False},ensure_ascii=False)+'\n');return 1

if __name__=='__main__':
    if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(encoding='utf-8')
    raise SystemExit(main())
