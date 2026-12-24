"""Read-only collector for the registered fuses (A-E Claude, F Antigravity).
No lifecycle or configuration writes.
Only own state files are written. Controller secrets exist in memory only, are sent
only to an already identity-verified loopback controller, and never follow redirects.
"""
from __future__ import annotations
import concurrent.futures as cf
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import time
import urllib.request
from urllib.parse import urlsplit
import psutil
import yaml
from monitor_model import number

ROOT=Path(__file__).resolve().parent
REGISTRY=ROOT.parent/'instances.json'
NATIVE=Path(os.environ.get('FUSE_NATIVE_DIR', str(Path.home() / '.proxy-fuse-kit' / 'native')))
IDS=('native','sandbox1','sandbox2','sandbox3','sandbox4','antigravity')
TAGS={'sandbox1':'B-only','sandbox2':'C-only','sandbox3':'D-only','sandbox4':'E-only'}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def read_json(url,token=''):
    u=urlsplit(url)
    if not (u.scheme=='http' and u.hostname=='127.0.0.1' and u.port and not u.username
            and not u.password and not u.query and not u.fragment and u.path in ('/state','/api/state','/configs','/proxies')):
        raise ValueError('readonly loopback GET allowlist required')
    headers={'Accept':'application/json'}
    if token:headers['Authorization']='Bearer '+token
    req=urllib.request.Request(url,headers=headers,method='GET')
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with op.open(req,timeout=2.5) as f:
        raw=f.read(8*1024*1024+1)
        if len(raw)>8*1024*1024:raise ValueError('bounded JSON response exceeded')
        result=json.loads(raw)
    if not isinstance(result,dict):raise ValueError('object response required')
    return result

def stamp(value):
    if number(value):return float(value)
    if isinstance(value,str):
        try:
            d=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
            return d.timestamp() if d.tzinfo is not None else None
        except ValueError:pass
    return None

def canonical(path):return os.path.normcase(os.path.abspath(path))

def approved_resolvers(resolvers,networks=None,exact=None):
    if not isinstance(resolvers,list) or not resolvers:return False
    try:
        ips=[ipaddress.ip_address(x) for x in resolvers]
        if any(not x.is_global for x in ips):return False
        if networks:
            nets=[ipaddress.ip_network(x,strict=True) for x in networks]
            return all(any(x.version==n.version and x in n for n in nets) for x in ips)
        return bool(exact) and {str(x) for x in ips}<=set(exact)
    except (ValueError,TypeError):return False

def approved_exit_ips(observed, baseline):
    primary = baseline.get('exit_ips')
    if 'exit_ip_allowlist' not in baseline:
        return bool(observed) and observed == primary
    allowed = baseline['exit_ip_allowlist']
    def valid_ip(value, family):
        if type(value) is not str or '%' in value:
            return False
        ip = ipaddress.ip_address(value)
        return (str(ip) == value and str(ip.version) == family and ip.is_global
                and not ip.is_multicast and not ip.is_reserved
                and getattr(ip, 'ipv4_mapped', None) is None)
    try:
        if (type(primary) is not dict or not primary
                or type(observed) is not dict or observed.keys() != primary.keys()
                or type(allowed) is not dict or allowed.keys() != primary.keys()):
            return False
        for family, values in allowed.items():
            if (type(family) is not str or family not in ('4', '6')
                    or not valid_ip(primary[family], family)
                    or type(values) is not list or not 1 <= len(values) <= 16
                    or not all(valid_ip(ip, family) for ip in values)
                    or len(values) != len(set(values)) or primary[family] not in values
                    or not valid_ip(observed[family], family) or observed[family] not in values):
                return False
        return True
    except (ValueError, TypeError):
        return False


def stable_errors(errors):
    if not isinstance(errors,list):return []
    allowed=('TLS:SSLEOFError','TLS:TimeoutError','TLS:SSLError','SSLEOFError','TimeoutError',
             'resolvers.outside_approved_networks','exit_ips.drift_or_family_change',
             'runtime_node.drift','core_identity.drift','observation.probe_failed_or_unknown',
             'observation.dns_failed_or_unknown','observation.stale_or_invalid',
             'observation.dns_stale_or_invalid','fingerprints.content_drift')
    return list(dict.fromkeys(x for x in errors if x in allowed))

def normalise_sandbox(target,spec,state,runtime_node,guard_identity,binding_ok,frozen_ok,now):
    base=spec['baseline'];net=state.get('last_network') or {};obs=state.get('observation') or {}
    seen_core=obs.get('core_identity');expected=base.get('core_identity')
    core_match=isinstance(seen_core,dict) and isinstance(expected,dict) and all(seen_core.get(k)==expected.get(k) for k in ('pid','created'))
    core_match=core_match and canonical(seen_core.get('exe',''))==canonical(expected.get('exe',''))
    binding_ok=(binding_ok is True and state.get('guard')==TAGS[target['id']]
                and state.get('pid')==guard_identity.get('pid') and core_match)
    errors=stable_errors((state.get('decision') or {}).get('reasons',[])+net.get('errors',[]))
    dns_allowed=approved_resolvers(net.get('resolvers'),base.get('resolver_networks'),base.get('resolvers'))
    if net.get('dns_ok') is True and not dns_allowed:errors=list(dict.fromkeys(errors+['resolvers.outside_approved_networks']))
    return {'id':target['id'],'approved_node':base['node'],'runtime_node':runtime_node,
      'guard_pid':guard_identity.get('pid'),'guard_created':guard_identity.get('created'),
      'guard_enabled':state.get('running') is True and state.get('api_ok') is True,
      'binding_ok':bool(binding_ok),'frozen_ok':frozen_ok is True,
      'heartbeat_at':stamp(state.get('checked_at')),'heartbeat_ttl':6.,
      'network_at':stamp(net.get('observed_at')),'network_ttl':45.,
      'dns_at':stamp(net.get('dns_at')),'dns_ttl':120.,
      'gate':state.get('gate'),'decision_ok':(state.get('decision') or {}).get('ok') is True,
      'node_ok':runtime_node==base['node'] and obs.get('runtime_node')==base['node'],
      'probe_ok':net.get('probe_ok') is True,'dns_ok':net.get('dns_ok') is True,'dns_approved':dns_allowed,
      'exit_ok':approved_exit_ips(net.get('exit_ips'),base),
      'chain_ok':isinstance(net.get('chains'),list) and base['node'] in net['chains'],
      'errors':errors,'exit_ips':net.get('exit_ips') if isinstance(net.get('exit_ips'),dict) else {},
      'resolvers':net.get('resolvers') if isinstance(net.get('resolvers'),list) else [],
      'network_completed_at':stamp(net.get('completed_at'))}

def normalise_native(a,state,runtime_node,guard_identity,binding_ok,frozen_ok,now):
    guard=state.get('guard') or {};proxy=state.get('proxy') or {};report=state.get('report') or {};settings=state.get('settings') or {}
    items={x.get('key'):x.get('evidence') or {} for x in report.get('items',[]) if isinstance(x,dict)}
    dns=items.get('dns',{}).get('remote_probe') or {};chain=items.get('chain') or {};tun=items.get('tun') or {}
    resolvers=[x.get('ip') for x in dns.get('resolvers',[]) if isinstance(x,dict) and isinstance(x.get('ip'),str)]
    expected_match=(settings.get('expected_ip')==a['expected_ip'] and settings.get('expected_dns_ips')==a['expected_dns_ips']
                    and settings.get('backend')=='relay')
    frozen_ok=frozen_ok is True and expected_match
    ip=(report.get('observed') or {}).get('exit_ip')
    verified=chain.get('verified') is True
    errors=[] if verified else ['native.tls_failed']
    dns_allowed=approved_resolvers(resolvers,exact=a['expected_dns_ips'])
    if dns.get('completed') is True and not dns_allowed:errors.append('resolvers.outside_approved_networks')
    return {'id':'native','approved_node':a['leaf'],'runtime_node':runtime_node,
      'guard_pid':guard_identity.get('pid'),'guard_created':guard_identity.get('created'),
      'guard_enabled':guard.get('enabled') is True and proxy.get('running') is True and proxy.get('api_ok') is True,
      'binding_ok':binding_ok is True,'frozen_ok':frozen_ok,
      'heartbeat_at':stamp(guard.get('last_check')),'heartbeat_ttl':60.,
      'network_at':stamp(report.get('at')),'network_ttl':60.,
      'dns_at':stamp(dns.get('at')),'dns_ttl':90.,
      'gate':proxy.get('gate'),'decision_ok':report.get('gate_ok') is True,
      'node_ok':runtime_node==a['leaf'],'probe_ok':bool(ip) and verified,
      'dns_ok':report.get('dns_ok') is True,'dns_approved':dns_allowed,
      'exit_ok':bool(ip) and ip==a['expected_ip'],
      'chain_ok':verified and tun.get('chain_matches') is True,'errors':errors,
      'exit_ips':{str(ipaddress.ip_address(ip).version):ip} if ip else {},'resolvers':resolvers,
      'busy':state.get('busy') is True}

class HashVerifier:
    """Small observer-side check, maximum 60s cached digest; original guards remain authoritative."""
    def __init__(self):self.cache={}
    def match(self,path,expected):
        p=Path(path);s=p.stat();key=(str(p),expected)
        if getattr(s,'st_file_attributes',0)&0x400 or s.st_nlink!=1:return False
        signature=(s.st_size,s.st_mtime_ns,s.st_ino)
        cached=self.cache.get(key);now=time.monotonic()
        if not cached or cached[0]!=signature or now-cached[1]>=60:
            digest=hashlib.sha256(p.read_bytes()).hexdigest();self.cache[key]=(signature,now,digest)
        return self.cache[key][2]==expected

def listener_identity(port,listeners):
    found=[c for c in listeners if c.status=='LISTEN' and c.laddr and c.laddr.port==port]
    if len(found)!=1 or found[0].laddr.ip!='127.0.0.1' or not found[0].pid:raise ValueError('nonunique loopback listener')
    p=psutil.Process(found[0].pid)
    return {'pid':p.pid,'created':p.create_time(),'exe':p.exe()}

def process_args(identity):
    p=psutil.Process(identity['pid'])
    if p.create_time()!=identity['created'] or canonical(p.exe())!=canonical(identity['exe']):raise ValueError('process generation changed')
    return p.cmdline()

def flag_path(args,flags):
    for flag in flags:
        if flag in args:
            at=args.index(flag)+1
            if at<len(args):return args[at]
    return None

def sequence_seed(document):
    if isinstance(document,dict) and document.get('schema')=='claude-fuse-monitor/1':
        seq=document.get('seq')
        if type(seq) is int and 0<=seq<10**12:return seq
    return 0

class Collector:
    def __init__(self):
        self.registry_raw=REGISTRY.read_bytes();reg=json.loads(self.registry_raw)
        rows={r['id']:r for r in reg['instances']}
        if set(rows)!=set(IDS):raise ValueError('registered targets must match the fixed id set')
        try:old=json.loads((ROOT/'state.json').read_text(encoding='utf-8'))
        except (OSError,ValueError):old={}
        self.targets=rows;self.seq=sequence_seed(old);self.verifier=HashVerifier()
        self.native_raw=(NATIVE/'approval-05.json').read_bytes();self.a=json.loads(self.native_raw)
        self.spec_bytes={i:Path(rows[i]['guard_spec']).read_bytes() for i in IDS if i!='native'}
        self.specs={i:json.loads(raw) for i,raw in self.spec_bytes.items()}
    def _sandbox(self,ident,listeners):
        from monitor_box_session import collect_box
        return collect_box(self,ident,listeners)
    def _native(self,listeners):
        from monitor_native_private import collect_native
        return collect_native(self,listeners)
    def _antigravity(self,listeners):
        from monitor_antigravity import collect_antigravity
        return collect_antigravity(self,listeners)
    def approved_digest(self,ident):
        return hashlib.sha256(self.native_raw if ident=='native' else self.spec_bytes[ident]).hexdigest()
    def collect(self):
        self.seq+=1;start=time.monotonic();rows={}
        registry_ok=REGISTRY.read_bytes()==self.registry_raw
        listeners=psutil.net_connections('tcp')
        def one(i):
            try:
                if i=='native':row=self._native(listeners)
                elif i=='antigravity':row=self._antigravity(listeners)
                else:row=self._sandbox(i,listeners)
                row['approval_sha256']=self.approved_digest(i)
                row['frozen_ok']=row.get('frozen_ok') is True and registry_ok
                return row
            except Exception as exc:
                return {'id':i,'error_type':type(exc).__name__,'binding_ok':False,'approved_node':self.a['leaf'] if i=='native' else self.specs[i]['baseline']['node']}
        with cf.ThreadPoolExecutor(max_workers=6,thread_name_prefix='FuseRead') as pool:
            for i,row in zip(IDS,pool.map(one,IDS)):rows[i]=row
        return {'schema':'claude-fuse-monitor/1','seq':self.seq,'sampled_at':time.time(),
                'duration_seconds':round(time.monotonic()-start,3),'read_only':True,'instances':rows}

def atomic_json(path,document):
    """Writes only the caller's explicitly selected observer output, never a production file."""
    p=Path(path)
    if ROOT not in p.resolve().parents:raise ValueError('observer write outside own root')
    p.parent.mkdir(exist_ok=True,parents=True)
    tmp=p.with_name(p.name+'.new')
    with tmp.open('w',encoding='utf-8',newline='\n') as f:json.dump(document,f,ensure_ascii=False,indent=2,allow_nan=False)
    os.replace(tmp,p)

if __name__=='__main__':
    import argparse
    if hasattr(os.sys.stdout,'reconfigure'):os.sys.stdout.reconfigure(encoding='utf-8')
    p=argparse.ArgumentParser();p.add_argument('--samples',type=int,default=1);p.add_argument('--interval',type=float,default=3.);p.add_argument('--output',default=str(ROOT/'state.json'));args=p.parse_args()
    if not 1<=args.samples<=100 or not 1<=args.interval<=30:raise SystemExit('bounded sample count/interval required')
    c=Collector();records=[]
    for n in range(args.samples):
        d=c.collect();records.append(d);atomic_json(args.output,d)
        if n+1<args.samples:time.sleep(args.interval)
    if args.samples>1:atomic_json(ROOT/'evidence/observation.json',{'samples':records})
    print(json.dumps(records[-1],ensure_ascii=False,indent=2))
