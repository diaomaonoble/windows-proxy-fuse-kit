"""Generic Single-Leaf Pinned-IPv4 Numeric-DoH Fail-Closed Guard (works for Claude, Antigravity, or any desktop HTTP-proxy client).

Configure your own node, pinned exit IPv4, peer IPv4, NIC name, and loopback ports in route.json (see route.example.json).
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import socketserver
import ssl
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlencode

import psutil
import yaml

GUARD = Path(__file__).resolve().parent
ROOT = GUARD.parent
CONF = ROOT / 'Proxy/config.yaml'
CORE = Path(ROUTE.get('core_exe') or (ROOT / 'Proxy/mihomo.exe'))
ROUTE_FILE = ROOT / 'route.json'
ROUTE = json.loads(ROUTE_FILE.read_bytes())
APPROVAL = GUARD / 'approval.json'
STATE, JOURNAL = GUARD / 'state.json', GUARD / 'env_journal.jsonl'
LEAF = ROUTE['node']
UPSTREAM, CONTROLLER = int(ROUTE['port']), int(ROUTE['controller'])
GATE, STATUS = int(ROUTE['gate']), int(ROUTE['status'])
PIN = ROUTE['pinned_exit_ipv4']
NODE = ROUTE['node']
PEER_V4 = ROUTE['pinned_peer_ipv4']
NIC = ROUTE['interface_name']
DNS_MODE = 'doh-ipv4-connect-literal'
DOH_HOST, DOH_IP = ROUTE.get('doh_host', 'cloudflare-dns.com'), ROUTE.get('doh_ip', '1.1.1.1')
CHECK_EVERY, LEASE = 20.0, 43.0
_STARTED = time.time()
BLOCK = ('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','198.18.0.0/15','224.0.0.0/4','240.0.0.0/4')
RULES = ['NETWORK,udp,REJECT','IP-CIDR6,::/0,REJECT,no-resolve'] + [f'IP-CIDR,{v},REJECT,no-resolve' for v in BLOCK] + [f'IP-CIDR,0.0.0.0/0,{NODE},no-resolve','MATCH,REJECT']
RUNTIME_RULES = [('Network','udp','REJECT'),('IPCIDR','::/0','REJECT')] + [('IPCIDR',v,'REJECT') for v in BLOCK] + [('IPCIDR','0.0.0.0/0',NODE),('Match','','REJECT')]
DNS = {'enable':False,'ipv6':False}  # Only the guard resolves app targets, via numeric DoH bootstrap.
APPROVED_IPS = {'4':[PIN]}
_LABEL_HOST = __import__('re').compile(r'(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\Z')

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

OPEN = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
TLS = ssl.create_default_context()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def approved_exit(ips, baseline):
    return (baseline.get('exit_ips') == APPROVED_IPS and baseline.get('exit_v6_prefixes') == []
            and ips == {'4':PIN})


def config_ok(d):
    pair = d.get('proxies') or []
    if len(pair)!=1 or not isinstance(pair[0],dict): return False
    node=pair[0]; hosts=d.get('hosts')
    return (LEAF == NODE and d.get('mixed-port') == UPSTREAM and bool(d.get('secret'))
        and d.get('external-controller') == f'127.0.0.1:{CONTROLLER}' and d.get('bind-address') == '127.0.0.1'
        and d.get('allow-lan') is False and d.get('ipv6') is False and d.get('mode') == 'rule'
        and d.get('tun') == {'enable':False} and d.get('dns') == DNS and d.get('rules') == RULES
        and d.get('interface-name') == NIC and bool((psutil.net_if_stats().get(NIC) or [False])[0])
        and set(d) == {'mixed-port','external-controller','secret','mode','allow-lan','bind-address','ipv6','tun','dns','hosts','log-level','interface-name','proxies','rules'}
        and set(node) == {'name','type','server','port','username','password','tls','skip-cert-verify','sni','udp','ip-version'}
        and node.get('name') == NODE and node.get('type') == 'socks5' and node.get('tls') is True and node.get('skip-cert-verify') is False
        and node.get('sni') == node.get('server')
        and node.get('udp') is False and node.get('ip-version')=='ipv4'
        # The TLS name stays the provider hostname; mihomo dials it only via this single pinned IPv4 (no system/TUN DNS).
        and isinstance(node.get('server'),str) and public_ipv4(node['server']) is None and _LABEL_HOST.fullmatch(node['server']) is not None
        and isinstance(hosts,dict) and hosts == {node['server']: PEER_V4} and public_ipv4(PEER_V4) is not None
        and all(isinstance(node[k],str) and node[k] for k in ('username','password'))
        and type(node['port']) is int and 0<node['port']<65536)


def baseline_ok(b):
    return (b.get('core_exe') == str(CORE) and b.get('node') == NODE and LEAF == NODE
            and b.get('dns_mode') == DNS_MODE and approved_exit({'4':PIN}, b)
            and tuple(b.get(k) for k in ('upstream_port','controller_port','gate_port','status_port')) == (UPSTREAM,CONTROLLER,GATE,STATUS)
            and b.get('config_sha256') == digest(CONF) and b.get('route_sha256') == digest(ROUTE_FILE)
            and b.get('guard_sha256') == digest(Path(__file__)) and b.get('core_sha256') == digest(CORE))


def identity(ports):
    rows = psutil.net_connections('tcp')
    owners = []
    for port in ports:
        s = [c for c in rows if c.status == 'LISTEN' and c.laddr and c.laddr.port == port]
        if len(s) != 1 or s[0].laddr.ip != '127.0.0.1' or not s[0].pid:
            return None
        owners.append(s[0].pid)
    if len(set(owners)) != 1:
        return None
    p = psutil.Process(owners[0]); exe = p.exe(); args = p.cmdline()[1:]
    if ports == (UPSTREAM,CONTROLLER):
        if (Path(exe) != CORE or len(args)!=4 or args[::2]!=['-d','-f']
                or Path(args[1])!=CORE.parent or Path(args[3])!=CONF):
            return None
    elif ports == (STATUS,GATE):
        python=Path(sys.executable)
        if (Path(exe) not in (python.with_name('python.exe'),python.with_name('pythonw.exe'))
                or len(args)!=2 or args[0]!='-B' or Path(args[1])!=Path(__file__)):
            return None
    return {'pid':p.pid,'created':round(p.create_time(),3),'exe':exe}


def runtime_ok(d):
    def get(path):
        req=urllib.request.Request(f'http://127.0.0.1:{CONTROLLER}{path}',headers={'Authorization':'Bearer '+d['secret']})
        with OPEN.open(req,timeout=2) as res:
            return json.load(res)
    cfg=get('/configs')
    live=get('/proxies/'+quote(NODE,safe=''))
    return (cfg['mixed-port']==UPSTREAM and cfg['mode']=='rule' and cfg['ipv6'] is False
            and cfg['allow-lan'] is False and cfg['bind-address']=='127.0.0.1' and cfg['tun']['enable'] is False
            and live.get('type')=='Socks5' and live.get('name')==NODE
            and [(r['type'],r['payload'],r['proxy']) for r in get('/rules')['rules']]==RUNTIME_RULES)


def public_ipv4(text):
    try: addr=ipaddress.IPv4Address(text) if isinstance(text,str) else None
    except ValueError:return None
    return str(addr) if (addr and addr.is_global and not addr.is_multicast and not addr.is_reserved) else None


class IPv4Tunnel(http.client.HTTPSConnection):
    def __init__(self, host, address):
        super().__init__('127.0.0.1',UPSTREAM,timeout=15.0,context=TLS)
        self.origin_name=host
        self.set_tunnel(address,443)

    def connect(self):
        # The HTTP CONNECT target is numeric. TLS still validates the DNS name.
        http.client.HTTPConnection.connect(self)
        self.sock=TLS.wrap_socket(self.sock,server_hostname=self.origin_name)


def https_via_ipv4(host, path, address, accept='*/*'):
    if not public_ipv4(address):raise ValueError('non-public target')
    c=IPv4Tunnel(host,address)
    try:
        c.request('GET',path,headers={'Host':host,'Accept':accept,'User-Agent':'ag-fuse/2','Accept-Encoding':'identity','Connection':'close'})
        with c.getresponse() as response:
            if response.status!=200:
                raise OSError(f'HTTPS returned {response.status}')
            body=response.read(65537)
            if len(body)>65536:raise ValueError('oversized response')
            return body.decode('utf-8')
    finally:c.close()


def select_ipv4_answer(host, doc):
    def name(value):return value.rstrip('.').lower() if isinstance(value,str) else None
    def ttl(row):return min(row['TTL'],300) if type(row.get('TTL')) is int and row['TTL']>=0 else 0
    owner=name(host)
    if not isinstance(doc,dict) or doc.get('Status')!=0 or doc.get('TC') is True:return None
    q=doc.get('Question')
    if not isinstance(q,list) or len(q)!=1 or not isinstance(q[0],dict) or name(q[0].get('name'))!=owner or q[0].get('type')!=1:
        return None
    answers=doc.get('Answer',[])
    if not isinstance(answers,list) or len(answers)>256:return None
    seen=set(); limit=300
    for _ in range(9):
        if not owner or owner in seen:return None
        seen.add(owner)
        rows=[r for r in answers if isinstance(r,dict) and name(r.get('name'))==owner]
        aliases=[r for r in rows if r.get('type')==5]
        if aliases:
            if len(aliases)!=1 or any(r.get('type')==1 for r in rows):return None
            owner=name(aliases[0].get('data'));limit=min(limit,ttl(aliases[0]));continue
        for r in rows:
            address=public_ipv4(r.get('data')) if r.get('type')==1 else None
            if address:return address,min(limit,ttl(r))
        break
    return None


_dns_cache={}
_dns_lock=threading.Lock()


def resolve_ipv4(host, *, fresh=False):
    host=host.rstrip('.').lower()
    if not fresh:
        with _dns_lock:
            cached=_dns_cache.get(host)
            if cached and cached[1]>time.monotonic():return cached[0]
    try:
        path='/dns-query?'+urlencode({'name':host,'type':'A'})
        raw=https_via_ipv4(DOH_HOST,path,DOH_IP,'application/dns-json')
        result=select_ipv4_answer(host,json.loads(raw))
    except (OSError,ValueError,TypeError,http.client.HTTPException):result=None
    address,ttl=result if result else (None,15)
    with _dns_lock:
        if len(_dns_cache)>=1024:_dns_cache.clear()
        _dns_cache[host]=(address,time.monotonic()+ttl)
    return address


def http_via_proxy(host, path):
    addr=resolve_ipv4(host,fresh=True)
    if not addr:raise OSError('no confirmed IPv4 target')
    return https_via_ipv4(host,path,addr)


def probe_once():
    out={'observed_at':time.time(),'probe_ok':False,'exit_ips':{},'sources':{},'errors':[]}
    def trace():
        return dict(x.split('=',1) for x in http_via_proxy('www.cloudflare.com','/cdn-cgi/trace').splitlines() if '=' in x)
    def ipify():
        return json.loads(http_via_proxy('api.ipify.org','/?format=json'))
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for label, result in {'cloudflare':pool.submit(trace),'ipify':pool.submit(ipify)}.items():
            try:
                d=result.result(); ip=ipaddress.ip_address(d['ip'])
                if ip.version != 4 or not ip.is_global:
                    raise ValueError('not a global IPv4')
                out['sources'][label]=str(ip)
                if label=='cloudflare':out['colo'],out['country']=d.get('colo'),d.get('loc')
            except (OSError,ValueError,TypeError,KeyError,http.client.HTTPException) as exc:
                out['errors'].append(label+':'+type(exc).__name__)
    vals=list(out['sources'].values())
    if len(vals)==2 and vals[0]==vals[1]:
        out['exit_ips']={'4':vals[0]};out['probe_ok']=True
    elif len(vals)==2:
        out['errors'].append('public_ipv4_disagreement')
    out['observed_at']=time.time()
    return out


def journal(event, **fields):
    with JOURNAL.open('a',encoding='utf-8') as f:
        f.write(json.dumps({'at':time.time(),'event':event,**fields},ensure_ascii=False)+'\n')

_gate_lock=threading.Lock()
_gate={'value':'closed','expires':0.0}
_active=set()


def _open_locked():
    return _gate['value']=='open' and time.monotonic()<_gate['expires']


def gate_value():
    with _gate_lock:
        return 'open' if _open_locked() else 'closed'


def set_gate(value, reasons):
    with _gate_lock:
        changed=_gate['value']!=value
        _gate.update(value=value,expires=time.monotonic()+LEASE if value=='open' else 0.0)
        doomed=tuple(_active) if value=='closed' else ()
        for pair in doomed:
            for s in pair:
                try:s.shutdown(socket.SHUT_RDWR)
                except OSError:pass
    if changed:
        journal('gate',gate=value,reasons=reasons)


def publish(state):
    tmp=STATE.with_name(STATE.name+'.new')
    tmp.write_text(json.dumps(state,ensure_ascii=False,indent=2),encoding='utf-8')
    os.replace(tmp,STATE)


def check_loop(baseline, approval_hash):
    last=None; original_core=None
    while True:
        reasons=[]; net={}; core=None; node_ok=False; dns_ok=False
        try:
            if digest(APPROVAL)!=approval_hash or not baseline_ok(baseline):
                reasons.append('fingerprints.content_drift')
            else:
                config=yaml.safe_load(CONF.read_bytes())
                dns_ok=config_ok(config)
                if not dns_ok:reasons.append('config.not_ipv4_only_or_bind')
                core=identity((UPSTREAM,CONTROLLER))
                if core is None or (original_core is not None and core!=original_core):
                    reasons.append('core.identity_unconfirmed')
                if not reasons:
                    original_core=core
                    node_ok=runtime_ok(config)
                    if not node_ok:
                        reasons.append('runtime_node.drift')
                    else:
                        net=probe_once()
                        if not net['probe_ok']:net=probe_once()  # one immediate retry before closing
                        if not net['probe_ok']:reasons.append('observation.probe_failed_or_unknown')
                        elif net.get('country')!='TW':reasons.append('observation.not_tw')
                        elif not approved_exit(net['exit_ips'],baseline):reasons.append('exit_ips.drift_or_family_change')
                        if identity((UPSTREAM,CONTROLLER))!=core:reasons.append('core.identity_unconfirmed')
                        if digest(APPROVAL)!=approval_hash or not baseline_ok(baseline):reasons.append('fingerprints.content_drift')
        except Exception:
            reasons.append('observation.stale_or_invalid')
        gate='closed' if reasons else 'open'
        state={'schema':'antigravity-fuse-state/1','gate':gate,'checked_at':time.time(),
               'decision':{'ok':not reasons,'reasons':reasons},
               'guard':{'pid':os.getpid(),'started_at':_STARTED,'core':core},
               'network':{**net,'chains':[NODE] if node_ok else [],'dns_ok':dns_ok,'dns_mode':DNS_MODE if dns_ok else None},
               'runtime_node':NODE if node_ok else None,'node_ok':node_ok}
        try:
            if reasons:set_gate('closed',reasons)
            publish(state)
            if not reasons:set_gate('open',[])
            tag=(gate,tuple(reasons))
            if tag!=last:journal('check',gate=gate,reasons=reasons,exit_ips=net.get('exit_ips',{}))
            last=tag
        except OSError:
            try:set_gate('closed',['state.write_failed'])
            except OSError:pass
        time.sleep(CHECK_EVERY)

_LABEL=re.compile(rb'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')


def valid_connect(head):
    # Only domain-name CONNECT. Block both IPv6 literals and IPv4-mapped notation before Mihomo.
    line=head.split(b'\r\n',1)[0].split(b' ')
    if len(line)!=3 or line[0]!=b'CONNECT' or line[2] not in (b'HTTP/1.0',b'HTTP/1.1'):
        return False
    host, sep, port=line[1].rpartition(b':')
    labels=host.removesuffix(b'.').split(b'.')
    return (bool(sep) and 0<len(port)<=5 and port.isdigit() and 0<int(port)<65536
            and len(host)<=254 and len(labels)>1 and all(_LABEL.fullmatch(x) for x in labels)
            and not labels[-1].isdigit() and not re.fullmatch(rb'0[xX][0-9a-fA-F]+',labels[-1]))


class GateHandler(socketserver.BaseRequestHandler):
    def reject(self, reason):
        try:
            self.request.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\nX-Antigravity-Fuse: '+reason+b'\r\n\r\n')
        except OSError:pass

    def handle(self):
        client=self.request;client.settimeout(6)
        buf=b''
        try:
            while b'\r\n\r\n' not in buf and len(buf)<32768:
                chunk=client.recv(4096)
                if not chunk:return
                buf+=chunk
        except OSError:return
        if gate_value()!='open':
            self.reject(b'closed');return
        if b'\r\n\r\n' not in buf or len(buf)>32768 or not valid_connect(buf):
            self.reject(b'invalid-connect');return
        name,_,port=buf.split(b' ',2)[1].rpartition(b':')
        address=public_ipv4(resolve_ipv4(name.decode('ascii').rstrip('.').lower()))
        if gate_value()!='open':
            self.reject(b'closed');return
        if not address:
            self.reject(b'no-public-ipv4');return
        authority=address.encode('ascii')+b':'+port
        # Rebuild the proxy envelope; preserve only the following client TLS bytes.
        buf=b'CONNECT '+authority+b' HTTP/1.1\r\nHost: '+authority+b'\r\n\r\n'+buf.partition(b'\r\n\r\n')[2]
        try:upstream=socket.create_connection(('127.0.0.1',UPSTREAM),timeout=5)
        except OSError:
            self.reject(b'upstream-unavailable');return
        pair=(client,upstream)
        with upstream:
            with _gate_lock:
                accepted=_open_locked()
                if accepted:_active.add(pair)
            if not accepted:
                self.reject(b'closed');return
            try:
                client.settimeout(1);upstream.settimeout(1)
                upstream.sendall(buf)
                def pump(src,dst):
                    try:
                        while gate_value()=='open':
                            try:b=src.recv(65536)
                            except TimeoutError:continue
                            if not b or gate_value()!='open':break
                            dst.sendall(b)
                    except OSError:pass
                    finally:
                        try:dst.shutdown(socket.SHUT_WR)
                        except OSError:pass
                t=threading.Thread(target=pump,args=(client,upstream),daemon=True);t.start()
                pump(upstream,client);t.join(timeout=1.2)
            except OSError:pass
            finally:
                with _gate_lock:_active.discard(pair)


class StatusHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path!='/state':
            self.send_error(404);return
        try:state=json.loads(STATE.read_bytes())
        except (OSError,ValueError):state={}
        if (state.get('guard') or {}).get('pid')!=os.getpid():
            state={'schema':'antigravity-fuse-state/1','guard':{'pid':os.getpid(),'started_at':_STARTED},'gate':'closed','decision':{'ok':False,'reasons':['observation.starting']}}
        elif state.get('gate')=='open' and gate_value()!='open':
            state.update(gate='closed',decision={'ok':False,'reasons':['observation.stale_or_invalid']})
        with _gate_lock:
            # Ephemeral loopback evidence only; do not expose request hosts or content.
            pairs=[]
            for client,upstream in _active:
                try:pairs.append([client.getpeername()[1],upstream.getsockname()[1]])
                except OSError:pass
        state['active_port_pairs']=pairs
        body=json.dumps(state,ensure_ascii=False).encode('utf-8')
        self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def log_message(self,*a):pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=False
    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        super().server_bind()
    daemon_threads=True


class StateServer(ThreadingHTTPServer):
    allow_reuse_address=False
    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        super().server_bind()

def main():
    if sys.flags.optimize:return 2
    raw=APPROVAL.read_bytes();doc=json.loads(raw);base=doc['baseline']
    # No runtime re-pinning. An absent or altered approval must never create a new baseline.
    if doc.get('schema')!='antigravity-fuse/1' or not baseline_ok(base) or not config_ok(yaml.safe_load(CONF.read_bytes())):
        return 3
    with Server(('127.0.0.1',GATE),GateHandler) as gate, StateServer(('127.0.0.1',STATUS),StatusHandler) as status:
        threading.Thread(target=gate.serve_forever,daemon=True).start()
        threading.Thread(target=check_loop,args=(base,hashlib.sha256(raw).hexdigest()),daemon=True).start()
        status.serve_forever()
    return 0

if __name__=='__main__':sys.exit(main())
