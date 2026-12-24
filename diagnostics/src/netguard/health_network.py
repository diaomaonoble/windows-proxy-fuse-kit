"""Bounded read-only probes of the already-running Mihomo and this process's path.

No App/ProxyManager, configuration changes, account content, or credential output.
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlencode, urlsplit
from urllib.request import (HTTPHandler, HTTPSHandler, ProxyHandler, Request,
                            HTTPRedirectHandler, build_opener)
from urllib.error import HTTPError

CHECKS = ('core.reachable', 'core.routing', 'egress.samples', 'route.tun_sample',
          'dns.fresh', 'tls.claude', 'tls.auth', 'tls.challenge',
          'protocol.ipv6', 'protocol.udp')
TITLES = ('主核心可读', '运行选路', '独立出口样本', '本进程TUN连接', '新鲜核心DNS',
          'Claude TLS', 'Google认证TLS', '验证码TLS', 'IPv6路径', 'UDP事务')
PS = str(Path(os.environ.get('SystemRoot') or os.environ.get('WINDIR') or '.') / 'System32/WindowsPowerShell/v1.0/powershell.exe')
_FLAGS = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


class ApiError(Exception):
    def __init__(self, kind, status=None):
        self.kind, self.status = kind, status


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise ApiError('redirect_blocked', code)


def _controller(value):
    try:
        u = urlsplit(value)
        if (u.scheme != 'http' or u.username or u.password or u.path not in ('', '/')
                or u.query or u.fragment or not u.port or not u.hostname
                or not ipaddress.ip_address(u.hostname).is_loopback):
            return None
        return f'http://[{u.hostname}]:{u.port}' if ':' in u.hostname else f'http://{u.hostname}:{u.port}'
    except (TypeError, ValueError):
        return None


def _proxy_leaf_is_non_direct(groups):
    name = 'GLOBAL'
    visited = set()
    for _ in range(12):
        if name in visited or name in ('DIRECT','REJECT','REJECT-DROP','PASS'):
            return False
        visited.add(name)
        item = groups.get(name)
        if not isinstance(item, dict):
            return False
        if item.get('type') in ('Selector','URLTest','Fallback','LoadBalance'):
            name = item.get('now')
        else:
            return bool(item.get('type')) and str(item.get('type')).lower() not in ('direct','reject','pass')
    return False


def _local_command(script, timeout):
    p = subprocess.run([PS, '-NoProfile', '-NonInteractive', '-Command', script],
                       capture_output=True, timeout=max(.2, timeout), creationflags=_FLAGS)
    if p.returncode:
        raise ApiError('local_command_failed')
    return json.loads(p.stdout.decode('utf-8-sig'))


def _scalar(text, key):
    m = re.search(r'^' + re.escape(key) + r':\s*(.*?)(?:\s+#.*)?$', text, re.M)
    if not m:
        return None
    value = m.group(1).strip()
    return value[1:-1] if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'" else value


def _running_cores(timeout=3):
    import psutil
    result=[]
    for p in psutil.process_iter(['pid','name']):
        if (p.info.get('name') or '').lower()!='mihomo.exe':continue
        try:cmd=subprocess.list2cmdline(p.cmdline())
        except (psutil.AccessDenied,psutil.NoSuchProcess):cmd=None
        result.append({'ProcessId':p.info['pid'],'CommandLine':cmd})
    return result


def _listener_ports(pid, timeout=3):
    import psutil
    return sorted({c.laddr.port for c in psutil.net_connections(kind='tcp')
                   if c.pid==pid and c.status=='LISTEN' and c.laddr})


def _discover(timeout=3):
    # Only unambiguous running core command line; never use publisher-specific paths.
    processes = _running_cores(timeout)
    candidates = []
    for p in processes if isinstance(processes, list) else [processes]:
        cmd = (p or {}).get('CommandLine') or ''
        d = re.search(r'(?:^|\s)-d\s+(?:"([^"]+)"|(\S+))', cmd)
        if not d:
            continue
        home = Path(d.group(1) or d.group(2))
        f = re.search(r'(?:^|\s)-f\s+(?:"([^"]+)"|(\S+))', cmd)
        config = Path(f.group(1) or f.group(2)) if f else home / 'config.yaml'
        if not config.is_absolute():
            config = home / config
        if config.is_file():
            candidates.append((home, config, p.get('ProcessId')))
    if len(processes) != 1 or len(candidates) != 1:
        raise ApiError('running_core_not_unique_or_config_unavailable')
    home, config, pid = candidates[0]
    text = config.read_text(encoding='utf-8-sig')  # private: never return configuration
    address = _scalar(text, 'external-controller')
    if not address:
        raise ApiError('controller_not_configured')
    if '://' not in address:
        address = 'http://' + address
    parsed = urlsplit(address)
    if parsed.hostname in ('0.0.0.0', '::') and parsed.port:
        address = f'http://127.0.0.1:{parsed.port}'
    controller = _controller(address)
    if not controller:
        raise ApiError('controller_not_loopback')
    port = _scalar(text, 'mixed-port') or _scalar(text, 'port')
    mixed = int(port) if port and port.isdecimal() and 0 < int(port) < 65536 else None
    listeners = _listener_ports(pid, timeout)
    if not isinstance(listeners, list) or urlsplit(controller).port not in listeners:
        raise ApiError('listener_ownership_unverified')
    if mixed not in listeners:mixed=None
    tun = bool(re.search(r'^tun:\s*\n(?:[ \t]+[^\n]*\n)*?[ \t]+enable:\s*true\b', text, re.M | re.I))
    return {'controller':controller, 'secret':_scalar(text, 'secret') or '',
            'mixed':mixed, 'tun':tun, 'pid':pid, 'config_path':str(config.resolve())}


def _api(context, path, timeout):
    base = _controller(context.get('controller'))
    if not base or not path.startswith('/') or not 0 < timeout <= 10:
        raise ApiError('invalid_request')
    # Only our hardcoded GET paths; never follow redirects (including auth redirects).
    if path not in ('/configs', '/version', '/proxies', '/connections') and not path.startswith('/dns/query?'):
        raise ApiError('invalid_path')
    opener = build_opener(ProxyHandler({}), HTTPHandler(), _NoRedirect())
    headers = {'Authorization':'Bearer ' + context['secret']} if context.get('secret') else {}
    try:
        with opener.open(Request(base + path, headers=headers, method='GET'), timeout=timeout) as r:
            if r.status != 200:
                raise ApiError('http_error', r.status)
            return json.loads(r.read(8_000_001))
    except HTTPError as e:
        raise ApiError('http_error', e.code) from None
    except ApiError:
        raise
    except (OSError, ValueError, TypeError):
        raise ApiError('controller_unavailable') from None


def _echo(name, proxy, timeout):
    urls = {'cloudflare':'https://www.cloudflare.com/cdn-cgi/trace',
            'ipify':'https://api.ipify.org?format=json'}
    opener = build_opener(ProxyHandler({'http':proxy, 'https':proxy}))
    try:
        with opener.open(Request(urls[name], method='GET'), timeout=timeout) as r:
            body = r.read(2049).decode('utf-8', 'replace')
            if r.status != 200 or len(body) > 2048:
                return {'http_status':r.status, 'ip':None}
            value = (dict(line.split('=',1) for line in body.splitlines() if '=' in line).get('ip')
                     if name == 'cloudflare' else json.loads(body).get('ip'))
            addr = ipaddress.ip_address(value)
            return {'http_status':r.status,'ip':str(addr) if addr.is_global else None}
    except (OSError, ValueError, TypeError, HTTPError):
        return {'http_status':None, 'ip':None}


def _tls(host, port, timeout):
    deadline = time.monotonic() + timeout
    with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
        s.settimeout(max(.01, deadline-time.monotonic()))
        s.sendall(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode('ascii'))
        head = b''
        while b'\r\n\r\n' not in head:
            left = deadline-time.monotonic()
            if left <= 0:return {'verified':False,'reason':'connect_timeout'}
            if len(head) >= 4096:return {'verified':False,'reason':'connect_header_too_large'}
            s.settimeout(left)
            chunk = s.recv(min(1024,4096-len(head)))
            if not chunk:return {'verified':False,'reason':'connect_eof'}
            head += chunk
        if not head.startswith((b'HTTP/1.1 200 ', b'HTTP/1.0 200 ')):
            return {'verified':False,'reason':'connect_rejected'}
        s.settimeout(max(.01,deadline-time.monotonic()))
        with ssl.create_default_context().wrap_socket(s, server_hostname=host) as tls:
            return {'verified':True,'tls_version':tls.version()}


def _native_tls(host, timeout, observer):
    started=time.monotonic(); ip=_resolve_host(host,min(2,timeout))
    remaining=max(.02,timeout-(time.monotonic()-started))
    with socket.create_connection((ip,443),timeout=remaining) as raw:
        raw.settimeout(remaining); source_ip,source_port=raw.getsockname()[:2]
        destination_ip=raw.getpeername()[0]
        with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as tls:
            return {'verified':True,'source_ip':source_ip,'source_port':source_port,
                    'destination_ip':destination_ip,'connections':observer(source_port),
                    'tls_version':tls.version()}


def _tun(context, timeout):
    try:
        result=_native_tls('claude.ai',timeout,lambda port:_api(context,'/connections',min(timeout,3)))
        def ip(value):
            try:
                obj=ipaddress.ip_address(value)
                return str(getattr(obj,'ipv4_mapped',None) or obj)
            except (ValueError,TypeError):return None
        candidates=[]
        for c in result.get('connections',{}).get('connections',[]):
            m=c.get('metadata') or {}; host=str(m.get('host','')).lower().rstrip('.')
            peer_ip=ip(result.get('destination_ip'))
            target_ok=(peer_ip is not None and ip(m.get('destinationIP'))==peer_ip
                       and (not host or host=='claude.ai'))
            if (str(m.get('sourcePort'))==str(result.get('source_port')) and
                ip(result.get('source_ip')) is not None and ip(m.get('sourceIP'))==ip(result.get('source_ip')) and
                str(m.get('destinationPort'))=='443' and str(m.get('network','')).lower()=='tcp' and target_ok):
                candidates.append(c)
        match=candidates[0] if len(candidates)==1 else None
        meta=(match or {}).get('metadata') or {}; typ=str(meta.get('type','')).lower()
        chains=(match or {}).get('chains') or []; direct=any(str(x).upper()=='DIRECT' for x in chains)
        status=('fail' if typ=='tun' and direct else 'pass' if typ=='tun' and chains and result.get('verified') else 'unknown')
        return {'status':status,'matched':bool(match),'tuple_candidates':len(candidates),
                'tuple_binding':'source_ip_port_and_destination_ip_port_tcp',
                'connection_type':typ if typ in ('tun','http','socks5') else None,
                'chain_hops':len(chains) if match else None,'direct_chain':direct if match else None,
                'scope':'diagnostic_process_only'}
    except (OSError,ssl.SSLError,ApiError,ValueError,TypeError):
        return {'status':'unknown','scope':'diagnostic_process_only'}


def _authority_request(path, timeout, data=None):
    if timeout <= 0:raise ApiError('authority_budget_exhausted')
    op=build_opener(ProxyHandler({}),_NoRedirect())
    try:
        with op.open(Request('https://probe.ainetid.com'+path,data=data,
                             method='POST' if data is not None else 'GET'),timeout=min(timeout,3)) as r:
            return json.loads(r.read(65536))
    except (OSError,ValueError,TypeError,HTTPError):
        raise ApiError('authority_unavailable') from None


def _authority_start(timeout):
    data=_authority_request('/dns/start',timeout,data=b'')
    host=data.get('hostname',''); ident=data.get('id','')
    if (not isinstance(host,str) or len(host)>253 or not re.fullmatch(r'[A-Za-z0-9.-]+\.dns\.ainetid\.com',host)
            or not isinstance(ident,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',ident)):
        raise ApiError('invalid_authority_response')
    return {'hostname':host,'id':ident}


def _authority_result(ident,timeout):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',ident):raise ApiError('invalid_authority_id')
    return _authority_request('/dns/'+ident,timeout)


def _dns(context, timeout):
    deadline=time.monotonic()+timeout
    def left():return max(0,deadline-time.monotonic())
    try:
        challenge=_authority_start(left()); name=challenge['hostname']
        data=_api(context,'/dns/query?'+urlencode({'name':name,'type':'A'}),min(4,left()))
        rcode=data.get('Status'); question=data.get('Question') or []
        associated=any(str(q.get('name',q.get('Name',''))).lower().rstrip('.')==name.lower().rstrip('.') and q.get('type',q.get('Qtype'))==1 for q in question if isinstance(q,dict))
        if rcode==3:return {'status':'unknown','rcode':3,'reason':'valid_nxdomain_not_fresh_upstream_proof','scope':'Mihomo_core_only'}
        if rcode!=0 or not associated or not data.get('Answer'):
            return {'status':'unknown','rcode':rcode,'reason':'positive_answer_or_question_unverified','scope':'Mihomo_core_only'}
        seen=_authority_result(challenge['id'],left()); resolvers=[]
        for item in (seen.get('resolvers') or [])[:16]:
            try:
                addr=ipaddress.ip_address(item.get('ip') if isinstance(item,dict) else item)
                if addr.is_global:resolvers.append(str(addr))
            except (ValueError,TypeError):pass
        return {'status':'pass' if resolvers else 'unknown','rcode':rcode,'question_matches':associated,
                'authority_observed':bool(resolvers),'authority_resolver_ips':sorted(set(resolvers)),
                'reason':'fresh_authority_receipt' if resolvers else 'authority_receipt_missing',
                'scope':'Mihomo_core_plus_public_authority_not_browser_or_all_system_DNS'}
    except ApiError as e:
        return {'status':'fail' if e.status==500 else 'unknown','reason':e.kind,'http_status':e.status}
    except (OSError,ValueError,TypeError,KeyError):
        return {'status':'unknown','reason':'fresh_dns_evidence_unavailable'}


def _ipv6(timeout):
    script = ("$r=@(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' "
              "-ErrorAction SilentlyContinue | Where-Object {$_.State -eq 'Alive'} | "
              "Select-Object InterfaceIndex,NextHop);ConvertTo-Json -InputObject @{routes=$r} -Compress")
    try:
        routes = _local_command(script, timeout).get('routes', [])
        if not routes:
            return {'status':'not_applicable','available_global_route':False,
                    'applicability_reason':'No active ::/0 route observed by Get-NetRoute'}
        return {'status':'unknown','available_global_route':True,
                'reason':'global_route_only_no_ipv6_egress_proof'}
    except (OSError, ValueError, TypeError, ApiError, subprocess.TimeoutExpired):
        return {'status':'unknown','reason':'route_unavailable'}


def _resolve_host(host, timeout):
    if host not in ('stun.l.google.com','claude.ai'):
        raise ApiError('unapproved_host')
    script = (f"$x=@([System.Net.Dns]::GetHostAddresses('{host}') | "
              "Where-Object {$_.AddressFamily -eq 'InterNetwork'} | "
              "Select-Object -First 1 -ExpandProperty IPAddressToString);"
              "ConvertTo-Json -InputObject $x -Compress")
    result = _local_command(script, timeout)
    address = result[0] if isinstance(result,list) and result else None
    if address and ipaddress.ip_address(address).version == 4:
        return address
    raise ApiError('dns_unavailable')


def _resolve_stun(timeout):
    return _resolve_host('stun.l.google.com', timeout)


def _udp(timeout):
    try:
        address = _resolve_stun(min(timeout, 2))
        if not address or ipaddress.ip_address(address).version != 4:
            return {'status':'unknown','reason':'stun_dns_unavailable'}
        tid = secrets.token_bytes(12)
        packet = b'\x00\x01\x00\x00\x21\x12\xa4\x42' + tid
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(min(timeout, 2))
            s.sendto(packet, (address, 19302))
            data, peer = s.recvfrom(512)
        valid = (peer[0] == address and len(data) >= 20 and data[0:2] == b'\x01\x01'
                 and data[4:8] == b'\x21\x12\xa4\x42' and data[8:20] == tid)
        return {'status':'unknown', 'transaction_matched':valid,
                'scope':'diagnostic_process_only', 'reason':'route_not_proven'}
    except (OSError, ValueError, TypeError, ApiError, subprocess.TimeoutExpired):
        return {'status':'unknown','reason':'stun_no_valid_response'}


def _row(key, status='unknown', value=None, reason=None):
    index = CHECKS.index(key)
    return {'id':key, 'title':TITLES[index], 'category':key.split('.')[0],
            'status':status, 'value':value or {}, 'evidence':{'source':'read_only_probe',
            'measured_at':datetime.now(timezone.utc).isoformat()},
            'reason_code':reason or ('observed' if status in ('pass','not_applicable','info') else 'insufficient_evidence'),
            'summary':('仅本次诊断样本，不能推断账号状态或其他进程' if status == 'pass' else '证据不足或范围有限'),
            'next_action':('无需自动更改配置' if status == 'pass' else '人工复核缺失证据；不自动调整生产代理')}


def collect_network(timeout=40.0, offline=False, controller=None, secret='', mixed_port=None):
    """Return ten JSON-native check rows within a monotonic deadline (best effort for OS DNS)."""
    rows = {key:_row(key) for key in CHECKS}
    if offline:
        return list(rows.values())
    if controller is not None and not _controller(controller):
        rows['core.reachable'] = _row('core.reachable', reason='invalid_controller')
        return list(rows.values())
    try:
        deadline = time.monotonic() + min(40, max(0, float(timeout)))
    except (TypeError, ValueError, OverflowError):
        return list(rows.values())
    def left(cap=3):
        return min(cap, max(0, deadline-time.monotonic()))
    if left() < .2:
        return list(rows.values())
    try:
        if controller is not None:
            # An explicit controller is independently useful; never borrow auto-discovered credentials.
            context={'controller':_controller(controller),'secret':secret or '',
                     'mixed':mixed_port,'tun':False,'scope':'explicit_running_controller'}
        else:
            context = _discover(left(3))
        config = _api(context, '/configs', left(3))
        version = _api(context, '/version', left(2)) if left() > .3 else {}
        if not isinstance(config, dict):
            raise ApiError('invalid_config_response')
        if controller is not None:
            reported=config.get('mixed-port')
            if context['mixed'] is None and type(reported) is int and 0<reported<65536:
                context['mixed']=reported
            tun=config.get('tun')
            context['tun']=bool(isinstance(tun,dict) and tun.get('enable') is True)
        rows['core.reachable'] = _row('core.reachable','pass',
                                      {'api_config':True,'version_read':isinstance(version,dict)})
    except (ApiError, OSError, ValueError, TypeError, subprocess.TimeoutExpired) as e:
        rows['core.reachable'] = _row('core.reachable', reason=getattr(e,'kind',type(e).__name__))
        return list(rows.values())
    mode = str(config.get('mode','')).lower()
    if mode == 'global' and left() > .2:
        try:
            groups = _api(context, '/proxies', left(2)).get('proxies', {})
            current = groups.get('GLOBAL', {}).get('now')
            # Do not serialize the proxy inventory, node names, or credentials.
            leaf = _proxy_leaf_is_non_direct(groups)
            rows['core.routing'] = _row('core.routing', 'pass' if leaf else 'unknown',
                                         {'mode':'global','selector_chosen':bool(current),
                                          'non_direct_selection':bool(leaf)})
        except (ApiError, ValueError, TypeError):
            rows['core.routing'] = _row('core.routing',value={'mode':'global'})
    elif mode == 'rule':
        rows['core.routing'] = _row('core.routing',value={'mode':'rule'},
                                     reason='target_rule_or_connection_not_proven')
    mixed = context.get('mixed')
    if mixed and left() > .3:
        proxy = f'http://127.0.0.1:{mixed}'
        echoes = {name:_echo(name,proxy,left(4)) for name in ('cloudflare','ipify') if left() > .3}
        ips = [x.get('ip') for x in echoes.values() if x.get('ip')]
        rows['egress.samples'] = _row('egress.samples', 'pass' if len(ips)==2 else 'unknown',
                                       {'samples':echoes,'scope':'explicit_local_mixed_proxy'})
        for key,host in (('tls.claude','claude.ai'),('tls.auth','accounts.google.com'),
                         ('tls.challenge','hcaptcha.com')):
            if left() < .3: break
            try:
                result = _tls(host,mixed,left(4))
                status = 'pass' if result.get('verified') else 'unknown'
                rows[key] = _row(key,status,{'sni_verified':bool(result.get('verified')),
                                              'tls_version':result.get('tls_version')})
            except (OSError, ssl.SSLError, ValueError):
                rows[key] = _row(key,reason='tls_unavailable')
    if left() > .3:
        dns = _dns(context,left(8))
        rows['dns.fresh'] = _row('dns.fresh',dns.pop('status'),dns,dns.get('reason'))
    if context.get('tun') and left() > .3:
        sample = _tun(context,left(4))
        rows['route.tun_sample'] = _row('route.tun_sample',sample.pop('status'),sample)
    if left() > .3:
        v6 = _ipv6(left(3))
        rows['protocol.ipv6'] = _row('protocol.ipv6',v6.pop('status'),v6,v6.get('reason'))
    if left() > 2:
        udp = _udp(left(3))
        rows['protocol.udp'] = _row('protocol.udp',udp.pop('status'),udp,udp.get('reason'))
    return list(rows.values())
