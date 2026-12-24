"""Bounded, read-only local Claude metadata and an isolated public Edge echo.

Never reads account data, browser tabs, cookies, credentials or private config contents.
"""
from __future__ import annotations

from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler

TRACE_URL = 'https://www.cloudflare.com/cdn-cgi/trace'
_POWERSHELL = str(Path(os.environ.get('SystemRoot') or os.environ.get('WINDIR') or '.') / 'System32/WindowsPowerShell/v1.0/powershell.exe')
_FLAGS = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
_PS = r"""
$ErrorActionPreference='Stop'
$items=@(Get-AppxPackage -Name '*Claude*' | Where-Object {
    $_.Name -match 'Claude' -and $_.Publisher -match 'Anthropic'
} | ForEach-Object {
    $exists=$false; $exe=$null
    try {
        $manifest=Get-AppxPackageManifest -Package $_.PackageFullName
        $main=@($manifest.Package.Applications.Application | Where-Object {
            [string]$_.Executable -match '^(app[\\/])?Claude\.exe$'
        } | Select-Object -First 1)
        if ($main.Count -eq 1) {
            $exe=Join-Path $_.InstallLocation ([string]$main[0].Executable)
            $exists=Test-Path -LiteralPath $exe -PathType Leaf
        }
    } catch { $exists=$false }
    $status='Unavailable'; $signer=$false
    if ($exists) {
        try {
            $sig=Get-AuthenticodeSignature -LiteralPath $exe
            $status=[string]$sig.Status
            $signer=[bool]($sig.SignerCertificate -and $sig.SignerCertificate.Subject -match 'Anthropic')
        } catch { $status='Unavailable' }
    }
    @{name=[string]$_.Name;version=[string]$_.Version;publisher_ok=$true;
      exe_present=[bool]$exists;signature_status=$status;signer_ok=[bool]$signer}
})
ConvertTo-Json -InputObject $items -Compress -Depth 3
"""


def _item(ident, title, category, status, value, evidence, reason, summary, action='无需操作。'):
    evidence = dict(evidence)
    evidence.setdefault('measured_at', datetime.now().astimezone().isoformat())
    return dict(id=ident, title=title, category=category, status=status, value=value,
                evidence=evidence, reason_code=reason, summary=summary, next_action=action)


def _inventory(deadline):
    """Current-user Get-AppxPackage; PowerShell stdout contains allowlisted fields only."""
    left = deadline - time.monotonic()
    if left <= 0.2:
        return None
    try:
        proc = subprocess.run([_POWERSHELL, '-NoProfile', '-NonInteractive', '-Command', _PS],
                              capture_output=True, timeout=left, creationflags=_FLAGS)
        if proc.returncode or len(proc.stdout) > 16384:
            return None
        data = json.loads(proc.stdout.decode('utf-8-sig'))
        if not isinstance(data, list):
            return None
        return [x for x in data if isinstance(x, dict) and x.get('publisher_ok') is True
                and re.fullmatch(r'[A-Za-z0-9.]+', str(x.get('name', '')))]
    except (OSError, subprocess.TimeoutExpired, ValueError, UnicodeError):
        return None


def _connect_browser(deadline, origin=None):
    """Connect only an explicitly provided Edge loopback CDP origin."""
    parsed_origin=urlsplit(origin or '')
    if (parsed_origin.scheme!='http' or parsed_origin.hostname not in ('127.0.0.1','::1')
            or not parsed_origin.port or parsed_origin.path not in ('','/')
            or parsed_origin.username or parsed_origin.password or parsed_origin.query or parsed_origin.fragment):
        raise ValueError('CDP origin must be explicitly supplied as loopback HTTP')
    from websocket import create_connection
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError()
    with build_opener(ProxyHandler({})).open(origin.rstrip('/')+'/json/version',
                                             timeout=min(1.5, left)) as response:
        version = json.loads(response.read(8192))
    url = version.get('webSocketDebuggerUrl', '')
    if not str(version.get('Browser', '')).startswith(('Edg/', 'Microsoft Edge/')):
        raise ValueError('Not Microsoft Edge')
    parsed = urlsplit(url)
    if parsed.scheme != 'ws' or parsed.hostname != parsed_origin.hostname or parsed.port != parsed_origin.port or not parsed.path.startswith('/devtools/browser/'):
        raise ValueError('CDP browser endpoint unavailable')
    return create_connection(url, timeout=min(1.5, max(.1, deadline - time.monotonic())),
                             suppress_origin=True, http_no_proxy=['127.0.0.1','::1'])


def _cdp(conn, method, deadline, **params):
    from websocket import WebSocketTimeoutException
    if deadline <= time.monotonic():
        raise TimeoutError()
    sequence = getattr(conn, '_health_sequence', 0) + 1
    # websocket-client Connection has a __dict__; test fixtures need no special wrapper.
    conn._health_sequence = sequence
    message = {'id': sequence, 'method': method, 'params': params}
    session = params.pop('_session', None)
    if session:
        message['sessionId'] = session
    conn.settimeout(min(1.0, max(.01, deadline - time.monotonic())))
    conn.send(json.dumps(message))
    while time.monotonic() < deadline:
        conn.settimeout(min(1.0, max(.01, deadline - time.monotonic())))
        try:
            reply = json.loads(conn.recv())
        except WebSocketTimeoutException:
            continue  # A short socket timeout is not the whole RPC deadline.
        if reply.get('id') == sequence:
            if reply.get('error'):
                raise RuntimeError('CDP command failed')
            return reply.get('result') or {}
    raise TimeoutError()


def _targets(conn, deadline):
    # Only IDs/types and exact public/blank URL/title are used; never return the table.
    return _cdp(conn, 'Target.getTargets', deadline).get('targetInfos', [])


def _own(infos, ident, url, title):
    return next((t for t in infos if t.get('targetId') == ident and t.get('type') == 'page'
                 and t.get('url') == url and t.get('title', '') == title), None)


def _browser(deadline, cdp_origin=None):
    result=_item('browser.transport','浏览器公开回显','browser','unknown',None,
                 {'source':'explicit Edge loopback CDP; own background page only'},'CDP_UNAVAILABLE','无法验证浏览器公开回显。','只读复核浏览器连接；不重启。')
    cleanup={'created':False,'close_attempted':False,'close_ack':None,'closed_readback':None,'ownership_uncertain':False}
    result['evidence']['resource_cleanup']=cleanup
    conn=None; ident=None; baseline=set()
    work_deadline=deadline-min(5,max(.25,(deadline-time.monotonic())/4))
    try:
        conn=_connect_browser(work_deadline,cdp_origin)
        baseline={t.get('targetId') for t in _targets(conn,work_deadline)}
        ident=_cdp(conn,'Target.createTarget',work_deadline,url='about:blank',background=True).get('targetId')
        if not ident or ident in baseline:
            cleanup['ownership_uncertain']=True;result['reason_code']='OWNERSHIP_UNCERTAIN';return result
        cleanup['created']=True;cleanup['target_id']=ident
        initial=next((t for t in _targets(conn,work_deadline) if t.get('targetId')==ident and t.get('type')=='page' and t.get('url')=='about:blank' and t.get('title','') in ('','about:blank')),None)
        if not initial:
            cleanup['ownership_uncertain']=True;result['reason_code']='OWNERSHIP_UNCERTAIN';return result
        session=_cdp(conn,'Target.attachToTarget',work_deadline,targetId=ident,flatten=True).get('sessionId')
        if not session:return result
        _cdp(conn,'Page.navigate',work_deadline,_session=session,url=TRACE_URL)
        expression="(() => {\n          if (location.href !== 'https://www.cloudflare.com/cdn-cgi/trace') return {url:location.href};\n          const lines=(document.body?.innerText || '').slice(0,2048).split('\\n');\n          const get=k => (lines.find(x => x.startsWith(k+'=')) || '').slice(k.length+1).trim();\n          return {url:location.href, ip:get('ip'),loc:get('loc'),\n                  timezone:Intl.DateTimeFormat().resolvedOptions().timeZone,\n                  utc_offset_minutes:-new Date().getTimezoneOffset()};\n        })()"
        value=None
        while time.monotonic()<work_deadline:
            response=_cdp(conn,'Runtime.evaluate',work_deadline,_session=session,expression=expression,returnByValue=True)
            value=(response.get('result') or {}).get('value')
            if isinstance(value,dict) and value.get('url')==TRACE_URL and value.get('ip') and value.get('loc'):break
            time.sleep(min(.1,max(0,work_deadline-time.monotonic())))
        info=next((t for t in _targets(conn,work_deadline) if t.get('targetId')==ident and t.get('type')=='page' and t.get('url')==TRACE_URL),None)
        try:ip=str(ipaddress.ip_address(value.get('ip','')))
        except (ValueError,TypeError,AttributeError):ip=None
        loc=value.get('loc') if isinstance(value,dict) else None
        zone=value.get('timezone') if isinstance(value,dict) else None
        if info and ip and isinstance(loc,str) and re.fullmatch('[A-Z]{2}',loc):
            result.update(status='pass',value={'ip':ip,'loc':loc,
                'timezone':zone if isinstance(zone,str) and re.fullmatch('[A-Za-z_]+/[A-Za-z_]+',zone) else None,
                'utc_offset_minutes':value.get('utc_offset_minutes') if type(value.get('utc_offset_minutes')) is int and -840<=value['utc_offset_minutes']<=840 else None},
                reason_code='PUBLIC_ECHO',summary='自有公开页回显，不代表Claude进程或全部协议。')
            result['evidence']['measured_at']=datetime.now().astimezone().isoformat()
        else:result['reason_code']='ECHO_INCOMPLETE'
    except Exception as exc:
        result['evidence']['error_type']=type(exc).__name__
        result['reason_code']='BROWSER_TRANSPORT_UNAVAILABLE'
    finally:
        if conn and cleanup['created']:
            try:
                # Reobserve the new ID at its allowed public/blank URL, not stale pre-navigation title.
                current=next((t for t in _targets(conn,deadline) if t.get('targetId')==ident and t.get('type')=='page'),None)
                if current is None:cleanup['closed_readback']=True
                elif current.get('url') not in ('about:blank',TRACE_URL):cleanup['ownership_uncertain']=True
                elif _own(_targets(conn,deadline),ident,current.get('url'),current.get('title','')):
                    cleanup['close_attempted']=True
                    response=_cdp(conn,'Target.closeTarget',deadline,targetId=ident)
                    cleanup['close_ack']=response.get('success') is True
                    stop=min(deadline,time.monotonic()+5)
                    while time.monotonic()<stop:
                        if not any(t.get('targetId')==ident for t in _targets(conn,stop)):
                            cleanup['closed_readback']=True;break
                        time.sleep(min(.1,max(0,stop-time.monotonic())))
                    if cleanup['closed_readback'] is None:cleanup['closed_readback']=False
                else:cleanup['ownership_uncertain']=True
            except Exception as exc:
                cleanup['error_type']=type(exc).__name__
                cleanup['closed_readback']=False
        if conn:
            try:conn.close()
            except Exception as exc:cleanup['connection_close_error_type']=type(exc).__name__
        if cleanup['created'] and cleanup['closed_readback'] is not True:
            result['status']='unknown';result['reason_code']='RESOURCE_CLEANUP_UNVERIFIED'
    return result


def collect_local(timeout: float = 20.0, offline: bool = False, cdp_origin=None) -> list[dict]:
    """Current-user metadata and optional isolated public echo; no repair/control."""
    deadline = time.monotonic() + max(.1, float(timeout))
    packages = _inventory(deadline)
    entry = packages[0] if packages else None
    if packages is None:
        inventory = _item('client.inventory', 'Claude 安装包', 'client', 'unknown', None,
                          {'source': 'current-user Get-AppxPackage'}, 'INVENTORY_UNAVAILABLE', '当前用户包元数据不可用。')
    elif not entry:
        inventory = _item('client.inventory', 'Claude 安装包', 'client', 'not_applicable', None,
                          {'source': 'current-user Get-AppxPackage'}, 'PACKAGE_NOT_FOUND', '当前用户未发现 Anthropic Claude Appx 包。')
    else:
        inventory = _item('client.inventory', 'Claude 安装包', 'client', 'pass',
                          {'name': entry['name'], 'version': entry['version']},
                          {'source': 'current-user Get-AppxPackage'}, 'PACKAGE_PRESENT', '仅验证当前用户安装包元数据。')
    signature = _item('client.signature', 'Claude 主程序签名', 'client', 'not_applicable', None,
                      {'source': 'Get-AuthenticodeSignature on package Claude.exe'}, 'PACKAGE_NOT_FOUND', '没有可验证的主程序。')
    if packages is None:
        signature.update(status='unknown', reason_code='INVENTORY_UNAVAILABLE')
    elif entry:
        status = entry.get('signature_status')
        signed = bool(entry.get('exe_present')) and status == 'Valid' and entry.get('signer_ok') is True
        state = 'pass' if signed else 'fail' if entry.get('exe_present') and status not in (None, 'Unavailable', 'UnknownError') else 'unknown'
        signature.update(status=state, value={'signature_status': status if status in
                         ('Valid', 'NotSigned', 'HashMismatch', 'NotTrusted', 'UnknownError', 'Unavailable') else 'Unavailable',
                         'anthropic_signer': bool(entry.get('signer_ok'))},
                         reason_code='VALID_ANTHROPIC' if signed else 'INVALID_SIGNATURE' if state == 'fail' else 'SIGNATURE_UNAVAILABLE',
                         summary='主程序有效且签名者为 Anthropic。' if signed else '未能验证有效的 Anthropic 主程序签名。')
    now = datetime.now().astimezone()
    tz = _item('local.timezone', '本机时区', 'local', 'info',
               {'name': now.tzname(), 'utc_offset_minutes': int(now.utcoffset().total_seconds() / 60)},
               {'source': 'Python local clock'}, 'TIMEZONE_OBSERVED', '时区不同本身不是网络故障。')
    roaming = Path(os.environ.get('APPDATA', '')) / 'Claude' if os.environ.get('APPDATA') else None
    local = Path(os.environ.get('LOCALAPPDATA', '')) / 'Claude' if os.environ.get('LOCALAPPDATA') else None
    preferences = _item('client.preferences', '偏好目录', 'client', 'info',
                        {'directory_present': bool(roaming and roaming.is_dir())},
                        {'source': 'APPDATA directory existence only'}, 'METADATA_ONLY', '未读取偏好内容。')
    data = _item('client.local_data', '本地数据目录', 'client', 'info',
                 {'directory_present': bool(local and local.is_dir())},
                 {'source': 'LOCALAPPDATA directory existence only'}, 'METADATA_ONLY', '缓存存在不是故障；未扫描账号数据。')
    protocol = _item('local.protocol', '协议覆盖范围', 'local', 'info', None,
                     {'source': 'scope declaration'}, 'LIMITED_SCOPE', '公开页面回显不能证明 Claude 进程、DNS、WebRTC 或其他协议流量。')
    try:
        browser = (_item('browser.transport', '浏览器公开回显', 'browser', 'unknown', None,
                         {'source': 'offline: CDP disabled'}, 'OFFLINE', '离线模式不连接浏览器。')
                   if offline or not cdp_origin or time.monotonic() >= deadline else _browser(deadline,cdp_origin))
    except Exception as exc:
        browser = _item('browser.transport', '浏览器公开回显', 'browser', 'unknown', None,
                        {'source': 'browser collector boundary', 'error_type': type(exc).__name__},
                        'BROWSER_UNAVAILABLE', '浏览器未完成；保留本机已测结果。')
    observed = browser.get('value') if browser.get('status') == 'pass' else None
    offset = observed.get('utc_offset_minutes') if isinstance(observed, dict) else None
    compare = _item('browser.timezone', '浏览器时区对照', 'browser',
                    'info' if type(offset) is int else 'unknown',
                    {'timezone': observed.get('timezone'), 'utc_offset_minutes': offset,
                     'same_offset': offset == tz['value']['utc_offset_minutes']}
                    if type(offset) is int else None,
                    {'source': 'own public page Intl timezone and local clock'},
                    'OFFSET_OBSERVED' if type(offset) is int else 'NOT_OBSERVED',
                    '同偏移的不同地区时区（如上海/台北）不是故障；不据此推断流量来源。')
    return [inventory, signature, browser, tz, compare, preferences, data, protocol]
