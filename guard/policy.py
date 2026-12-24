"""Fail-closed, read-only network guard. No configuration or controller writes.

The public DNS challenge proves only this probe's explicit proxy/DoH path, not
all application/OS DNS traffic. Approval and immutable baseline storage belong
to the caller; this module never learns a new baseline during inspection.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import subprocess
import time
from urllib.parse import urlsplit
import urllib.request

import psutil
import yaml

_LEAF_TYPES = frozenset({'http', 'socks5', 'ss', 'vmess', 'vless', 'trojan'})
_RUNTIME_LEAF_TYPES = {'http': 'http', 'socks5': 'socks5', 'ss': 'ss',
                       'shadowsocks': 'ss', 'vmess': 'vmess', 'vless': 'vless',
                       'trojan': 'trojan'}
_DNS_SERVICE = 'https://probe.ainetid.com'
_MAX_CONTROLLER = 8 * 1024 * 1024


class _UniqueKeysLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                if key in seen:
                    raise ValueError('duplicate_yaml_key')
                seen.add(key)
            except TypeError as exc:
                raise ValueError('invalid_yaml_key') from exc
        return super().construct_mapping(node, deep=deep)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(',', ':')).encode('utf-8')).hexdigest()


def _nonempty(value):
    return isinstance(value, str) and bool(value.strip()) and value == value.strip()


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def _url(value, *, local=False):
    if not _nonempty(value):
        raise ValueError('invalid_url')
    try:
        parsed = urlsplit(value)
        valid = (parsed.scheme == ('http' if local else 'https')
                 and parsed.hostname == '127.0.0.1' if local else parsed.scheme == 'https')
        if (not valid or not parsed.hostname or parsed.username is not None or parsed.password is not None
                or parsed.fragment or (local and (not parsed.port or parsed.path not in ('', '/') or parsed.query))
                or parsed.port == 0 or parsed.hostname.endswith('.') or '\\' in value
                or any(c.isspace() for c in value)):
            raise ValueError('invalid_url')
        return parsed
    except (ValueError, AttributeError):
        raise ValueError('invalid_url') from None


def _ip(value):
    if not isinstance(value, str):
        raise ValueError('invalid_ip')
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError('invalid_ip') from None
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        raise ValueError('invalid_ip')
    return str(address)


def _contract(config):
    if not isinstance(config, dict):
        raise ValueError('config_must_be_mapping')
    required = ('config_path', 'controller_url', 'listener', 'group', 'leaf',
                'protected_domains', 'doh_url', 'expected_ip', 'expected_dns_ips',
                'relay_port', 'check_interval', 'lease_seconds', 'canary_host', 'trace_url')
    if any(key not in config for key in required):
        raise ValueError('missing_guard_config_key')
    path = config['config_path']
    if not _nonempty(path) or not Path(path).is_absolute():
        raise ValueError('invalid_config_path')
    _url(config['controller_url'], local=True)
    if 'controller_secret' in config and not isinstance(config['controller_secret'], str):
        raise ValueError('invalid_controller_secret')
    listener = config['listener']
    if (not isinstance(listener, dict) or set(listener) != {'name', 'type', 'listen', 'port', 'proxy'}
            or not _nonempty(listener['name']) or listener['type'] != 'http'
            or listener['listen'] != '127.0.0.1' or not _port(listener['port'])
            or not _nonempty(listener['proxy'])):
        raise ValueError('invalid_dedicated_http_listener')
    if (not _nonempty(config['group']) or not _nonempty(config['leaf'])
            or config['group'] == config['leaf'] or listener['proxy'] != config['group']):
        raise ValueError('invalid_group_or_leaf')
    domains = config['protected_domains']
    if (not isinstance(domains, list) or not domains or len(domains) != len(set(map(str, domains)))
            or any(not isinstance(domain, str) or not re.fullmatch(
                r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', domain) for domain in domains)):
        raise ValueError('invalid_protected_domains')
    _url(config['doh_url'])
    trace = _url(config['trace_url'])
    if trace.hostname != config['canary_host'] or not isinstance(config['canary_host'], str):
        raise ValueError('trace_canary_host_mismatch')
    if not _port(config['relay_port']) or config['relay_port'] == listener['port'] or config['relay_port'] == urlsplit(config['controller_url']).port:
        raise ValueError('invalid_relay_port')
    if (type(config['check_interval']) not in (int, float) or type(config['lease_seconds']) not in (int, float)
            or not 0 < config['check_interval'] < config['lease_seconds'] < 3600):
        raise ValueError('invalid_check_interval_or_lease')
    if type(config.get('tun_required', True)) is not bool:
        raise ValueError('invalid_tun_requirement')
    initial = config['expected_ip'] == '' and config['expected_dns_ips'] == []
    if not initial:
        _ip(config['expected_ip'])
    expected = config['expected_dns_ips']
    if (not isinstance(expected, list) or (not expected and not initial)
            or any(not isinstance(item, str) for item in expected)
            or len(expected) != len(set(expected))):
        raise ValueError('missing_expected_resolvers')
    for value in expected:
        _ip(value)
    try:
        return Path(path).resolve(strict=True)
    except OSError:
        raise ValueError('config_path_unreadable') from None


def _disk_identity(config, path):
    try:
        disk = yaml.load(path.read_text(encoding='utf-8-sig'), Loader=_UniqueKeysLoader)
    except (OSError, UnicodeError, yaml.YAMLError):
        # Parser errors may quote a YAML line containing a leaf credential.
        raise ValueError('unreadable_or_invalid_disk_yaml') from None
    if not isinstance(disk, dict):
        raise ValueError('invalid_disk_config')
    dns = disk.get('dns')
    if not isinstance(dns, dict) or dns.get('enable') is not True:
        raise ValueError('dns_not_enabled_on_disk')
    declarations = dns.get('nameserver-policy')
    if not isinstance(declarations, dict):
        raise ValueError('dns_policy_missing')
    expected = [config['doh_url'] + '#' + config['group']]
    for domain in config['protected_domains']:
        if declarations.get('+.' + domain) != expected:
            raise ValueError('protected_dns_policy_mismatch')
    # A narrower suffix/exact match can win over +.domain. Unknown selector
    # syntax (geosite/rule-set/etc.) cannot be proved disjoint, so fail closed.
    for key in declarations:
        if not isinstance(key, str):
            raise ValueError('dns_policy_selector_unverified')
        if key in ('+.' + domain for domain in config['protected_domains']):
            continue
        suffix = key.removeprefix('+.').removeprefix('.')
        if not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', suffix):
            raise ValueError('dns_policy_selector_unverified')
        if any(suffix == domain or suffix.endswith('.' + domain)
               for domain in config['protected_domains']):
            raise ValueError('protected_dns_policy_shadowed')
    listener = config['listener']
    listeners = disk.get('listeners')
    if not isinstance(listeners, list) or any(not isinstance(x, dict) for x in listeners):
        raise ValueError('listeners_invalid')
    matches = [x for x in listeners if x.get('name') == listener['name'] or x.get('port') == listener['port']]
    if len(matches) != 1 or matches[0] != listener:
        raise ValueError('dedicated_listener_mismatch')
    groups = disk.get('proxy-groups')
    leaves = disk.get('proxies')
    if not isinstance(groups, list) or not isinstance(leaves, list) or any(
            not isinstance(x, dict) for x in groups + leaves):
        raise ValueError('groups_or_leaves_invalid')
    group = [x for x in groups if x.get('name') == config['group']]
    leaf = [x for x in leaves if x.get('name') == config['leaf']]
    if (len(group) != 1 or group[0].get('type') != 'select'
            or group[0].get('proxies') != [config['leaf']] or len(leaf) != 1):
        raise ValueError('group_not_single_leaf')
    endpoint = leaf[0]
    kind = endpoint.get('type')
    if kind not in _LEAF_TYPES or not _nonempty(endpoint.get('server')) or not _port(endpoint.get('port')):
        raise ValueError('unsupported_or_invalid_leaf')
    leaf_digest = _digest(endpoint)
    # Bind approval to the complete disk routing context, not just the listed
    # suffixes. DNS defaults/overrides, mode, rules and providers can all alter
    # the effective route; unknown future Mihomo keys also require reapproval.
    fingerprint = _digest({'disk': disk, 'protected_domains': config['protected_domains'],
                           'doh_url': config['doh_url']})
    mode = disk.get('mode', 'rule')
    if mode not in ('rule', 'global', 'direct'):
        raise ValueError('disk_mode_unverified')
    return fingerprint, leaf_digest, kind, mode


def validate(config: dict) -> dict:
    """Validate caller contract and live on-disk YAML; never return credentials."""
    path = _contract(config)
    fingerprint, leaf_digest, _, _ = _disk_identity(config, path)
    return {'fingerprint': fingerprint, 'leaf_digest': leaf_digest, 'config_path': str(path),
            'listener': dict(config['listener']), 'group': config['group'],
            'leaf': config['leaf'], 'doh_url': config['doh_url']}


def stage_candidate(config: dict) -> dict:
    """Read-only live proposal; only a fully measured result can be approved by a caller.

    Schema: stage_ok (bool), reasons (list[str]), observed (inspect observation),
    candidate (redacted dict on success, None on failure). No baseline is written.
    """
    observed = {'exit_ip': None, 'dns_ips': [], 'tun': None, 'chain': None,
                'fingerprint': None}
    try:
        identity = validate(config)
    except Exception as exc:
        return {'stage_ok': False, 'reasons': ['stage_invalid:' + type(exc).__name__],
                'observed': observed, 'candidate': None}
    observed, reasons = _inspect_live(config, identity)
    candidate = None
    if not reasons:
        candidate = {**identity, 'expected_ip': observed['exit_ip'],
                     'expected_dns_ips': list(observed['dns_ips']),
                     'tun_required': config.get('tun_required', True),
                     'credentials': '[REDACTED]'}
    return {'stage_ok': not reasons, 'reasons': reasons, 'observed': observed,
            'candidate': candidate}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def _controller_get(config, path):
    """Only two fixed read-only GETs to literal IPv4 loopback, no proxy/redirect."""
    if path not in ('/configs', '/proxies'):
        raise ValueError('controller_get_not_whitelisted')
    _url(config['controller_url'], local=True)
    url = config['controller_url'].rstrip('/') + path
    headers = {'Accept': 'application/json'}
    if config.get('controller_secret'):
        headers['Authorization'] = 'Bearer ' + config['controller_secret']
    request = urllib.request.Request(url, headers=headers, method='GET')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    with opener.open(request, timeout=2) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError('controller_response_not_exact')
        body = response.read(_MAX_CONTROLLER + 1)
    if len(body) > _MAX_CONTROLLER:
        raise ValueError('controller_response_too_large')
    result = json.loads(body)
    if not isinstance(result, dict):
        raise ValueError('controller_response_invalid')
    return result


def _ownership(config, config_path):
    """Exact unique Mihomo PID owns both controller and dedicated listener."""
    controller_port = urlsplit(config['controller_url']).port
    listener = config['listener']
    cores = []
    for process in psutil.process_iter(['pid', 'name', 'cmdline']):
        if (process.info.get('name') or '').lower() in ('mihomo.exe', 'mihomo'):
            cores.append(process)
    if len(cores) != 1:
        raise ValueError('mihomo_process_not_unique')
    process = cores[0]
    args = process.info.get('cmdline') or []
    declared = []
    for index, arg in enumerate(args):
        if arg in ('-f', '--config') and index + 1 < len(args):
            declared.append(args[index + 1])
        elif arg.startswith('--config='):
            declared.append(arg.partition('=')[2])
    if len(declared) != 1 or Path(declared[0]).resolve() != config_path:
        raise ValueError('mihomo_config_path_unverified')
    sockets = psutil.net_connections(kind='tcp')
    for port in (listener['port'], controller_port):
        matches = [s for s in sockets if s.status == psutil.CONN_LISTEN and s.laddr and s.laddr.port == port]
        if len(matches) != 1 or matches[0].pid != process.pid or matches[0].laddr.ip != '127.0.0.1':
            raise ValueError('mihomo_listener_ownership_unverified')
    return process.pid


def _matching_connection(config, payload, source):
    if not isinstance(payload, dict) or not isinstance(payload.get('connections'), list):
        return False
    listener = config['listener']
    matched = []
    for entry in payload['connections']:
        if not isinstance(entry, dict):
            continue
        meta = entry.get('metadata')
        if (isinstance(meta, dict) and str(meta.get('sourceIP')) == source[0]
                and str(meta.get('sourcePort')) == str(source[1])
                and str(meta.get('destinationPort')) == '443'
                and meta.get('host', '').lower().rstrip('.') == config['canary_host']
                and str(meta.get('network', '')).lower() == 'tcp'):
            matched.append(entry)
    if len(matched) != 1:
        return False
    entry = matched[0]
    meta = entry['metadata']
    return (meta.get('inboundIP') == listener['listen']
            and str(meta.get('inboundPort')) == str(listener['port'])
            and meta.get('inboundName') == listener['name']
            and meta.get('specialProxy') == config['group']
            and entry.get('chains') == [config['leaf'], config['group']])


def _get_connections(config):
    # Separate fixed GET whitelist: only used while the local TLS socket is live.
    path = '/connections'
    _url(config['controller_url'], local=True)
    url = config['controller_url'].rstrip('/') + path
    headers = {'Accept': 'application/json'}
    if config.get('controller_secret'):
        headers['Authorization'] = 'Bearer ' + config['controller_secret']
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    with opener.open(urllib.request.Request(url, headers=headers, method='GET'), timeout=2) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError('connection_status_unverified')
        body = response.read(_MAX_CONTROLLER + 1)
    if len(body) > _MAX_CONTROLLER:
        raise ValueError('connection_status_oversize')
    return json.loads(body)


def _tls_canary(config):
    listener = config['listener']
    host = config['canary_host']
    deadline = time.monotonic() + 8
    with socket.create_connection((listener['listen'], listener['port']), timeout=4) as raw:
        source = raw.getsockname()[:2]
        raw.sendall(('CONNECT ' + host + ':443 HTTP/1.1\r\nHost: ' + host + ':443\r\n\r\n').encode('ascii'))
        head = b''
        while b'\r\n\r\n' not in head:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or len(head) >= 4096:
                raise ValueError('connect_header_unverified')
            raw.settimeout(remaining)
            chunk = raw.recv(min(1024, 4096 - len(head)))
            if not chunk:
                raise ValueError('connect_eof')
            head += chunk
        if not head.startswith((b'HTTP/1.1 200 ', b'HTTP/1.0 200 ')):
            raise ValueError('connect_rejected')
        raw.settimeout(max(.01, deadline - time.monotonic()))
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            if not tls.version() or not _matching_connection(config, _get_connections(config), source):
                raise ValueError('tls_dedicated_chain_unverified')
    return [config['leaf'], config['group']]


def _proxy_url(config):
    return 'http://127.0.0.1:' + str(config['listener']['port'])


def _curl(config, url, *, method='GET', packet=None, accept='application/json'):
    """HTTPS through exact local proxy only; no curlrc, redirect or direct fallback."""
    _url(url)
    if method not in ('GET', 'POST'):
        raise ValueError('invalid_probe_method')
    marker = b'\n__GUARD_METADATA__'
    system_root = os.environ.get('SystemRoot') or os.environ.get('WINDIR')
    curl_path = Path(system_root) / 'System32' / 'curl.exe' if system_root else None
    if curl_path is None or not curl_path.is_absolute() or not curl_path.is_file():
        raise ValueError('windows_system_curl_unavailable')
    args = [str(curl_path), '--disable', '--silent', '--show-error', '--proto', '=https',
            '--proxy', _proxy_url(config), '--noproxy', '', '--max-time', '8',
            '--connect-timeout', '4', '--max-filesize', '8192', '--request', method,
            '-H', 'Accept: ' + accept]
    if packet is not None:
        args += ['-H', 'Content-Type: application/dns-message', '--data-binary', '@-']
    args += ['--write-out', marker.decode('ascii') + '%{http_code}|%{remote_ip}', url]
    env = {k: v for k, v in os.environ.items() if k.lower() not in
           ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')}
    result = subprocess.run(args, input=packet, capture_output=True, timeout=9, env=env,
                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    body, sep, info = result.stdout.rpartition(marker)
    if result.returncode or not sep:
        raise ValueError('probe_transport_unverified')
    status, remote = info.strip().decode('ascii').split('|', 1)
    if status != '200' or remote != '127.0.0.1' or len(body) > 8192:
        raise ValueError('probe_proxy_or_status_unverified')
    return body


def _trace_probe(config):
    body = _curl(config, config['trace_url'])
    records = body.decode('ascii').splitlines()
    values = [line.partition('=')[2] for line in records if line.startswith('ip=')]
    if len(values) != 1:
        raise ValueError('trace_ip_unverified')
    return _ip(values[0])


def _dns_query(host):
    if not re.fullmatch(r'(?:[a-z0-9-]{1,63}\.)+dns\.ainetid\.com', host):
        raise ValueError('invalid_dns_challenge_host')
    question = b''.join(bytes([len(s)]) + s.encode('ascii') for s in host.split('.'))
    return struct.pack('!HHHHHH', secrets.randbelow(65536), 0x0100, 1, 0, 0, 0) + question + b'\0\0\x01\0\x01'


def _dns_response(query, response):
    if not isinstance(response, bytes) or len(response) < len(query) or len(response) > 4096:
        raise ValueError('invalid_doh_response_length')
    qid, _, count, _, _, _ = struct.unpack('!HHHHHH', query[:12])
    rid, flags, rcount, answers, authority, additional = struct.unpack('!HHHHHH', response[:12])
    if (count != 1 or rid != qid or rcount != 1 or answers < 1
            or not flags & 0x8000 or flags & 0x7800 or flags & 0x0200
            or flags & 0x0040 or flags & 0x000f != 0
            or response[12:len(query)] != query[12:]):
        raise ValueError('doh_question_unverified')

    def name_at(offset):
        labels, end, seen = [], None, set()
        while True:
            if offset >= len(response) or offset in seen:
                raise ValueError('doh_name_malformed')
            seen.add(offset)
            size = response[offset]
            if size & 0xc0 == 0xc0:
                if offset + 1 >= len(response):
                    raise ValueError('doh_name_malformed')
                target = ((size & 0x3f) << 8) | response[offset + 1]
                if target >= offset:  # compressed names must refer backward
                    raise ValueError('doh_name_malformed')
                if end is None:
                    end = offset + 2
                offset = target
            elif size & 0xc0 or offset + size + 1 > len(response):
                raise ValueError('doh_name_malformed')
            elif size == 0:
                name = b'.'.join(labels)
                if len(name) > 253:
                    raise ValueError('doh_name_malformed')
                return name, end if end is not None else offset + 1
            else:
                labels.append(response[offset + 1:offset + 1 + size].lower())
                offset += 1 + size

    challenge, _ = name_at(12)
    offset = len(query)
    positive = False
    for index in range(answers + authority + additional):
        owner, offset = name_at(offset)
        if offset + 10 > len(response):
            raise ValueError('doh_record_truncated')
        kind, klass, _, length = struct.unpack_from('!HHIH', response, offset)
        offset += 10
        if offset + length > len(response):
            raise ValueError('doh_record_truncated')
        if index < answers:
            if owner != challenge or kind != 1 or klass != 1 or length != 4:
                raise ValueError('doh_answer_unverified')
            if ipaddress.ip_address(response[offset:offset + length]).is_unspecified:
                raise ValueError('doh_answer_unverified')
            positive = True
        offset += length
    if not positive or offset != len(response):
        raise ValueError('doh_answer_unverified')


def _doh_probe(config):
    """Fresh random challenge + valid RFC8484 reply + authoritative resolver observation.

    Public protocol dependency: probe.ainetid.com /dns/start and /dns/{id}.
    No cache: unavailable service or no resolver record is an inspection failure.
    """
    started = json.loads(_curl(config, _DNS_SERVICE + '/dns/start', method='POST'))
    if not isinstance(started, dict):
        raise ValueError('dns_service_start_invalid')
    host, test_id = started.get('hostname'), started.get('id')
    query = _dns_query(host)
    if not isinstance(test_id, str) or not re.fullmatch('[A-Za-z0-9_-]{1,128}', test_id):
        raise ValueError('dns_challenge_id_invalid')
    response = _curl(config, config['doh_url'], method='POST', packet=query,
                     accept='application/dns-message')
    _dns_response(query, response)
    for attempt in range(4):
        if attempt:
            time.sleep(.5)
        data = json.loads(_curl(config, _DNS_SERVICE + '/dns/' + test_id))
        if not isinstance(data, dict) or not isinstance(data.get('resolvers'), list):
            raise ValueError('dns_authoritative_observation_invalid')
        records = data['resolvers']
        if records:
            if any(not isinstance(item, dict) or 'ip' not in item for item in records):
                raise ValueError('dns_resolver_record_invalid')
            return [_ip(item['ip']) for item in records]
    raise ValueError('dns_authoritative_observation_missing')


def _inspect_live(config, identity):
    """Shared read-only live checks; no baseline expectation matching or approval."""
    observed = {'exit_ip': None, 'dns_ips': [], 'tun': None, 'chain': None,
                'fingerprint': identity['fingerprint']}
    reasons = []
    try:
        path = Path(identity['config_path'])
        pid = _ownership(config, path)
        if type(pid) is not int or pid <= 0:
            raise ValueError('mihomo_ownership_unverified')
        running = _controller_get(config, '/configs')
        tun = running.get('tun')
        observed['tun'] = tun.get('enable') if isinstance(tun, dict) and type(tun.get('enable')) is bool else None
        if observed['tun'] is None or (config.get('tun_required', True) and observed['tun'] is not True):
            reasons.append('tun_unverified')
        observed['runtime_dns_exposed'] = 'dns' in running
        # Mihomo v1.19.32 GET /configs returns General, which omits DNS.
        # Verify enabled DNS on disk + immutable policy + actual fresh DoH path;
        # never claim the omitted field was observed live. Exposed bad data blocks.
        if 'dns' in running and (not isinstance(running['dns'], dict) or running['dns'].get('enable') is not True):
            reasons.append('runtime_dns_unverified')
        if running.get('mode') != _disk_identity(config, path)[3]:
            reasons.append('runtime_mode_unverified')
        proxy = _controller_get(config, '/proxies').get('proxies')
        if not isinstance(proxy, dict):
            reasons.append('runtime_proxy_unverified')
        else:
            group, leaf = proxy.get(config['group']), proxy.get(config['leaf'])
            kind = _disk_identity(config, path)[2]
            if (not isinstance(group, dict) or group.get('type') != 'Selector'
                    or group.get('all') != [config['leaf']]
                    or group.get('now') != config['leaf'] or not isinstance(leaf, dict)
                    or _RUNTIME_LEAF_TYPES.get(str(leaf.get('type', '')).lower()) != kind):
                reasons.append('runtime_proxy_mismatch')
        if not reasons:
            observed['chain'] = _tls_canary(config)
            if observed['chain'] != [config['leaf'], config['group']]:
                reasons.append('chain_mismatch')
        if not reasons:
            observed['exit_ip'] = _trace_probe(config)
            observed['dns_ips'] = _doh_probe(config)
            if (not isinstance(observed['exit_ip'], str)
                    or _ip(observed['exit_ip']) != observed['exit_ip']):
                reasons.append('exit_ip_unverified')
            actual = observed['dns_ips']
            if (not isinstance(actual, list) or not actual or any(
                    not isinstance(ip, str) or _ip(ip) != ip for ip in actual)
                    or len(actual) != len(set(actual))):
                reasons.append('dns_unverified')
        late = _controller_get(config, '/configs')
        if (late.get('mode') != running.get('mode') or late.get('dns') != running.get('dns')
                or late.get('tun') != running.get('tun')):
            reasons.append('runtime_settings_changed_during_inspection')
        if _ownership(config, path) != pid or validate(config)['fingerprint'] != identity['fingerprint']:
            reasons.append('identity_changed_during_inspection')
    except Exception as exc:
        # Deliberately omit exception text: controller/URL/leaf details can be sensitive.
        reasons.append('inspection_unverified:' + type(exc).__name__)
    return observed, reasons


def inspect(config: dict, baseline: dict | None = None) -> dict:
    """Read-only inspection. Unknown, drift, malformed response => gate closed."""
    identity = validate(config)
    observed = {'exit_ip': None, 'dns_ips': [], 'tun': None, 'chain': None,
                'fingerprint': identity['fingerprint']}
    if not isinstance(baseline, dict) or not isinstance(baseline.get('fingerprint'), str):
        return {'gate_ok': False, 'reasons': ['baseline_unapproved'], 'observed': observed}
    if baseline['fingerprint'] != identity['fingerprint']:
        return {'gate_ok': False, 'reasons': ['fingerprint_mismatch'], 'observed': observed}
    if config['expected_ip'] == '' or not config['expected_dns_ips']:
        return {'gate_ok': False, 'reasons': ['baseline_unapproved'], 'observed': observed}
    if (baseline.get('expected_ip') != config['expected_ip']
            or baseline.get('expected_dns_ips') != config['expected_dns_ips']):
        return {'gate_ok': False, 'reasons': ['approved_expectations_mismatch'], 'observed': observed}
    observed, reasons = _inspect_live(config, identity)
    if observed['exit_ip'] is not None:
        if observed['exit_ip'] != baseline['expected_ip']:
            reasons.append('exit_ip_mismatch')
        if (not observed['dns_ips'] or any(
                ip not in baseline['expected_dns_ips'] for ip in observed['dns_ips'])):
            reasons.append('dns_mismatch')
    return {'gate_ok': not reasons, 'reasons': reasons, 'observed': observed}
