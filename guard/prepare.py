"""Prepare a new, offline Mihomo candidate from an existing recipient YAML.

Shell (explicit action; destination directory must already be an approved data dir)::

    python prepare.py --prepare --source-yaml "recipient.yaml" \
      --output-yaml "data/candidate-new.yaml" --leaf-name "real-leaf" \
      --group-name "Dedicated" --listener-name "dedicated-http" \
      --listener-port 18194 --doh-url "https://resolver.example/dns-query" \
      --protected-domain "example.org"

No subscription download, config reload, process start or network access is performed.
Inspect the candidate and validate it with the official Mihomo `-t` command
separately before deciding whether to start a service; preparation is not activation.
Never send the candidate YAML to logs: it contains the original leaf credentials.
"""

import argparse
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import yaml


class _UniqueKeysLoader(yaml.SafeLoader):
    """Refuse duplicate YAML mappings rather than silently changing a credential/rule."""

    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, (str, int, float, bool, type(None))) or key in seen:
                raise ValueError('duplicate or invalid YAML key')
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _named_items(config, key):
    items = config.get(key, [])
    if not isinstance(items, list):
        raise ValueError(f'{key} must be a list')
    names = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get('name'), str) or not item['name']:
            raise ValueError(f'{key} must contain named mappings')
        names.append(item['name'])
    if len(names) != len(set(names)):
        raise ValueError(f'duplicate names in {key}')
    return items, names


def _valid_name(name):
    return (isinstance(name, str) and bool(name.strip()) and name == name.strip()
            and not any(c in name for c in '#\r\n'))


def _validate_inputs(leaf_name, group_name, listener_name, listener_port, doh_url, domains):
    if not all(_valid_name(name) for name in (leaf_name, group_name, listener_name)):
        raise ValueError('names must be nonempty and must not contain a fragment or newline')
    if type(listener_port) is not int or not 1 <= listener_port <= 65535:
        raise ValueError('listener port must be an integer between 1 and 65535')
    if not isinstance(doh_url, str):
        raise ValueError('DoH URL must be HTTPS')
    try:
        url = urlsplit(doh_url)
        valid_url = (url.scheme == 'https' and bool(url.hostname) and not url.hostname.endswith('.')
                     and not url.username and not url.password and not url.fragment
                     and '\\' not in doh_url and not any(c.isspace() for c in doh_url)
                     and (url.port is None or 1 <= url.port <= 65535))
    except ValueError:
        valid_url = False
    if not valid_url:
        raise ValueError('DoH URL must be a valid HTTPS endpoint without credentials or fragment')
    if not isinstance(domains, list) or not domains or any(
        not isinstance(d, str) or not re.fullmatch(
            r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', d)
        for d in domains
    ) or len(domains) != len({d.lower() for d in domains}):
        raise ValueError('protected domains must be distinct DNS names')


def _occupied_ports(config, listeners):
    occupied = set()
    for name in ('port', 'socks-port', 'mixed-port', 'redir-port', 'tproxy-port'):
        value = config.get(name)
        if value is None or type(value) is int and value == 0:
            continue
        if type(value) is not int or not 1 <= value <= 65535:
            raise ValueError(f'invalid {name}')
        occupied.add(value)
    for listener in listeners:
        port = listener.get('port')
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('invalid existing listener port')
        occupied.add(port)
    for key in ('external-controller', 'external-controller-tls'):
        address = config.get(key)
        if address:
            try:
                port = int(address.rsplit(':', 1)[1])
            except (AttributeError, ValueError, IndexError):
                raise ValueError(f'invalid {key}') from None
            if not 1 <= port <= 65535:
                raise ValueError(f'invalid {key}')
            occupied.add(port)
    return occupied


def _restrict_windows_acl(path):
    """Protect a new, still-empty file from inherited Windows grants."""
    if os.name != 'nt':
        return
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    advapi.SetFileSecurityW.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    descriptor = ctypes.c_void_p()
    # Protected DACL: only SYSTEM and the file owner receive full control.
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            'D:P(A;;FA;;;SY)(A;;FA;;;OW)', 1, ctypes.byref(descriptor), None):
        raise OSError('could not build a private candidate ACL')
    try:
        if not advapi.SetFileSecurityW(str(path), 0x80000004, descriptor):
            raise OSError('could not protect the candidate ACL')
    finally:
        kernel.LocalFree(descriptor)


def prepare_mihomo(source_yaml: Path, output_yaml: Path, leaf_name: str,
                   group_name: str, listener_name: str, listener_port: int,
                   doh_url: str, protected_domains: list[str]) -> dict:
    """Write exactly one exclusive new candidate; return only redacted path + SHA-256.

    Caller explicitly selects an existing YAML and a *new* filename in its approved
    data directory. Existing routes/groups/fallbacks are retained; the selected
    real leaf is cloned with the source document into the candidate, not duplicated
    as a second proxy entry. The new selector has that leaf as its only member.
    No activation, DNS requests or subscription updates occur.
    """
    source_yaml, output_yaml = Path(source_yaml), Path(output_yaml)
    if source_yaml.resolve() == output_yaml.resolve():
        raise ValueError('source and destination must differ')
    if output_yaml.exists() or output_yaml.is_symlink():
        raise FileExistsError('candidate already exists')
    if not output_yaml.parent.is_dir():
        raise ValueError('approved destination directory must already exist')
    _validate_inputs(leaf_name, group_name, listener_name, listener_port, doh_url, protected_domains)
    try:
        source_text = source_yaml.read_text(encoding='utf-8')
        config = yaml.load(source_text, Loader=_UniqueKeysLoader)
    except (UnicodeError, yaml.YAMLError, ValueError) as exc:
        raise ValueError('invalid source YAML') from None
    if not isinstance(config, dict):
        raise ValueError('source YAML must be a mapping')
    proxies, proxy_names = _named_items(config, 'proxies')
    groups, group_names = _named_items(config, 'proxy-groups')
    listeners, listener_names = _named_items(config, 'listeners')
    if (len(set(proxy_names + group_names + listener_names)) !=
            len(proxy_names + group_names + listener_names)):
        raise ValueError('source contains colliding names')
    all_names = set(proxy_names + group_names + listener_names) | {'DIRECT', 'REJECT', 'PASS'}
    if group_name in all_names or listener_name in all_names or group_name == listener_name:
        raise ValueError('new group or listener name already exists')
    leaf = next((item for item in proxies if item['name'] == leaf_name), None)
    # The disk-identity checker used by policy.validate admits only these kinds
    # and requires a real endpoint, not merely a proxy with an unfamiliar type.
    if (leaf is None or leaf.get('type') not in
            {'http', 'socks5', 'ss', 'vmess', 'vless', 'trojan'}
            or not _valid_name(leaf.get('server'))
            or type(leaf.get('port')) is not int or not 1 <= leaf['port'] <= 65535):
        raise ValueError('selected proxy must be an existing real leaf')
    if listener_port in _occupied_ports(config, listeners):
        raise ValueError('listener port conflicts with an existing inbound or controller')
    dns = config.setdefault('dns', {})
    if not isinstance(dns, dict):
        raise ValueError('dns must be a mapping')
    policy = dns.setdefault('nameserver-policy', {})
    if not isinstance(policy, dict):
        raise ValueError('nameserver-policy must be a mapping')
    for selector in policy:
        # Match policy.validate's disk checker: unknown selector syntax cannot
        # prove disjointness, and a narrower selector overrides +.domain.
        if not isinstance(selector, str):
            raise ValueError('unverifiable nameserver policy selector')
        suffix = selector.removeprefix('+.').removeprefix('.')
        if not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+', suffix):
            raise ValueError('unverifiable nameserver policy selector')
        if any(suffix == domain or suffix.endswith('.' + domain)
               for domain in protected_domains):
            raise ValueError('protected domain has a shadowing nameserver policy')
    dns['enable'] = True
    for domain in protected_domains:
        policy['+.' + domain] = [doh_url + '#' + group_name]
    groups.append({'name': group_name, 'type': 'select', 'proxies': [leaf_name]})
    listeners.append({'name': listener_name, 'type': 'http', 'listen': '127.0.0.1',
                      'port': listener_port, 'proxy': group_name})
    config['proxy-groups'] = groups
    config['listeners'] = listeners
    rendered = yaml.safe_dump(config, allow_unicode=True, sort_keys=False)
    payload = rendered.encode('utf-8')
    # mkstemp is exclusive and mode 0600 on POSIX. On Windows the mode does
    # not defeat inherited grants: replace the empty file's DACL before data.
    fd, name = tempfile.mkstemp(prefix='.candidate-', suffix='.tmp', dir=output_yaml.parent)
    staged = Path(name)
    try:
        try:
            _restrict_windows_acl(staged)
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # Same offline disk-identity check that policy.validate uses, before
        # exposing a final candidate name. No controller or Internet access.
        if __package__:
            from .policy import _disk_identity
        else:
            from policy import _disk_identity
        _disk_identity({'listener': {'name': listener_name, 'type': 'http',
                                    'listen': '127.0.0.1', 'port': listener_port,
                                    'proxy': group_name},
                        'group': group_name, 'leaf': leaf_name,
                        'protected_domains': protected_domains, 'doh_url': doh_url}, staged)
        # A same-directory hard link atomically publishes the *complete* file;
        # unlike replace/rename, it cannot overwrite a competitor's new path.
        os.link(staged, output_yaml)
    finally:
        staged.unlink()
    return {'output_path': '<redacted>', 'sha256': hashlib.sha256(payload).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true', required=True,
                        help='explicitly authorize writing a new candidate file')
    parser.add_argument('--source-yaml', type=Path, required=True)
    parser.add_argument('--output-yaml', type=Path, required=True)
    parser.add_argument('--leaf-name', required=True)
    parser.add_argument('--group-name', required=True)
    parser.add_argument('--listener-name', required=True)
    parser.add_argument('--listener-port', type=int, required=True)
    parser.add_argument('--doh-url', required=True)
    parser.add_argument('--protected-domain', action='append', required=True, dest='domains')
    args = parser.parse_args()
    try:
        result = prepare_mihomo(args.source_yaml, args.output_yaml, args.leaf_name,
                                args.group_name, args.listener_name, args.listener_port,
                                args.doh_url, args.domains)
    except (ValueError, FileExistsError, OSError):
        parser.exit(1, 'preparation failed; no existing file was overwritten\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
