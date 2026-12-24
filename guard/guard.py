"""Candidate-only portable Claude Desktop CONNECT fuse CLI.

No command without an explicit verb. The only outbound path is the dedicated
loopback Mihomo listener. No target process/service/core is started or killed.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time

try:
    from . import policy, prepare, windows_target
    from .relay import RelayManager
except ImportError:  # direct script / PyInstaller one-file
    import policy, prepare, windows_target
    from relay import RelayManager

ROOT = Path(sys.executable if getattr(sys, 'frozen', False) else __file__).resolve().parent
DEFAULT_DATA = ROOT / 'data'
CONFIG = 'guard.json'
BASELINE = 'approved.json'
CANDIDATE = 'candidate.json'
STATUS = 'runtime.json'
LOCK = '.guard.lock'


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                      separators=(',', ':')).encode()).hexdigest()


def _file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _atomic_json(path, value):
    fd, tmp = tempfile.mkstemp(prefix='.guard-write-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            json.dump(value, out, ensure_ascii=False, sort_keys=True, indent=2)
            out.write('\n')
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _data(path, *, create=False):
    p = Path(path).absolute()
    if p.is_symlink() or (p.exists() and not p.is_dir()):
        raise ValueError('data_dir_not_plain_directory')
    if create:
        p.mkdir(parents=True, exist_ok=True)
    if not p.is_dir():
        raise ValueError('data_dir_not_initialized')
    return p


def _read_json(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing_or_linked_file:' + path.name)
    value = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(value, dict):
        raise ValueError('invalid_json_object:' + path.name)
    return value


def _config(data):
    cfg = _read_json(data / CONFIG)
    if 'controller_secret' in cfg:
        raise ValueError('controller_secret_must_not_be_persisted')
    name = cfg.get('controller_secret_env', 'GUARD_CONTROLLER_SECRET')
    if not isinstance(name, str) or not name.startswith('GUARD_') or len(name) > 100:
        raise ValueError('invalid_controller_secret_env')
    cfg['controller_secret'] = os.environ.get(name, '')
    return cfg


@contextmanager
def guard_lock(data):
    path = data / LOCK
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        yield
    finally:
        path.unlink(missing_ok=True)


def _template():
    return {
        'config_path': '', 'controller_url': '', 'controller_secret_env': 'GUARD_CONTROLLER_SECRET',
        'listener': {'name': '', 'type': 'http', 'listen': '127.0.0.1', 'port': 0, 'proxy': ''},
        'group': '', 'leaf': '',
        'protected_domains': ['claude.ai', 'claude.com', 'anthropic.com', 'accounts.google.com',
                              'challenges.cloudflare.com', 'hcaptcha.com'],
        'doh_url': '', 'expected_ip': '', 'expected_dns_ips': [],
        'relay_port': 0, 'check_interval': 30, 'lease_seconds': 55,
        'canary_host': 'claude.ai', 'trace_url': 'https://claude.ai/cdn-cgi/trace',
        'tun_required': True,
    }


def _emit(value):
    print(json.dumps(value, ensure_ascii=False, sort_keys=True))


def _safe_target():
    state = windows_target.check_target_quiescent()
    if not state.get('safe') is True:
        raise ValueError('target_not_quiescent:' + ';'.join(state.get('reasons', [])))


def _stage_payload(config, result):
    if result.get('stage_ok') is not True or not isinstance(result.get('candidate'), dict):
        raise ValueError('stage_unverified:' + ','.join(result.get('reasons', [])))
    candidate = result['candidate']
    if (not isinstance(candidate.get('fingerprint'), str) or len(candidate['fingerprint']) < 3
            or not isinstance(candidate.get('expected_ip'), str) or not candidate['expected_ip']
            or not isinstance(candidate.get('expected_dns_ips'), list) or not candidate['expected_dns_ips']):
        raise ValueError('candidate_incomplete')
    return {'version': 1, 'config_sha256': _file_digest(config), 'candidate': candidate,
            'approve_fingerprint': _digest({'version': 1, 'config_sha256': _file_digest(config), 'candidate': candidate})}


def _baseline(data):
    base = _read_json(data / BASELINE)
    if base.get('version') != 1 or not isinstance(base.get('fingerprint'), str):
        raise ValueError('approved_baseline_invalid')
    if base.get('config_sha256') != _file_digest(data / CONFIG):
        raise ValueError('guard_config_changed_since_approval')
    return base


def _approved_config(data):
    baseline = _baseline(data)
    cfg = _config(data)
    if cfg.get('expected_ip') not in ('', baseline.get('expected_ip')) or cfg.get('expected_dns_ips') not in ([], baseline.get('expected_dns_ips')):
        raise ValueError('config_approved_expectations_conflict')
    cfg['expected_ip'] = baseline['expected_ip']
    cfg['expected_dns_ips'] = list(baseline['expected_dns_ips'])
    identity = policy.validate(cfg)
    if identity['fingerprint'] != baseline['fingerprint']:
        raise ValueError('approved_disk_policy_changed')
    return cfg, baseline


def _init(data):
    if any(data.iterdir()):
        raise ValueError('init_refuses_nonempty_data_dir')
    _atomic_json(data / CONFIG, _template())
    _emit({'ok': True, 'config': str(data / CONFIG), 'approved': False})
    return 0


def _stage(data):
    with guard_lock(data):
        cfg = _config(data)
        result = policy.stage_candidate(cfg)
        payload = _stage_payload(data / CONFIG, result)
        _atomic_json(data / CANDIDATE, payload)
    _emit({'ok': True, 'candidate': str(data / CANDIDATE), 'approve_fingerprint': payload['approve_fingerprint']})
    return 0


def _approve(data, candidate_path, fingerprint):
    _safe_target()
    with guard_lock(data):
        _safe_target()
        candidate_path = Path(candidate_path).resolve(strict=True)
        if candidate_path != (data / CANDIDATE).resolve():
            raise ValueError('candidate_must_be_data_dir_candidate')
        candidate = _read_json(candidate_path)
        if candidate.get('version') != 1 or candidate.get('config_sha256') != _file_digest(data / CONFIG):
            raise ValueError('candidate_config_stale')
        proof = _digest({'version': 1, 'config_sha256': candidate['config_sha256'], 'candidate': candidate.get('candidate')})
        if proof != candidate.get('approve_fingerprint') or proof != fingerprint:
            raise ValueError('candidate_fingerprint_not_explicitly_approved')
        cfg = _config(data)
        fresh = _stage_payload(data / CONFIG, policy.stage_candidate(cfg))
        if fresh != candidate:
            raise ValueError('candidate_recheck_changed')
        _safe_target()
        item = candidate['candidate']
        approved = {'version': 1, 'config_sha256': candidate['config_sha256'],
                    'fingerprint': item['fingerprint'], 'expected_ip': item['expected_ip'],
                    'expected_dns_ips': item['expected_dns_ips'], 'approve_fingerprint': proof}
        old = data / BASELINE
        if old.exists():
            # A legitimate rotation changes guard.json before approval; the
            # old digest is therefore stale, but its exact bytes must survive.
            previous = _read_json(old)
            if (previous.get('version') != 1 or not isinstance(previous.get('fingerprint'), str)
                    or not isinstance(previous.get('config_sha256'), str)):
                raise ValueError('approved_prior_baseline_invalid')
            backup = data / ('approved-backup-' + secrets.token_hex(8) + '.json')
            _atomic_json(backup, previous)
        _atomic_json(old, approved)
        if _read_json(old) != approved:
            raise ValueError('baseline_readback_failed')
    _emit({'ok': True, 'approved': True, 'fingerprint': proof})
    return 0


def _check(data):
    cfg, baseline = _approved_config(data)
    preflight = windows_target.check_policy_preflight()
    if not preflight.get('safe') is True:
        _emit({'gate_ok': False, 'reasons': ['machine_policy_or_pac_conflict'] + preflight.get('reasons', []),
               'observed': {}})
        return 2
    result = policy.inspect(cfg, baseline)
    _emit(result)
    return 0 if result.get('gate_ok') is True else 2


def _runtime(data):
    cfg, baseline = _approved_config(data)
    with guard_lock(data):
        import psutil
        process_create_time = psutil.Process(os.getpid()).create_time()
        relay = RelayManager('http://127.0.0.1:' + str(cfg['listener']['port']),
                             listen_port=cfg['relay_port'], lease_seconds=cfg['lease_seconds'])
        relay.start(tun=False)
        nonce = secrets.token_hex(16)
        stop_path = data / 'stop-request.json'
        stop_path.unlink(missing_ok=True)
        try:
            while True:
                if stop_path.exists():
                    request = _read_json(stop_path)
                    if request.get('nonce') == nonce:
                        break
                try:
                    if _file_digest(data / CONFIG) != baseline['config_sha256'] or _read_json(data / BASELINE) != baseline:
                        raise ValueError('approved_snapshot_changed')
                    preflight = windows_target.check_policy_preflight()
                    if preflight.get('safe') is not True:
                        raise ValueError('machine_policy_or_pac_conflict')
                    if policy.validate(cfg)['fingerprint'] != baseline['fingerprint']:
                        raise ValueError('disk_policy_changed')
                    result = policy.inspect(cfg, baseline)
                    if not result.get('gate_ok') is True:
                        relay.set_gate(False)
                    else:
                        relay.set_gate(True)
                except Exception as exc:
                    relay.set_gate(False)
                    result = {'gate_ok': False, 'reasons': ['runtime_unverified:' + type(exc).__name__]}
                    if isinstance(exc, ValueError) and str(exc) in ('approved_snapshot_changed', 'disk_policy_changed'):
                        _atomic_json(data / STATUS, {'pid': os.getpid(), 'nonce': nonce, 'gate': 'closed', 'reason': result['reasons']})
                        break
                _atomic_json(data / STATUS, {'pid': os.getpid(), 'nonce': nonce,
                                             'gate': relay.status()['gate'], 'reason': result.get('reasons', []),
                                             'relay_port': cfg['relay_port'],
                                             'process_create_time': process_create_time,
                                             'lease_until': (time.time() + cfg['lease_seconds'] - 1)
                                             if relay.status()['gate'] == 'open' else 0})
                time.sleep(cfg['check_interval'])
        finally:
            relay.stop()
            stop_path.unlink(missing_ok=True)
            (data / STATUS).unlink(missing_ok=True)
    _emit({'ok': True, 'gate': 'closed'})
    return 0


def _verified_state(data):
    state = _read_json(data / STATUS)
    lock = data / LOCK
    if (not lock.is_file() or not isinstance(state.get('pid'), int)
            or lock.read_text(encoding='ascii') != str(state['pid'])):
        raise ValueError('guard_not_running_or_state_unverified')
    import psutil
    try:
        created = psutil.Process(state['pid']).create_time()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        raise ValueError('guard_process_not_verified') from None
    if created != state.get('process_create_time'):
        raise ValueError('guard_process_identity_changed')
    return state


def _status(data):
    state = _verified_state(data)
    if state.get('gate') == 'open' and (type(state.get('lease_until')) not in (int, float)
                                         or time.time() >= state['lease_until']):
        raise ValueError('guard_lease_expired_status_unverified')
    _emit(state)
    return 0


def _stop(data):
    state = _verified_state(data)
    if not isinstance(state.get('nonce'), str):
        raise ValueError('no_owned_guard_instance')
    _atomic_json(data / 'stop-request.json', {'nonce': state['nonce']})
    _emit({'ok': True, 'stop_requested': True, 'gate_closed': False})
    return 0


def parser():
    p = argparse.ArgumentParser(description='Portable candidate-only CONNECT fuse; explicit commands only')
    p.add_argument('--data-dir', type=Path, default=DEFAULT_DATA, help='isolated per-user state directory (default: EXE/guard adjacent data)')
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('init', help='write unapproved blank template; refuses dirty directory')
    sub.add_parser('validate', help='validate user config and on-disk Mihomo declarations, read-only')
    sub.add_parser('stage', help='run read-only observations and write redacted candidate (not approval)')
    a = sub.add_parser('approve', help='explicit candidate fingerprint; requires target stopped and recheck')
    a.add_argument('--candidate', required=True)
    a.add_argument('--approve-fingerprint', required=True)
    sub.add_parser('check', help='read-only checks against approved immutable baseline')
    sub.add_parser('run', help='long-running lease relay; initial gate closed')
    sub.add_parser('status', help='read guard runtime state')
    sub.add_parser('stop', help='request a graceful stop; not a process kill')
    sub.add_parser('target-status', help='read-only Claude Desktop/Cowork quiescence')
    sub.add_parser('install-policy', help='opt-in HKCU installation after idle/HKLM/PAC preflight')
    sub.add_parser('uninstall-policy', help='conditional restore only if owned and target stopped')
    m = sub.add_parser('prepare-mihomo', help='generate NEW standalone Mihomo YAML; never activates it')
    for flag in ('source-yaml', 'output-yaml', 'leaf-name', 'group-name', 'listener-name', 'listener-port', 'doh-url'):
        m.add_argument('--' + flag, required=True, type=int if flag == 'listener-port' else str)
    m.add_argument('--protected-domain', action='append', required=True)
    return p


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8')
    try:
        args = parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)
    try:
        data = _data(args.data_dir, create=args.command == 'init') if args.command != 'prepare-mihomo' else None
        if args.command == 'init': return _init(data)
        if args.command == 'validate':
            _emit(policy.validate(_config(data)))
            return 0
        if args.command == 'stage': return _stage(data)
        if args.command == 'approve': return _approve(data, args.candidate, args.approve_fingerprint)
        if args.command == 'check': return _check(data)
        if args.command == 'run': return _runtime(data)
        if args.command == 'status': return _status(data)
        if args.command == 'stop': return _stop(data)
        if args.command == 'target-status':
            item = windows_target.check_target_quiescent()
            _emit(item)
            return 0 if item['safe'] else 2
        if args.command == 'install-policy':
            with guard_lock(data):
                _safe_target()
                cfg, _ = _approved_config(data)
                item = windows_target.install_policy(data, cfg['relay_port'])
            _emit(item)
            return 0 if item['ok'] else 2
        if args.command == 'uninstall-policy':
            with guard_lock(data):
                _safe_target()
                item = windows_target.uninstall_policy(data)
            _emit(item)
            return 0 if item['ok'] else 2
        if args.command == 'prepare-mihomo':
            item = prepare.prepare_mihomo(Path(args.source_yaml), Path(args.output_yaml), args.leaf_name,
                                          args.group_name, args.listener_name, args.listener_port,
                                          args.doh_url, args.protected_domain)
            _emit(item)
            return 0
        raise ValueError('unsupported_command')
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, json.JSONDecodeError) as exc:
        # No exception detail from untrusted YAML/controller/secret-bearing paths.
        _emit({'ok': False, 'error': type(exc).__name__, 'reason': str(exc) if isinstance(exc, ValueError) and str(exc).startswith(('stage_unverified:', 'target_not_quiescent:', 'candidate_', 'init_', 'guard_', 'approved_', 'config_', 'missing_')) else 'operation_refused'})
        return 2
    except KeyboardInterrupt:
        _emit({'ok': True, 'gate': 'closed', 'interrupted': True})
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
