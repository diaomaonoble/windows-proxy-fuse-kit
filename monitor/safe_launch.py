"""Explicit user-click safe-entry dispatcher. Import/constructor do no I/O.
The collector remains read-only. This module never approves IPs, changes a route,
stops a client/guard, or launches a Claude or Antigravity executable directly.
"""
from __future__ import annotations
from contextlib import contextmanager
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.request
import uuid

IDS = ('native', 'sandbox1', 'sandbox2', 'sandbox3', 'sandbox4')
ANTIGRAVITY_IDS = ('antigravity', 'antigravity_h')
ALL_IDS = IDS + ANTIGRAVITY_IDS
ROOT = Path(__file__).resolve().parent
_KIT_HOME = Path(os.environ.get('FUSE_KIT_HOME', str(Path.home() / '.proxy-fuse-kit')))
REGISTRY = Path(os.environ.get('FUSE_REGISTRY', str(ROOT / 'instances.json')))
NATIVE = Path(os.environ.get('FUSE_NATIVE_DIR', str(_KIT_HOME / 'native')))
NATIVE_ENTRY = Path(os.environ.get('FUSE_NATIVE_ENTRY', str(_KIT_HOME / 'start_primary.lnk')))
POWERSHELL = Path('C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe')
CMD = Path('C:/Windows/System32/cmd.exe')
SANDBOX = {
    'sandbox1': (str(_KIT_HOME / 'box1'), 'B', 'Box1'),
    'sandbox2': (str(_KIT_HOME / 'box2'), 'C', 'Box2'),
    'sandbox3': (str(_KIT_HOME / 'box3'), 'D', 'Box3'),
}
ANTIGRAVITY_TARGETS = {
    'antigravity': {
        'label': 'Slot F · App 1',
        'launcher': Path(os.environ.get('FUSE_APP1_LAUNCHER', str(_KIT_HOME / 'app1' / 'launch_app.pyw'))),
        'cwd': Path(os.environ.get('FUSE_APP1_DIR', str(_KIT_HOME / 'app1'))),
        'runtime': Path(os.environ.get('FUSE_APP1_EXE', str(_KIT_HOME / 'app1' / 'Runtime' / 'Antigravity.exe'))),
        'state_url': os.environ.get('FUSE_APP1_STATE_URL', 'http://127.0.0.1:18080/state'),
        'fuse_broker': ROOT / 'independent_start.py',
        'guard_script': Path(os.environ.get('FUSE_APP1_GUARD', str(_KIT_HOME / 'app1' / 'Guard' / 'guard.py'))),
        'approval': Path(os.environ.get('FUSE_APP1_APPROVAL', str(_KIT_HOME / 'app1' / 'Guard' / 'approval.json'))),
        'needs_fuse_broker': True,
    },
    'antigravity_h': {
        'label': 'Slot H · Host',
        'launcher': Path(os.environ.get('FUSE_HOST_LAUNCHER', str(_KIT_HOME / 'host' / 'launch_host.pyw'))),
        'cwd': Path(os.environ.get('FUSE_HOST_DIR', str(_KIT_HOME / 'host'))),
        'runtime': Path(os.environ.get('FUSE_HOST_EXE', str(_KIT_HOME / 'host' / 'Runtime' / 'Antigravity.exe'))),
        'state_url': os.environ.get('FUSE_HOST_STATE_URL', 'http://127.0.0.1:18081/state'),
        'fuse_broker': None,
        'guard_script': Path(os.environ.get('FUSE_HOST_GUARD', str(_KIT_HOME / 'host' / 'Guard' / 'guard.py'))),
        'approval': Path(os.environ.get('FUSE_HOST_APPROVAL', str(_KIT_HOME / 'host' / 'Guard' / 'approval.json'))),
        'needs_fuse_broker': False,
    },
}


def canonical(value):
    return os.path.normcase(os.path.abspath(str(value)))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def ordinary_file(path):
    path = Path(path)
    for part in (path, *path.parents):
        s = part.lstat()
        if getattr(s, 'st_file_attributes', 0) & 0x400:
            raise ValueError('Path alias is not approved')
    if not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError('Ordinary unaliased file required')


def result(ident, status, message):
    return {'instance_id': ident, 'status': status, 'message': message}


def detect_running_clients():
    """Fast, strictly read-only scan returning instance IDs whose desktop client is alive."""
    import psutil

    running = set()
    ag_map = {canonical(cfg['runtime']): iid for iid, cfg in ANTIGRAVITY_TARGETS.items()}
    sb_prefixes = tuple(
        (sid, canonical(Path(root_dir) / 'Runtime') + os.sep)
        for sid, (root_dir, _letter, _box) in SANDBOX.items()
    )
    winapps_claude = os.path.normcase('windowsapps' + os.sep + 'claude_')

    for p in psutil.process_iter(['name']):
        name = (p.info.get('name') or '').casefold()
        if name not in ('antigravity.exe', 'claude.exe'):
            continue
        try:
            exe = canonical(p.exe())
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
        if name == 'antigravity.exe':
            iid = ag_map.get(exe)
            if iid:
                running.add(iid)
        else:
            if winapps_claude in exe:
                running.add('native')
            else:
                for sid, prefix in sb_prefixes:
                    if exe.startswith(prefix):
                        running.add(sid)
                        break
    return running


def _pythonw_path():
    pyw = Path(sys.executable).with_name('pythonw.exe')
    return pyw if pyw.is_file() else Path(sys.executable)


def _read_loopback_state(url, timeout=2.5):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode('utf-8'))
    except Exception:
        return None
    return None


def request_start(instance_id, adapter=None):
    """Request exactly one existing safe launcher, then independently read back.
    Call only from an explicit user action. Never retry an uncertain activation.
    """
    if type(instance_id) is not str or instance_id not in ALL_IDS:
        return result(instance_id if type(instance_id) is str else '', 'blocked', '实例不在规范启动白名单中。')
    if adapter is not None:
        a = adapter
    elif instance_id in ANTIGRAVITY_IDS:
        a = AntigravitySafeLauncher()
    else:
        a = WindowsSafeLauncher()
    is_ag = instance_id in ANTIGRAVITY_IDS
    client_label = ANTIGRAVITY_TARGETS[instance_id]['label'] if is_ag else 'Client'
    attempted = False
    try:
        with a.lock(instance_id) as acquired:
            if not acquired:
                return result(instance_id, 'busy', '该实例正在执行规范启动，请勿重复点击。')
            a.verify(instance_id)
            running = a.processes(instance_id)
            if running:
                answer = result(instance_id, 'already_running', f'该 {client_label} 已运行，未重复启动；网络状态以监控为准。')
            else:
                attempted = True
                code = a.execute(instance_id)
                if code != 0:
                    actual = a.processes(instance_id)
                    detail = getattr(a, 'last_error', '') or ''
                    suffix = f'（{detail}）' if detail else f'（退出码 {code}）'
                    answer = result(instance_id, 'unknown' if actual else 'blocked',
                                    '安全入口返回异常但检测到客户端，请勿重复启动，请检查安全日志。' if actual else
                                    f'规范启动被安全入口拒绝{suffix}；未绕过保护，请检查安全日志。')
                elif a.wait_started(instance_id):
                    answer = result(instance_id, 'started', f'已通过原安全启动入口，确认目标 {client_label} 进程已出现。')
                else:
                    answer = result(instance_id, 'unknown', '安全入口已调用，但未确认客户端启动；请勿连点，请检查安全日志。')
            try:
                a.record(instance_id, answer)
            except Exception:
                answer['log_warning'] = True
            return answer
    except Exception as error:
        answer = result(instance_id, 'unknown' if attempted else 'blocked',
                        ('启动请求可能已发出，禁止自动重试；' if attempted else '规范启动预检未通过，未请求激活；')
                        + f'请检查安全日志（{type(error).__name__}）。')
        try:
            a.record(instance_id, answer)
        except Exception:
            answer['log_warning'] = True
        return answer


class AntigravitySafeLauncher:
    """Compliant cold-start dispatcher for secondary guarded desktop apps.
    Always delegates to the official guarded launchers; never bypasses fuse or preflight checks.
    """

    def __init__(self, log_dir=None):
        self.log_dir = Path(log_dir) if log_dir else ROOT / 'logs' / 'safe-start'
        self.last_error = ''

    @contextmanager
    def lock(self, ident):
        import win32api
        import win32event
        handle = win32event.CreateMutex(None, True, 'Local\ProxyFuseSafeStartButtons.' + ident + '.v1')
        acquired = win32api.GetLastError() != 183
        try:
            yield acquired
        finally:
            if acquired:
                win32event.ReleaseMutex(handle)
            handle.Close()

    def verify(self, ident):
        if ident not in ANTIGRAVITY_TARGETS:
            raise ValueError('Unknown secondary app safe-entry id')
        cfg = ANTIGRAVITY_TARGETS[ident]
        for key in ('launcher', 'guard_script', 'approval'):
            ordinary_file(cfg[key])
        if cfg['needs_fuse_broker']:
            ordinary_file(cfg['fuse_broker'])
        if not cfg['runtime'].is_file():
            raise ValueError('Approved application runtime missing')

    def processes(self, ident):
        import psutil
        expected = canonical(ANTIGRAVITY_TARGETS[ident]['runtime'])
        matches = []
        for p in psutil.process_iter(['name']):
            if (p.info.get('name') or '').casefold() != 'antigravity.exe':
                continue
            try:
                if canonical(p.exe()) == expected:
                    matches.append(p.pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        return matches

    def _gate_open(self, url):
        st = _read_loopback_state(url)
        return bool(st and st.get('gate') == 'open' and (st.get('decision') or {}).get('ok'))

    def execute(self, ident):
        self.last_error = ''
        self.verify(ident)
        cfg = ANTIGRAVITY_TARGETS[ident]
        pyw = _pythonw_path()

        if cfg['needs_fuse_broker'] and not self._gate_open(cfg['state_url']):
            st0 = _read_loopback_state(cfg['state_url'])
            if st0 is None:
                br = subprocess.run(
                    [str(pyw), '-B', str(cfg['fuse_broker']), 'fuse'],
                    cwd=str(ROOT), stdin=subprocess.DEVNULL, capture_output=True,
                    timeout=35, creationflags=subprocess.CREATE_NO_WINDOW,
                )
                if br.returncode not in (0, 2):
                    self.last_error = f'保险丝启动预检拒绝（码 {br.returncode}）'
                    return br.returncode or 1
            deadline = time.monotonic() + 45.0
            while time.monotonic() < deadline:
                if self._gate_open(cfg['state_url']):
                    break
                time.sleep(1.0)
            if not self._gate_open(cfg['state_url']):
                st1 = _read_loopback_state(cfg['state_url'])
                gate = st1.get('gate') if isinstance(st1, dict) else 'offline'
                self.last_error = f'闸门未开放（{gate}）'
                return 2

        z = subprocess.run(
            [str(pyw), '-I', '-B', str(cfg['launcher']), 'app'],
            cwd=str(cfg['cwd']), stdin=subprocess.DEVNULL, capture_output=True,
            timeout=150, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if z.returncode != 0:
            self.last_error = f'启动器退出码 {z.returncode}'
        return z.returncode

    def wait_started(self, ident):
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            rows = self.processes(ident)
            if rows:
                return rows
            time.sleep(0.5)
        return []

    def record(self, ident, answer):
        self.log_dir.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now().astimezone()
        payload = {'at': stamp.isoformat(), 'explicit_user_action': True,
                   'safe_entry_only': True, 'result': answer}
        path = self.log_dir / (stamp.strftime('%Y%m%d-%H%M%S') + '-' + ident + '-' + uuid.uuid4().hex[:8] + '.json')
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')


class WindowsSafeLauncher:
    def __init__(self, bindings_path=None, log_dir=None):
        self.bindings_path = Path(bindings_path) if bindings_path else ROOT / 'safe_launch_bindings.json'
        self.log_dir = Path(log_dir) if log_dir else ROOT / 'logs' / 'safe-start'
        self.bindings = None
        self.targets = None

    def command(self, ident):
        if ident == 'native':
            return [str(CMD), '/c', str(NATIVE / 'Start-Claude-Safe.cmd'), '--no-pause']
        if ident not in SANDBOX:
            raise ValueError('Unknown safe-entry id')
        root, letter, _box = SANDBOX[ident]
        return [str(POWERSHELL), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                '-File', str(Path(root) / 'Scripts' / f'Launch-Claude-{letter}.ps1')]

    @contextmanager
    def lock(self, ident):
        import win32api
        import win32event
        handle = win32event.CreateMutex(None, True, 'Local\ProxyFuseSafeStartButtons.' + ident + '.v1')
        acquired = win32api.GetLastError() != 183
        try:
            yield acquired
        finally:
            if acquired:
                win32event.ReleaseMutex(handle)
            handle.Close()

    def verify(self, ident):
        ordinary_file(self.bindings_path)
        bindings = json.loads(self.bindings_path.read_text(encoding='utf-8-sig'))
        if (type(bindings) is not dict or bindings.get('schema') != 'claude-safe-start-buttons/1'
                or set(bindings.get('entries', {})) != set(IDS)
                or digest(REGISTRY) != bindings.get('registry_sha256')):
            raise ValueError('Safe entry registry/binding drift')
        reg = json.loads(REGISTRY.read_text(encoding='utf-8-sig'))
        targets = {x['id']: x for x in reg['instances']}
        b = bindings['entries'][ident]
        command = self.command(ident)
        script = Path(command[2] if ident == 'native' else command[-1])
        if canonical(b['script']) != canonical(script):
            raise ValueError('Not the approved safe launcher')
        if ident == 'native':
            approval = json.loads((NATIVE / 'approval.json').read_text(encoding='utf-8-sig'))
            expected_files = {canonical(p) for p in (NATIVE_ENTRY, script, NATIVE / 'safe_start.py', NATIVE / 'windows_adapter.py')}
            if (canonical(b['entry']) != canonical(NATIVE_ENTRY)
                    or canonical(b['runtime']) != canonical(approval['native_exe'])
                    or b.get('box') is not None):
                raise ValueError('Native safe entry does not match its current approval')
        else:
            t = targets[ident]
            root, _letter, box = SANDBOX[ident]
            if (t['box'] != box or b['box'] != box or canonical(t['instance_root']) != canonical(root)
                    or canonical(t['entry']) != canonical(b['entry'])
                    or canonical(t['runtime_root']) != canonical(Path(b['runtime']).parent)
                    or canonical(b['runtime']) != canonical(Path(t['runtime_root']) / 'claude.exe')):
                raise ValueError('Sandbox identity differs from the registered safe target')
            expected_files = {canonical(p) for p in (t['entry'], script)}
            spec = json.loads(Path(t['guard_spec']).read_text(encoding='utf-8-sig'))
            if (spec.get('schema') != 'claude-b-fuse/1' or spec['baseline']['node'] != t['node']
                    or set(spec['protected_paths']) != set(spec['baseline']['fingerprints'])
                    or not spec['protected_paths']):
                raise ValueError('Own guard approval is incomplete')
            for p, h in spec['baseline']['fingerprints'].items():
                ordinary_file(p)
                if digest(p) != h:
                    raise ValueError('Own frozen security file changed')
        if {canonical(p) for p in b['hashes']} != expected_files:
            raise ValueError('Safe launcher hash scope differs')
        for p, h in b['hashes'].items():
            ordinary_file(p)
            if digest(p) != h:
                raise ValueError('Safe launcher changed; request fresh approval, never bypass')
        self.bindings, self.targets = bindings, targets

    def processes(self, ident):
        import psutil
        if self.bindings is None:
            raise ValueError('Verify the safe binding before inspecting target')
        expected = canonical(self.bindings['entries'][ident]['runtime'])
        matches = []
        for p in psutil.process_iter(['name']):
            if (p.info['name'] or '').casefold() != 'claude.exe':
                continue
            try:
                if canonical(p.exe()) == expected:
                    matches.append(p.pid)
            except psutil.NoSuchProcess:
                continue
        if ident != 'native' and matches:
            t = self.targets[ident]
            z = subprocess.run([t['start_exe'], '/box:' + t['box'], '/listpids'],
                               capture_output=True, timeout=12, creationflags=subprocess.CREATE_NO_WINDOW)
            lines = z.stdout.decode('utf-8-sig').split()
            if z.returncode or not lines or any(not x.isdecimal() for x in lines):
                raise ValueError('Sandbox process ownership cannot be confirmed')
            nums = [int(x) for x in lines]
            if len(nums) != nums[0] + 1 or not set(matches) <= set(nums[1:]):
                raise ValueError('Matching image is outside its registered sandbox')
        return matches

    def execute(self, ident):
        self.verify(ident)
        z = subprocess.run(self.command(ident), cwd=str(NATIVE if ident == 'native' else Path(SANDBOX[ident][0])),
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=130,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        return z.returncode

    def wait_started(self, ident):
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            rows = self.processes(ident)
            if rows:
                return rows
            time.sleep(.5)
        return []

    def record(self, ident, answer):
        self.log_dir.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now().astimezone()
        payload = {'at': stamp.isoformat(), 'explicit_user_action': True,
                   'safe_entry_only': True, 'result': answer}
        path = self.log_dir / (stamp.strftime('%Y%m%d-%H%M%S') + '-' + ident + '-' + uuid.uuid4().hex[:8] + '.json')
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
