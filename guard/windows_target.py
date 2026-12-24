"""Fail-closed Windows Claude Desktop/Cowork target and policy guard.

Only the recipient's HKCU fixed-proxy policy may be written, on explicit opt-in,
after read-only HKLM/PAC checks and quiescence checks. Static evidence for the
specific Claude Desktop 4.23118.0.0 MSIX is not a live proxy or VM verification.
No process/service/HCS termination or shared system proxy write is provided.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REG_SZ = 1
BACKUP_FILENAME = "claude-egress-policy-backup.json"
_POLICY_AUDIT = (
    "Static audit of Claude Desktop MSIX 4.23118.0.0, "
    "docs/CLIENT_COMPATIBILITY.md (app.asar static evidence); not a live pin, guest route, "
    "fail-closed egress, OAuth/browser, or other-version verification."
)
_PAC_NAME = "egressProxyPacUrl"
_POLICY_LIMITATIONS = (
    "Static evidence is limited to the audited Claude Desktop 4.23118.0.0 MSIX; "
    "no installed-client fingerprint, proxy listener, guest receipt, browser OAuth "
    "or no-direct-fallback verification. This policy alone cannot enforce fail-closed routing."
)

STOP_TARGET_INSTRUCTIONS = (
    "Manually save work in Claude Desktop and Cowork; exit Cowork and quit Claude "
    "Desktop from its menu/tray. Check Task Manager for the specific Claude "
    "Desktop/Cowork instance and close it yourself if necessary. Do not stop "
    "shared WSL, vmcompute, or unrelated Claude Code sessions. Re-run the "
    "quiescence check; unknown HCS ownership requires separate manual verification."
)


@dataclass(frozen=True)
class PolicyLocation:
    """A separately verified policy address (offline tests inject this)."""
    key: str
    value_name: str
    source: str


class PolicyRefused(RuntimeError):
    pass


def _real_policy_location() -> PolicyLocation:
    # E1-E3 in the read-only static audit establish the exact key/name for the
    # audited MSIX, not a runtime guarantee for the recipient's installation.
    return PolicyLocation(r"SOFTWARE\Policies\Claude", "egressProxyUrl", _POLICY_AUDIT)


_policy_location = _real_policy_location


_TARGET_PROCESS_NAMES = {"claude.exe", "claude desktop.exe", "cowork-svc.exe"}
# Identity=Claude, Anthropic publisher ID, app/ layout from audited MSIX.
# Path classification means "active target", not package signature/version proof.
_CLAUDE_MSIX_APP = (
    r"\\windowsapps\\claude_[0-9]+(?:[.][0-9]+){3}_"
    r"(?:x64|x86|arm64|neutral)__pzs8sxrjxfjjc\\app\\"
)


def _enumerate_processes() -> list[dict[str, Any]]:
    import psutil
    snapshot = []
    # Protected, unrelated system executables/cmdlines are not target evidence.
    # Unknown names still reach _desktop_process and refuse; never hide them.
    for process in psutil.process_iter(attrs=["name"]):
        info = dict(process.info)
        name = info.get("name")
        if isinstance(name, str) and name.casefold() in _TARGET_PROCESS_NAMES:
            try:
                info["exe"] = process.exe()
            except psutil.NoSuchProcess:
                continue  # Positively exited during this read, not AccessDenied.
        snapshot.append(info)
    return snapshot


def _enumerate_services() -> list[dict[str, Any]]:
    import psutil
    return [{"name": s.name(), "display_name": s.display_name(), "status": s.status()}
            for s in psutil.win_service_iter()]


def _inspect_hcs() -> list[dict[str, Any]]:
    """Enumerate unfiltered HCS systems read-only when vmcompute is running.

    ComputeCore.h: CreateOperation -> EnumerateComputeSystems(NULL, operation)
    -> WaitForOperationResult -> LocalFree(result) -> CloseOperation. S_OK from
    Enumerate means *started*, not completed. The documented result is a JSON
    array of Properties (no documented pagination). No VM-name ownership guess.
    """
    core = ctypes.WinDLL("ComputeCore.dll")
    kernel = ctypes.WinDLL("kernel32.dll")
    core.HcsCreateOperation.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    core.HcsCreateOperation.restype = ctypes.c_void_p
    core.HcsEnumerateComputeSystems.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p]
    core.HcsEnumerateComputeSystems.restype = ctypes.c_long  # HRESULT on Windows
    core.HcsWaitForOperationResult.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                                ctypes.POINTER(ctypes.c_void_p)]
    core.HcsWaitForOperationResult.restype = ctypes.c_long
    core.HcsCloseOperation.argtypes = [ctypes.c_void_p]
    core.HcsCloseOperation.restype = None
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p

    operation = core.HcsCreateOperation(None, None)
    if not operation:
        raise PolicyRefused("HCS operation creation failed")
    result = ctypes.c_void_p()
    try:
        started = core.HcsEnumerateComputeSystems(None, operation)
        if started != 0:
            raise PolicyRefused(f"HCS enumeration start failed: HRESULT {started:#x}")
        completed = core.HcsWaitForOperationResult(operation, 5_000, ctypes.byref(result))
        if completed != 0:
            raise PolicyRefused(f"HCS enumeration completion failed: HRESULT {completed:#x}")
        if not result.value:
            raise PolicyRefused("HCS enumeration returned no result document")
        document = ctypes.wstring_at(result.value)
    finally:
        try:
            if result.value and kernel.LocalFree(result.value):
                raise PolicyRefused("HCS result document could not be freed")
        finally:
            core.HcsCloseOperation(operation)

    try:
        systems = json.loads(document)
    except (TypeError, ValueError) as exc:
        raise PolicyRefused("HCS result is not valid JSON") from exc
    return _validate_hcs_systems(systems)


def _validate_hcs_systems(systems: Any) -> list[dict[str, Any]]:
    if not isinstance(systems, list):
        raise PolicyRefused("HCS result is not a compute-system array")
    for system in systems:
        if (not isinstance(system, dict) or
            not all(isinstance(system.get(key), str) and system[key]
                    for key in ("Id", "Name", "Owner", "SystemType", "State")) or
            system["SystemType"] not in ("Container", "VirtualMachine") or
            system["State"] not in ("Created", "Running", "Paused", "Stopped", "SavedAsTemplate", "Unknown")):
            raise PolicyRefused("HCS compute-system Properties schema unknown")
    return systems


def _desktop_process(info: dict[str, Any]) -> str | None:
    name = info.get("name")
    if not isinstance(name, str) or not name:
        raise PolicyRefused("unknown process name in process snapshot")
    if name.casefold() == "cowork-svc.exe":
        exe = info.get("exe")
        if not isinstance(exe, str) or not exe:
            raise PolicyRefused("unknown Cowork helper executable")
        path = exe.replace("/", "\\").casefold()
        if (re.search(_CLAUDE_MSIX_APP + r"cowork-svc[.]exe$", path) or
            re.search(r"\\windowsapps\\anthropic[.][^\\]+\\cowork-svc[.]exe$", path)):
            return "Claude Cowork helper process active"
        raise PolicyRefused("unknown Cowork helper installation")
    if name.casefold() not in {"claude.exe", "claude desktop.exe"}:
        return None
    exe = info.get("exe")
    if not isinstance(exe, str) or not exe:
        raise PolicyRefused("unknown Claude process executable (cannot distinguish Desktop from Code)")
    path = exe.replace("/", "\\").casefold()
    if re.search(_CLAUDE_MSIX_APP + r"claude(?: desktop)?[.]exe$", path) or re.search(
        r"\\programs\\claude\\claude(?: desktop)?\.exe$", path
    ) or re.search(r"\\windowsapps\\anthropic[.][^\\]+\\claude(?: desktop)?\.exe$", path):
        return "Claude Desktop/Cowork process active"
    if re.search(r"\\[.]local\\bin\\claude[.]exe$", path) or "\\@anthropic-ai\\claude-code\\" in path:
        return None  # Positively identified standalone Claude Code, not Desktop.
    raise PolicyRefused("unknown Claude process installation (cannot distinguish Desktop from Code)")


def check_target_quiescent() -> dict[str, Any]:
    """Read-only snapshots; unknown inventory is never evidence of quiescence."""
    reasons: list[str] = []
    try:
        processes = _enumerate_processes()
        if not isinstance(processes, list):
            raise PolicyRefused("process snapshot incomplete")
        for info in processes:
            finding = _desktop_process(info)
            if finding:
                reasons.append(finding)
    except Exception as exc:
        reasons.append(f"process inventory unknown: {exc}")
    hcs_required = False
    try:
        services = _enumerate_services()  # full iteration must finish without error
        if not isinstance(services, list):
            raise PolicyRefused("service snapshot incomplete")
        compute_states = []
        for svc in services:
            name = svc.get("name")
            display = svc.get("display_name")
            if not isinstance(name, str) or not name or not isinstance(display, str):
                raise PolicyRefused("service identity unknown")
            if name.casefold() == "vmcompute":
                compute_states.append(svc.get("status"))
                continue  # shared platform, never ours to stop
            if ("claude" in name.casefold() or "cowork" in name.casefold() or
                "claude" in display.casefold() or "cowork" in display.casefold()):
                status = svc.get("status")
                if status != "stopped":
                    reasons.append(f"Claude/Cowork service {name!r} not proven stopped: {status!r}")
        if len(compute_states) > 1 or (compute_states and compute_states[0] not in ("stopped", "running")):
            raise PolicyRefused("vmcompute service state unknown or transitional")
        # Absent/stopped in a complete SCM snapshot: HCS is not applicable.
        # This is positive service evidence, NOT recovery from an HCS API error.
        hcs_required = compute_states == ["running"]
    except Exception as exc:
        reasons.append(f"service inventory unknown: {exc}")
    if hcs_required:
        try:
            systems = _validate_hcs_systems(_inspect_hcs())
            # Official Microsoft WSL c_vmOwner == L"WSL" (pinned evidence in
            # repair-evidence/sources.md). Exact client-supplied HCS identity,
            # not a VM-name hint or cryptographically authenticated ownership.
            if any(s["Owner"] != "WSL" or s["SystemType"] != "VirtualMachine" for s in systems):
                reasons.append("HCS compute systems present; ownership unknown (not source-confirmed shared WSL)")
        except Exception as exc:
            reasons.append(f"HCS inventory unknown: {exc}")
    return {"safe": not reasons, "reasons": reasons}


def _winreg():
    import winreg
    return winreg


def _hklm_policy_tier_empty(loc: PolicyLocation) -> bool:
    """Read both registry views; ANY HKLM Claude policy entry shadows HKCU.

    Missing key is empty; permission/inventory failures are not. QueryInfoKey
    includes unrelated values and subkeys, rather than just egressProxyUrl.
    """
    reg = _winreg()
    for view in (reg.KEY_WOW64_64KEY, reg.KEY_WOW64_32KEY):
        try:
            key = reg.OpenKey(reg.HKEY_LOCAL_MACHINE, loc.key, 0, reg.KEY_READ | view)
        except FileNotFoundError:
            continue
        with key:
            counts = reg.QueryInfoKey(key)
            if (not isinstance(counts, tuple) or len(counts) != 3 or
                type(counts[0]) is not int or type(counts[1]) is not int or
                counts[0] < 0 or counts[1] < 0):
                raise PolicyRefused("HKLM policy tier inventory unknown")
            if counts[0] or counts[1]:
                return False
    return True


def _policy_preflight_for_location(loc: PolicyLocation) -> dict[str, Any]:
    reasons: list[str] = []
    try:
        if not _hklm_policy_tier_empty(loc):
            reasons.append("HKLM Claude policy tier is nonempty; it shadows the entire HKCU tier")
    except Exception as exc:
        reasons.append(f"HKLM Claude policy tier unreadable: {exc}")
    try:
        pac = _snapshot(_read_policy(PolicyLocation(loc.key, _PAC_NAME, loc.source)))
        if pac["exists"]:
            reasons.append("HKCU egressProxyPacUrl PAC conflict exists; never write or replace PAC")
    except Exception as exc:
        reasons.append(f"HKCU egressProxyPacUrl PAC probe unreadable: {exc}")
    return {"safe": not reasons, "reasons": reasons, "source": loc.source,
            "limitations": _POLICY_LIMITATIONS}


def check_policy_preflight() -> dict[str, Any]:
    """Read-only registry preflight for CLI check/run; no live routing claim."""
    try:
        return _policy_preflight_for_location(_policy_location())
    except Exception as exc:
        return {"safe": False, "reasons": [f"policy location unknown: {exc}"],
                "source": None, "limitations": _POLICY_LIMITATIONS}


def _require_policy_preflight(loc: PolicyLocation) -> None:
    state = _policy_preflight_for_location(loc)
    if not state["safe"]:
        raise PolicyRefused("policy preflight refused: " + "; ".join(state["reasons"]))


def _read_policy(loc: PolicyLocation) -> dict[str, Any]:
    reg = _winreg()
    try:
        key = reg.OpenKey(reg.HKEY_CURRENT_USER, loc.key, 0, reg.KEY_READ)
    except FileNotFoundError:
        return {"exists": False, "key_exists": False, "value": None, "type": None}
    with key:
        try:
            value, kind = reg.QueryValueEx(key, loc.value_name)
        except FileNotFoundError:
            return {"exists": False, "key_exists": True, "value": None, "type": None}
        return {"exists": True, "key_exists": True, "value": value, "type": kind}


def _set_policy(loc: PolicyLocation, value: Any, kind: int) -> None:
    reg = _winreg()
    with reg.CreateKeyEx(reg.HKEY_CURRENT_USER, loc.key, 0, reg.KEY_SET_VALUE) as key:
        reg.SetValueEx(key, loc.value_name, 0, kind, value)


def _delete_policy(loc: PolicyLocation, remove_empty_key: bool = False) -> None:
    """Delete only our value; parent-key deletion races unrelated writers."""
    reg = _winreg()
    with reg.OpenKey(reg.HKEY_CURRENT_USER, loc.key, 0, reg.KEY_SET_VALUE) as key:
        reg.DeleteValue(key, loc.value_name)


def _snapshot(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or type(value.get("exists")) is not bool or type(value.get("key_exists")) is not bool:
        raise PolicyRefused("invalid registry snapshot")
    exists, kind, data = value["exists"], value.get("type"), value.get("value")
    if exists:
        allowed = ((kind in (1, 2) and isinstance(data, str)) or
                   (kind in (4, 11) and type(data) is int) or
                   (kind == 7 and isinstance(data, list) and all(isinstance(x, str) for x in data)))
        if not value["key_exists"] or not allowed:
            raise PolicyRefused("unsupported original registry type or value; cannot safely back up")
    elif kind is not None or data is not None:
        raise PolicyRefused("invalid absent registry value")
    return {"exists": exists, "key_exists": value["key_exists"], "value": data, "type": kind}


def _backup_path(data_dir: Path) -> Path:
    if data_dir.is_symlink() or (data_dir.exists() and not data_dir.is_dir()):
        raise PolicyRefused("data_dir must be a real directory, not a link")
    path = data_dir / BACKUP_FILENAME
    if path.is_symlink():
        raise PolicyRefused("backup must not be a symlink")
    return path


def _load_backup(path: Path, loc: PolicyLocation) -> dict[str, Any]:
    record = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(record, dict) or record.get("version") != 1 or
        record.get("hive") != "HKCU" or record.get("key") != loc.key or
        record.get("name") != loc.value_name or
        not isinstance(record.get("owner_id"), str) or
        not isinstance(record.get("owned_value"), str) or
        not re.fullmatch(r"http://127[.]0[.]0[.]1:[0-9]{1,5}", record["owned_value"])):
        raise PolicyRefused("backup ownership or target invalid")
    _snapshot(record.get("original"))
    return record


def _atomic_backup(path: Path, record: dict[str, Any]) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".windows-policy-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(record, output, ensure_ascii=False, sort_keys=True)
            output.flush()
            os.fsync(output.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


@contextmanager
def _exclusive_lock(data_dir: Path):
    data_dir.mkdir(parents=True, exist_ok=True)
    lock = data_dir / ".windows-policy.lock"
    fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.close(fd)
        yield
    finally:
        lock.unlink()


def _result(ok: bool, reason: str, changed: bool = False) -> dict[str, Any]:
    return {"ok": ok, "changed": changed, "reason": reason}


def _matches_original(current: dict[str, Any], original: dict[str, Any]) -> bool:
    """Key existence is not owned when the backed-up policy value was absent."""
    if original["exists"]:
        return current == original
    return not current["exists"]  # Other values may now keep the key alive.


def install_policy(data_dir: Path, relay_port: int) -> dict[str, Any]:
    """Explicit recipient-only opt-in; static policy evidence is not route proof."""
    try:
        if type(relay_port) is not int or not 1 <= relay_port <= 65535:
            raise PolicyRefused("relay_port must be an integer from 1 through 65535")
        state = check_target_quiescent()
        if not state["safe"]:
            raise PolicyRefused("target not quiescent: " + "; ".join(state["reasons"]))
        loc = _policy_location()
        _require_policy_preflight(loc)
        data_dir = Path(data_dir)
        path = _backup_path(data_dir)
        owned = f"http://127.0.0.1:{relay_port}"
        baseline = _snapshot(_read_policy(loc))
        with _exclusive_lock(data_dir):
            state = check_target_quiescent()
            if not state["safe"]:
                raise PolicyRefused("target changed before install: " + "; ".join(state["reasons"]))
            _require_policy_preflight(loc)
            current = _snapshot(_read_policy(loc))
            if current != baseline:
                raise PolicyRefused("registry changed since install preflight")
            if path.exists():
                backup = _load_backup(path, loc)
                if backup["owned_value"] != owned:
                    raise PolicyRefused("existing backup belongs to a different relay; no policy write")
                if current == {"exists": True, "key_exists": True,
                               "value": owned, "type": REG_SZ}:
                    return _result(True, "already owned; no change")
                if not _matches_original(current, _snapshot(backup["original"])):
                    raise PolicyRefused("existing backup or registry state does not match requested ownership")
                # Backup persisted but no owned value remains: resume, never replace the original.
            else:
                record = {"version": 1, "hive": "HKCU", "key": loc.key,
                          "name": loc.value_name, "source": loc.source,
                          "owner_id": str(uuid.uuid4()), "owned_value": owned,
                          "original": current}
                _atomic_backup(path, record)  # durable original before any registry mutation
            if _snapshot(_read_policy(loc)) != current:
                raise PolicyRefused("registry changed after backup; no policy write")
            state = check_target_quiescent()
            if not state["safe"]:
                raise PolicyRefused("target changed after backup: " + "; ".join(state["reasons"]))
            _require_policy_preflight(loc)
            if _snapshot(_read_policy(loc)) != current:
                raise PolicyRefused("registry changed immediately before install write")
            _set_policy(loc, owned, REG_SZ)
            if _snapshot(_read_policy(loc)) != {
                "exists": True, "key_exists": True, "value": owned, "type": REG_SZ
            }:
                raise PolicyRefused("registry write did not verify; backup retained for manual recovery")
        return _result(True, "policy installed", changed=True)
    except Exception as exc:
        return _result(False, f"install refused: {exc}")


def uninstall_policy(data_dir: Path) -> dict[str, Any]:
    """Conditional restore only after target is stopped and ownership is proven."""
    try:
        state = check_target_quiescent()
        if not state["safe"]:
            raise PolicyRefused("target not quiescent: " + "; ".join(state["reasons"]))
        loc = _policy_location()
        _require_policy_preflight(loc)
        data_dir = Path(data_dir)
        path = _backup_path(data_dir)
        baseline = _snapshot(_read_policy(loc))
        if not path.exists():
            if baseline["exists"]:
                raise PolicyRefused("no backup; registry value ownership unproven")
            return _result(True, "no owned policy to restore")
        backup = _load_backup(path, loc)
        with _exclusive_lock(data_dir):
            state = check_target_quiescent()
            if not state["safe"]:
                raise PolicyRefused("target changed before restore: " + "; ".join(state["reasons"]))
            _require_policy_preflight(loc)
            if not path.exists() or _load_backup(path, loc) != backup:
                raise PolicyRefused("backup changed since uninstall preflight")
            current = _snapshot(_read_policy(loc))
            if current != baseline:
                raise PolicyRefused("registry changed since uninstall preflight")
            original = _snapshot(backup["original"])
            owned = {"exists": True, "key_exists": True,
                     "value": backup["owned_value"], "type": REG_SZ}
            if current != owned and not _matches_original(current, original):
                raise PolicyRefused("registry drift; ownership cannot be proven, backup retained")
            state = check_target_quiescent()
            if not state["safe"]:
                raise PolicyRefused("target changed before restore: " + "; ".join(state["reasons"]))
            _require_policy_preflight(loc)
            if _snapshot(_read_policy(loc)) != current:
                raise PolicyRefused("registry changed immediately before restore")
            if current != owned:
                # Original already present or the owned value was never written / was deleted.
                # No registry mutation is required; never touch other values or subkeys.
                path.unlink()
                return _result(True, "owned policy absent; backup cleared", changed=False)
            if original["exists"]:
                _set_policy(loc, original["value"], original["type"])
            else:
                _delete_policy(loc)
            restored = _snapshot(_read_policy(loc))
            if not _matches_original(restored, original):
                raise PolicyRefused("restore did not verify; backup retained")
            path.unlink()
        return _result(True, "original HKCU state restored", changed=True)
    except Exception as exc:
        return _result(False, f"uninstall refused: {exc}")
