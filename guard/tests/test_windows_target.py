"""Offline Windows policy tests: never access this host's registry, services or HCS."""
from __future__ import annotations

import ctypes
import json
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, call, patch

from guard import windows_target as target


class TargetCheckTests(unittest.TestCase):
    def setUp(self):
        self.service_adapter = target._enumerate_services
        self.patches = [
            patch.object(target, "_enumerate_processes", return_value=[]),
            patch.object(target, "_enumerate_services", return_value=[
                {"name": "vmcompute", "display_name": "Hyper-V Host Compute Service", "status": "running"}
            ]),
            patch.object(target, "_inspect_hcs", return_value=[]),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_empty_snapshot_is_quiescent(self):
        self.assertEqual(target.check_target_quiescent(), {"safe": True, "reasons": []})

    def test_desktop_process_exact_name_blocks(self):
        target._enumerate_processes.return_value = [
            {"name": "Claude.exe", "exe": r"C:\Users\x\AppData\Local\Programs\Claude\Claude.exe", "cmdline": []}
        ]
        result = target.check_target_quiescent()
        self.assertFalse(result["safe"])
        self.assertTrue(any("Claude Desktop" in reason for reason in result["reasons"]))

    def test_claude_code_outside_desktop_path_is_not_desktop(self):
        target._enumerate_processes.return_value = [
            {"name": "claude.exe", "exe": r"C:\Users\x\.local\bin\claude.exe", "cmdline": ["claude", "-p", "hello"]},
            {"name": "node.exe", "exe": r"C:\Program Files\nodejs\node.exe", "cmdline": ["node", r"C:\Users\x\node_modules\@anthropic-ai\claude-code\cli.js"]},
        ]
        self.assertTrue(target.check_target_quiescent()["safe"])

    def test_ambiguous_claude_process_fails_closed(self):
        target._enumerate_processes.return_value = [{"name": "Claude.exe", "exe": None, "cmdline": None}]
        result = target.check_target_quiescent()
        self.assertFalse(result["safe"])
        self.assertTrue(any("unknown" in r.lower() for r in result["reasons"]))

    def test_unrelated_process_named_claude_not_matched_by_substring(self):
        target._enumerate_processes.return_value = [
            {"name": "ClaudeResearch.exe", "exe": r"C:\Tools\ClaudeResearch.exe", "cmdline": []}
        ]
        self.assertTrue(target.check_target_quiescent()["safe"])

    def test_cowork_helper_blocks(self):
        target._enumerate_processes.return_value = [
            {"name": "Claude.exe", "exe": r"C:\Program Files\WindowsApps\Anthropic.Claude_1.0_x64\Claude.exe", "cmdline": ["--cowork"]}
        ]
        self.assertFalse(target.check_target_quiescent()["safe"])

    def test_claude_service_running_and_unknown_block(self):
        target._enumerate_services.return_value = [{"name": "ClaudeService", "display_name": "Claude Desktop", "status": "running"}]
        self.assertFalse(target.check_target_quiescent()["safe"])
        target._enumerate_services.return_value = [{"name": "ClaudeService", "display_name": "Claude Desktop", "status": "unrecognized"}]
        self.assertFalse(target.check_target_quiescent()["safe"])

    def test_cowork_vm_service_name_blocks_without_display_name(self):
        target._enumerate_services.return_value = [
            {"name": "CoworkVMService", "display_name": "", "status": "running"}
        ]
        self.assertFalse(target.check_target_quiescent()["safe"])

    def test_orphan_cowork_helper_process_blocks_even_if_service_stopped(self):
        target._enumerate_processes.return_value = [
            {"name": "cowork-svc.exe", "exe": r"C:\Program Files\WindowsApps\Anthropic.Claude_1.0_x64\cowork-svc.exe"}
        ]
        target._enumerate_services.return_value = [
            {"name": "CoworkVMService", "display_name": "Claude", "status": "stopped"}
        ]
        self.assertFalse(target.check_target_quiescent()["safe"])

    def test_shared_wsl_service_is_not_stopped_or_assumed_owned(self):
        target._enumerate_services.return_value = [{"name": "vmcompute", "display_name": "Hyper-V Host Compute Service", "status": "running"}]
        self.assertTrue(target.check_target_quiescent()["safe"])

    def test_hcs_unknown_or_active_blocks(self):
        target._inspect_hcs.return_value = None
        self.assertFalse(target.check_target_quiescent()["safe"])
        target._inspect_hcs.return_value = [{"id": "vm-1", "owner": "unknown"}]
        self.assertFalse(target.check_target_quiescent()["safe"])

    def test_enumeration_error_fails_closed(self):
        target._enumerate_processes.side_effect = PermissionError("denied")
        self.assertFalse(target.check_target_quiescent()["safe"])

    def test_uninstalled_hcs_platform_needs_no_computecore_call(self):
        target._enumerate_services.return_value = []  # completed inventory, no vmcompute
        target._inspect_hcs.side_effect = OSError("ComputeCore unavailable; must not be called")
        self.assertTrue(target.check_target_quiescent()["safe"])
        target._inspect_hcs.assert_not_called()

    def test_stopped_vmcompute_needs_no_hcs_call(self):
        target._enumerate_services.return_value = [
            {"name": "VMCompute", "display_name": "Host Compute Service", "status": "stopped"}
        ]
        target._inspect_hcs.side_effect = PermissionError("must not be called")
        self.assertTrue(target.check_target_quiescent()["safe"])
        target._inspect_hcs.assert_not_called()

    def test_unreadable_or_incomplete_service_inventory_never_means_platform_absent(self):
        for snapshot in (None, {}, [{"name": None}], [{"name": "", "display_name": ""}]):
            with self.subTest(snapshot=snapshot):
                target._enumerate_services.return_value = snapshot
                self.assertFalse(target.check_target_quiescent()["safe"])
        target._enumerate_services.side_effect = PermissionError("SCM denied")
        self.assertFalse(target.check_target_quiescent()["safe"])
        target._inspect_hcs.assert_not_called()

    def test_vmcompute_unknown_transitional_or_duplicate_state_refuses(self):
        for status in (None, "start_pending", "stop_pending", "paused", "unknown", "STOPPED"):
            with self.subTest(status=status):
                target._enumerate_services.return_value = [
                    {"name": "vmcompute", "display_name": "Host Compute", "status": status}
                ]
                self.assertFalse(target.check_target_quiescent()["safe"])
        target._enumerate_services.return_value *= 2
        self.assertFalse(target.check_target_quiescent()["safe"])
        target._inspect_hcs.assert_not_called()

    def test_running_vmcompute_requires_valid_hcs_result(self):
        for fault in (PermissionError("denied"), TimeoutError("timeout"), OSError("DLL missing")):
            with self.subTest(fault=str(fault)):
                target._inspect_hcs.side_effect = fault
                self.assertFalse(target.check_target_quiescent()["safe"])
        target._inspect_hcs.side_effect = None
        for snapshot in (None, {}, [{}]):
            with self.subTest(snapshot=snapshot):
                target._inspect_hcs.return_value = snapshot
                self.assertFalse(target.check_target_quiescent()["safe"])

    def test_active_cowork_service_blocks_even_without_hcs_platform(self):
        target._enumerate_services.return_value = [
            {"name": "CoworkVMService", "display_name": "Claude Cowork", "status": "running"}
        ]
        state = target.check_target_quiescent()
        self.assertFalse(state["safe"])
        self.assertIn("CoworkVMService", str(state["reasons"]))
        target._inspect_hcs.assert_not_called()

    def test_official_claude_msix_process_is_identified_as_active_not_unknown(self):
        for name in ("Claude.exe", "cowork-svc.exe"):
            with self.subTest(name=name):
                target._enumerate_processes.return_value = [{
                    "name": name,
                    "exe": rf"C:\Program Files\WindowsApps\Claude_4.23118.0.0_x64__pzs8sxrjxfjjc\app\{name}"
                }]
                state = target.check_target_quiescent()
                self.assertFalse(state["safe"])
                self.assertIn("active", str(state["reasons"]))
                self.assertNotIn("unknown", str(state["reasons"]))

    def test_wrong_publisher_or_nonpackage_claude_path_stays_unknown(self):
        for path in (
            r"C:\Program Files\WindowsApps\Claude_4.23118.0.0_x64__wrongpublisher\app\Claude.exe",
            r"C:\Tools\Claude_4.23118.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
            r"C:\Program Files\WindowsApps\Claude_fake_x64__pzs8sxrjxfjjc\app\Claude.exe",
        ):
            with self.subTest(path=path):
                target._enumerate_processes.return_value = [{"name": "Claude.exe", "exe": path}]
                self.assertIn("unknown", str(target.check_target_quiescent()["reasons"]))

    def test_source_confirmed_shared_wsl_owner_is_not_cowork(self):
        # Synthetic Properties fixture; exact Owner comes from Microsoft WSL
        # c_vmOwner and WslCoreVm.cpp (pinned URLs in repair-evidence/sources.md).
        target._inspect_hcs.return_value = [{
            "Id": "fixture-wsl-id", "Name": "not-used-for-ownership", "Owner": "WSL",
            "SystemType": "VirtualMachine", "State": "Running"
        }]
        self.assertTrue(target.check_target_quiescent()["safe"])

    def test_wsl_name_or_unconfirmed_owner_is_never_an_exemption(self):
        for owner, kind in (("unknown", "VirtualMachine"), ("wsl", "VirtualMachine"),
                            ("WSLC", "VirtualMachine"), ("WSL", "Container")):
            with self.subTest(owner=owner, kind=kind):
                target._inspect_hcs.return_value = [{
                    "Id": "fixture-id", "Name": "WSL", "Owner": owner,
                    "SystemType": kind, "State": "Running"
                }]
                self.assertFalse(target.check_target_quiescent()["safe"])
        self.assertNotIn("wsl --shutdown", target.STOP_TARGET_INSTRUCTIONS)

    def test_unknown_process_name_or_snapshot_never_means_idle(self):
        for snapshot in (None, {}, [{"name": None}], [{"name": ""}]):
            with self.subTest(snapshot=snapshot):
                target._enumerate_processes.return_value = snapshot
                self.assertFalse(target.check_target_quiescent()["safe"])

    def test_partial_service_iteration_is_not_evidence_of_absent_hcs(self):
        import psutil
        stopped = MagicMock()
        stopped.name.return_value = "vmcompute"
        stopped.display_name.return_value = "Host Compute Service"
        stopped.status.return_value = "stopped"
        def incomplete():
            yield stopped
            raise PermissionError("SCM incomplete")
        target._enumerate_services.side_effect = self.service_adapter
        with patch.object(psutil, "win_service_iter", side_effect=incomplete):
            self.assertFalse(target.check_target_quiescent()["safe"])
        target._inspect_hcs.assert_not_called()

    def test_shared_wsl_does_not_hide_an_unknown_vm(self):
        target._inspect_hcs.return_value = [
            {"Id": "wsl", "Name": "WSL", "Owner": "WSL", "SystemType": "VirtualMachine", "State": "Running"},
            {"Id": "other", "Name": "WSL", "Owner": "unverified", "SystemType": "VirtualMachine", "State": "Running"},
        ]
        self.assertFalse(target.check_target_quiescent()["safe"])


class ProcessInventoryTests(unittest.TestCase):
    """Mock psutil boundary, including protected unrelated and target processes."""
    def test_unrelated_process_needs_only_name_not_executable_or_commandline(self):
        import psutil
        unrelated = MagicMock()
        unrelated.info = {"name": "System"}
        unrelated.exe.side_effect = psutil.AccessDenied(4)
        with patch.object(psutil, "process_iter", return_value=[unrelated]) as processes:
            self.assertEqual(target._enumerate_processes(), [{"name": "System"}])
        processes.assert_called_once_with(attrs=["name"])
        unrelated.exe.assert_not_called()
        unrelated.cmdline.assert_not_called()

    def test_target_executable_is_read_and_denial_is_not_silently_skipped(self):
        import psutil
        process = MagicMock()
        process.info = {"name": "Claude.exe"}
        process.exe.return_value = r"C:\Users\x\.local\bin\claude.exe"
        with patch.object(psutil, "process_iter", return_value=[process]):
            self.assertEqual(target._enumerate_processes(), [{"name": "Claude.exe", "exe": process.exe.return_value}])
            process.exe.side_effect = psutil.AccessDenied(123)
            with self.assertRaises(psutil.AccessDenied):
                target._enumerate_processes()

    def test_process_that_disappears_during_target_exe_read_is_not_running(self):
        import psutil
        process = MagicMock()
        process.info = {"name": "Claude.exe"}
        process.exe.side_effect = psutil.NoSuchProcess(123)
        with patch.object(psutil, "process_iter", return_value=[process]):
            self.assertEqual(target._enumerate_processes(), [])


class HcsInventoryTests(unittest.TestCase):
    """Mock the WinAPI boundary; never load ComputeCore.dll or enumerate the host."""

    def setUp(self):
        self.core = MagicMock()
        self.kernel = MagicMock()
        self.core.HcsCreateOperation.return_value = 1234
        self.core.HcsEnumerateComputeSystems.return_value = 0
        self.core.HcsWaitForOperationResult.return_value = 0
        self.kernel.LocalFree.return_value = None
        self.document = ctypes.create_unicode_buffer("[]")

        def wait(operation, timeout, result):
            ctypes.cast(result, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(self.document)
            return self.core.wait_status

        self.core.wait_status = 0
        self.core.HcsWaitForOperationResult.side_effect = wait
        load = patch.object(ctypes, "WinDLL", create=True)
        self.loader = load.start()
        self.loader.side_effect = lambda name: {"ComputeCore.dll": self.core, "kernel32.dll": self.kernel}[name]
        self.addCleanup(load.stop)

    def test_fully_mocked_idle_recipient_can_pass_all_three_inventories(self):
        with patch.object(target, "_enumerate_processes", return_value=[]), \
             patch.object(target, "_enumerate_services", return_value=[
                 {"name": "vmcompute", "display_name": "Host Compute Service", "status": "running"}
             ]):
            self.assertEqual(target.check_target_quiescent(), {"safe": True, "reasons": []})
        self.core.HcsEnumerateComputeSystems.assert_called_once_with(None, 1234)
        self.kernel.LocalFree.assert_called_once_with(ctypes.addressof(self.document))

    def test_hcs_failure_still_blocks_when_desktop_and_service_are_idle(self):
        self.core.wait_status = -2147024891
        with patch.object(target, "_enumerate_processes", return_value=[]), \
             patch.object(target, "_enumerate_services", return_value=[
                 {"name": "vmcompute", "display_name": "Host Compute Service", "status": "running"}
             ]):
            state = target.check_target_quiescent()
        self.assertFalse(state["safe"])
        self.assertIn("HCS inventory unknown", str(state["reasons"]))

    def test_unfiltered_successful_empty_inventory_proves_idle(self):
        self.assertEqual(target._inspect_hcs(), [])
        self.core.HcsCreateOperation.assert_called_once_with(None, None)
        self.core.HcsEnumerateComputeSystems.assert_called_once_with(None, 1234)
        self.core.HcsWaitForOperationResult.assert_called_once()
        self.assertEqual(self.core.HcsWaitForOperationResult.call_args.args[0], 1234)
        self.assertGreater(self.core.HcsWaitForOperationResult.call_args.args[1], 0)
        self.assertLess(self.core.HcsWaitForOperationResult.call_args.args[1], 60_000)
        self.core.HcsCloseOperation.assert_called_once_with(1234)
        self.kernel.LocalFree.assert_called_once_with(ctypes.addressof(self.document))
        self.assertEqual(self.core.HcsCreateOperation.restype, ctypes.c_void_p)
        self.assertEqual(self.core.HcsEnumerateComputeSystems.argtypes, [ctypes.c_wchar_p, ctypes.c_void_p])
        self.assertEqual(self.core.HcsWaitForOperationResult.argtypes[2], ctypes.POINTER(ctypes.c_void_p))

    def test_present_cowork_or_any_unproven_system_blocks(self):
        for name in ("cowork-vm-abc", "WSL", "unidentified"):
            with self.subTest(name=name):
                self.document = ctypes.create_unicode_buffer(json.dumps([
                    {"Id": "5e0a", "Name": name, "Owner": "unknown", "SystemType": "VirtualMachine", "State": "Running"}
                ]))
                self.assertTrue(target._inspect_hcs())
                with patch.object(target, "_enumerate_processes", return_value=[]), \
                     patch.object(target, "_enumerate_services", return_value=[
                         {"name": "vmcompute", "display_name": "Host Compute Service", "status": "running"}
                     ]), \
                     patch.object(target, "_inspect_hcs", return_value=json.loads(self.document.value)):
                    state = target.check_target_quiescent()
                self.assertFalse(state["safe"])
                self.assertIn("HCS", str(state["reasons"]))

    def test_failed_start_is_not_empty_inventory_and_closes_operation(self):
        self.core.HcsEnumerateComputeSystems.return_value = -1
        with self.assertRaises(target.PolicyRefused):
            target._inspect_hcs()
        self.core.HcsWaitForOperationResult.assert_not_called()
        self.core.HcsCloseOperation.assert_called_once_with(1234)
        self.kernel.LocalFree.assert_not_called()

    def test_access_denied_wait_result_is_not_empty_inventory(self):
        self.core.wait_status = -2147024891  # HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)
        with self.assertRaises(target.PolicyRefused):
            target._inspect_hcs()
        self.core.HcsCloseOperation.assert_called_once_with(1234)
        self.kernel.LocalFree.assert_called_once_with(ctypes.addressof(self.document))

    def test_timeout_is_not_empty_inventory(self):
        self.core.wait_status = -1
        with self.assertRaises(target.PolicyRefused):
            target._inspect_hcs()
        self.core.HcsCloseOperation.assert_called_once_with(1234)

    def test_unexpected_result_schema_and_invalid_json_refuse_and_free(self):
        for document in ('{}', '{"Systems": []}', 'null', '"[]"', '[{}', '[{}]'):
            with self.subTest(document=document):
                self.core.HcsCloseOperation.reset_mock()
                self.kernel.LocalFree.reset_mock()
                self.document = ctypes.create_unicode_buffer(document)
                with self.assertRaises(target.PolicyRefused):
                    target._inspect_hcs()
                self.core.HcsCloseOperation.assert_called_once_with(1234)
                self.kernel.LocalFree.assert_called_once_with(ctypes.addressof(self.document))

    def test_null_result_pointer_or_null_operation_refuses(self):
        self.core.HcsWaitForOperationResult.side_effect = lambda *_: 0
        with self.assertRaises(target.PolicyRefused):
            target._inspect_hcs()
        self.core.HcsCloseOperation.assert_called_once_with(1234)
        self.core.HcsCreateOperation.return_value = None
        self.core.HcsCloseOperation.reset_mock()
        with self.assertRaises(target.PolicyRefused):
            target._inspect_hcs()
        self.core.HcsCloseOperation.assert_not_called()

    def test_missing_winapi_dll_or_entrypoint_refuses(self):
        self.loader.side_effect = OSError("ComputeCore unavailable")
        with self.assertRaises(OSError):
            target._inspect_hcs()
        self.core.HcsCreateOperation.assert_not_called()
        self.loader.side_effect = lambda name: {"ComputeCore.dll": self.core, "kernel32.dll": self.kernel}[name]
        del self.core.HcsEnumerateComputeSystems
        with self.assertRaises(AttributeError):
            target._inspect_hcs()
        self.core.HcsCreateOperation.assert_not_called()


class RegistryTierTests(unittest.TestCase):
    """Only fake winreg objects are used; no live hive can be opened."""
    def setUp(self):
        self.reg = MagicMock()
        self.reg.HKEY_LOCAL_MACHINE = object()
        self.reg.HKEY_CURRENT_USER = object()
        self.reg.KEY_READ = 0x20019
        self.reg.KEY_WOW64_64KEY = 0x100
        self.reg.KEY_WOW64_32KEY = 0x200
        self.key = MagicMock()
        self.key.__enter__.return_value = self.key
        self.reg.OpenKey.return_value = self.key
        p = patch.object(target, "_winreg", return_value=self.reg)
        p.start()
        self.addCleanup(p.stop)
        self.loc = target.PolicyLocation(r"SOFTWARE\Policies\Claude", "egressProxyUrl", "static test")

    def test_missing_hklm_key_is_empty(self):
        self.reg.OpenKey.side_effect = FileNotFoundError("absent")
        self.assertTrue(target._hklm_policy_tier_empty(self.loc))
        self.assertEqual(self.reg.OpenKey.call_count, 2)
        self.reg.CreateKeyEx.assert_not_called()

    def test_empty_hklm_key_is_empty_after_inspecting_both_views(self):
        self.reg.QueryInfoKey.return_value = (0, 0, 0)
        self.assertTrue(target._hklm_policy_tier_empty(self.loc))
        self.assertEqual(self.reg.QueryInfoKey.call_count, 2)
        self.assertEqual(self.reg.OpenKey.call_args_list, [
            call(self.reg.HKEY_LOCAL_MACHINE, self.loc.key, 0, self.reg.KEY_READ | self.reg.KEY_WOW64_64KEY),
            call(self.reg.HKEY_LOCAL_MACHINE, self.loc.key, 0, self.reg.KEY_READ | self.reg.KEY_WOW64_32KEY),
        ])

    def test_unrelated_hklm_value_or_subkey_blocks_entire_tier(self):
        for counts in [(0, 1, 0), (1, 0, 0)]:
            with self.subTest(counts=counts):
                self.reg.QueryInfoKey.return_value = counts
                self.assertFalse(target._hklm_policy_tier_empty(self.loc))

    def test_unreadable_hklm_key_or_inventory_refuses(self):
        for fault in ("open", "inventory"):
            with self.subTest(fault=fault):
                self.reg.OpenKey.side_effect = PermissionError("denied") if fault == "open" else None
                self.reg.QueryInfoKey.side_effect = PermissionError("denied") if fault == "inventory" else None
                with self.assertRaises(PermissionError):
                    target._hklm_policy_tier_empty(self.loc)

    def test_hkcu_pac_probe_uses_exact_value_and_never_sets_it(self):
        self.reg.QueryValueEx.return_value = ("http://pac.test", self.reg.REG_SZ)
        loc = target.PolicyLocation(self.loc.key, "egressProxyPacUrl", self.loc.source)
        self.assertTrue(target._read_policy(loc)["exists"])
        self.reg.QueryValueEx.assert_called_once_with(self.key, "egressProxyPacUrl")
        self.reg.SetValueEx.assert_not_called()

    def test_writer_uses_only_hkcu_egress_reg_sz(self):
        self.reg.CreateKeyEx.return_value.__enter__.return_value = self.key
        target._set_policy(self.loc, "http://127.0.0.1:8765", target.REG_SZ)
        self.reg.CreateKeyEx.assert_called_once_with(
            self.reg.HKEY_CURRENT_USER, self.loc.key, 0, self.reg.KEY_SET_VALUE)
        self.reg.SetValueEx.assert_called_once_with(
            self.key, "egressProxyUrl", 0, target.REG_SZ, "http://127.0.0.1:8765")
        self.reg.DeleteValue.assert_not_called()

    def test_delete_owned_value_never_deletes_key_with_concurrent_unrelated_value(self):
        self.reg.QueryInfoKey.return_value = (0, 1, 0)  # unrelated value survives
        target._delete_policy(self.loc, remove_empty_key=True)
        self.reg.DeleteValue.assert_called_once_with(self.key, "egressProxyUrl")
        self.reg.QueryInfoKey.assert_not_called()
        self.reg.DeleteKey.assert_not_called()

    def test_delete_owned_value_never_deletes_parent_even_if_snapshot_empty(self):
        # Another writer can add an unrelated value after QueryInfoKey returns.
        # Registry has no atomic conditional DeleteKey, so never attempt it.
        self.reg.QueryInfoKey.return_value = (0, 0, 0)
        target._delete_policy(self.loc, remove_empty_key=True)
        self.reg.DeleteValue.assert_called_once_with(self.key, 'egressProxyUrl')
        self.reg.DeleteKey.assert_not_called()


class PolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / 'test-results')
        self.addCleanup(tmp.cleanup)
        self.data_dir = Path(tmp.name) / "portable-data"
        self.registry = {"exists": False, "key_exists": False, "value": None, "type": None}
        self.pac = {"exists": False, "key_exists": False, "value": None, "type": None}
        self.writes = []
        self.other_values = {}
        self.patches = [
            patch.object(target, "check_target_quiescent", return_value={"safe": True, "reasons": []}),
            patch.object(target, "_read_policy", side_effect=self.read_policy),
            patch.object(target, "_hklm_policy_tier_empty", return_value=True, create=True),
            patch.object(target, "_set_policy", side_effect=self.set_policy),
            patch.object(target, "_delete_policy", side_effect=self.delete_policy),
            patch.object(target, "_policy_location", return_value=target.PolicyLocation(
                r"SOFTWARE\Policies\Claude", "egressProxyUrl", "offline-test-only")),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def read_policy(self, loc):
        return (self.pac if loc.value_name == "egressProxyPacUrl" else self.registry).copy()

    def set_policy(self, loc, value, kind):
        self.writes.append(("set", value, kind))
        self.registry.update(exists=True, key_exists=True, value=value, type=kind)

    def delete_policy(self, loc, remove_empty_key=False):
        self.writes.append(("delete", remove_empty_key))
        self.registry.update(exists=False, value=None, type=None)
        if remove_empty_key and not self.other_values:
            self.registry["key_exists"] = False

    def test_actual_default_policy_location_is_static_audited_not_documented_live(self):
        with patch.object(target, "_policy_location", wraps=target._real_policy_location):
            loc = target._policy_location()
        self.assertEqual((loc.key, loc.value_name), (r"SOFTWARE\Policies\Claude", "egressProxyUrl"))
        self.assertIn("4.23118.0.0", loc.source)
        self.assertIn("static", loc.source.lower())

    def test_policy_preflight_is_read_only_and_reports_static_limits(self):
        result = target.check_policy_preflight()
        self.assertTrue(result["safe"], result)
        self.assertEqual(result["reasons"], [])
        self.assertIn("4.23118.0.0", str(result))
        self.assertEqual(self.writes, [])
        self.assertFalse(self.data_dir.exists())

    def test_hklm_policy_tier_blocks_preflight_install_and_uninstall_even_unrelated(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        target._hklm_policy_tier_empty.return_value = False
        preflight = target.check_policy_preflight()
        self.assertFalse(preflight["safe"])
        self.assertIn("HKLM", str(preflight))
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(len(self.writes), 1)
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_unreadable_hklm_policy_tier_refuses_every_operation(self):
        target._hklm_policy_tier_empty.side_effect = PermissionError("denied")
        self.assertFalse(target.check_policy_preflight()["safe"])
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(self.writes, [])

    def test_pac_presence_blocks_preflight_install_uninstall_without_touching_pac(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        self.pac.update(exists=True, key_exists=True, value="https://pac.example/a.pac", type=1)
        self.assertFalse(target.check_policy_preflight()["safe"])
        self.assertIn("PAC", str(target.check_policy_preflight()))
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.pac["value"], "https://pac.example/a.pac")

    def test_unreadable_pac_refuses_every_operation(self):
        def denied_pac(loc):
            if loc.value_name == "egressProxyPacUrl":
                raise PermissionError("PAC denied")
            return self.registry.copy()
        target._read_policy.side_effect = denied_pac
        self.assertFalse(target.check_policy_preflight()["safe"])
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(self.writes, [])

    def test_hklm_tier_change_before_write_prevents_install(self):
        target._hklm_policy_tier_empty.side_effect = [True, True, False]
        result = target.install_policy(self.data_dir, 8765)
        self.assertFalse(result["ok"], result)
        self.assertEqual(self.writes, [])

    def test_pac_appearance_before_restore_prevents_uninstall(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        calls = 0
        def changing_pac(loc):
            nonlocal calls
            if loc.value_name == "egressProxyPacUrl":
                calls += 1
                if calls == 3:
                    self.pac.update(exists=True, key_exists=True, value="http://pac.test", type=1)
                return self.pac.copy()
            return self.registry.copy()
        target._read_policy.side_effect = changing_pac
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(len(self.writes), 1)
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_active_target_prevents_any_write_before_policy_lookup(self):
        target.check_target_quiescent.return_value = {"safe": False, "reasons": ["Claude Desktop active"]}
        result = target.install_policy(self.data_dir, 8765)
        self.assertFalse(result["ok"])
        self.assertFalse(self.data_dir.exists())
        self.assertEqual(self.writes, [])
        target._policy_location.assert_not_called()

    def test_invalid_port_does_not_touch_registry_or_data(self):
        for port in (0, 65536, True, "8765"):
            self.assertFalse(target.install_policy(self.data_dir, port)["ok"])
        self.assertFalse(self.data_dir.exists())
        target._read_policy.assert_not_called()

    def test_install_backs_up_original_type_and_value_atomically_then_sets_owned_value(self):
        self.registry.update(exists=True, key_exists=True, value="https://old.example/", type=1)
        result = target.install_policy(self.data_dir, 8765)
        self.assertTrue(result["ok"], result)
        backup = json.loads((self.data_dir / target.BACKUP_FILENAME).read_text(encoding="utf-8"))
        self.assertEqual(backup["original"], {"exists": True, "key_exists": True, "value": "https://old.example/", "type": 1})
        self.assertEqual(self.registry["value"], "http://127.0.0.1:8765")
        self.assertEqual(self.registry["type"], target.REG_SZ)
        self.assertEqual(backup["owned_value"], self.registry["value"])
        self.assertEqual(len(self.writes), 1)

    def test_non_sz_original_type_restored_exactly(self):
        self.registry.update(exists=True, key_exists=True, value=r"%APPDATA%\proxy", type=2)
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertTrue(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(self.writes, [
            ("set", "http://127.0.0.1:8765", target.REG_SZ),
            ("set", r"%APPDATA%\proxy", 2),
        ])

    def test_wrong_readback_type_retains_backup_and_refuses_install(self):
        def wrong_type_write(loc, value, kind):
            self.writes.append(("set", value, kind))
            self.registry.update(exists=True, key_exists=True, value=value, type=2)
        target._set_policy.side_effect = wrong_type_write
        result = target.install_policy(self.data_dir, 8765)
        self.assertFalse(result["ok"], result)
        self.assertIn("did not verify", result["reason"])
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_install_does_not_overwrite_existing_unowned_backup(self):
        self.data_dir.mkdir()
        (self.data_dir / target.BACKUP_FILENAME).write_text("garbage", encoding="utf-8")
        result = target.install_policy(self.data_dir, 8765)
        self.assertFalse(result["ok"])
        self.assertEqual(self.writes, [])

    def test_repeated_install_same_value_is_idempotent_but_different_port_denied(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertFalse(target.install_policy(self.data_dir, 8766)["ok"])
        self.assertEqual(len(self.writes), 1)

    def test_retry_install_resumes_backup_after_write_was_never_attempted(self):
        target.check_target_quiescent.side_effect = [
            {"safe": True, "reasons": []}, {"safe": True, "reasons": []},
            {"safe": False, "reasons": ["Cowork started"]},
        ]
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        backup_path = self.data_dir / target.BACKUP_FILENAME
        original_backup = backup_path.read_bytes()
        self.assertEqual(self.writes, [])
        target.check_target_quiescent.side_effect = None
        target.check_target_quiescent.return_value = {"safe": True, "reasons": []}
        refused = target.install_policy(self.data_dir, 8766)
        self.assertFalse(refused["ok"])
        self.assertEqual(self.writes, [])
        result = target.install_policy(self.data_dir, 8765)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["changed"])
        self.assertEqual(backup_path.read_bytes(), original_backup)
        self.assertEqual(self.writes, [("set", "http://127.0.0.1:8765", target.REG_SZ)])
        self.assertTrue(target.uninstall_policy(self.data_dir)["ok"])

    def test_install_retry_pending_backup_preserves_new_unrelated_key_value(self):
        target.check_target_quiescent.side_effect = [
            {"safe": True, "reasons": []}, {"safe": True, "reasons": []},
            {"safe": False, "reasons": ["Cowork started"]},
        ]
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.other_values["new"] = "unrelated"
        self.registry["key_exists"] = True
        target.check_target_quiescent.side_effect = None
        target.check_target_quiescent.return_value = {"safe": True, "reasons": []}
        result = target.install_policy(self.data_dir, 8765)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["changed"])
        self.assertEqual(self.other_values, {"new": "unrelated"})
        self.assertTrue(target.uninstall_policy(self.data_dir)["ok"])
        self.assertTrue(self.registry["key_exists"])
        self.assertEqual(self.other_values, {"new": "unrelated"})

    def test_uninstall_clears_backup_if_install_never_wrote(self):
        target.check_target_quiescent.side_effect = [
            {"safe": True, "reasons": []}, {"safe": True, "reasons": []},
            {"safe": False, "reasons": ["Cowork started"]},
        ]
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        target.check_target_quiescent.side_effect = None
        target.check_target_quiescent.return_value = {"safe": True, "reasons": []}
        result = target.uninstall_policy(self.data_dir)
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["changed"])
        self.assertEqual(self.writes, [])
        self.assertFalse((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_uninstall_clears_backup_after_restore_wrote_original_then_raised(self):
        self.registry.update(exists=True, key_exists=True, value="original", type=2)
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        def partial_restore(loc, value, kind):
            self.set_policy(loc, value, kind)
            raise OSError("raised after setting original")
        target._set_policy.side_effect = partial_restore
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())
        self.assertEqual(self.registry["value"], "original")
        target._set_policy.side_effect = self.set_policy
        result = target.uninstall_policy(self.data_dir)
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["changed"])
        self.assertEqual(len(self.writes), 2)
        self.assertFalse((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_uninstall_retry_after_partial_delete_preserves_concurrent_other_value(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        def partial_delete(loc, remove_empty_key=False):
            self.writes.append(("delete", remove_empty_key))
            self.registry.update(exists=False, key_exists=True, value=None, type=None)
            raise OSError("raised after deleting our value")
        target._delete_policy.side_effect = partial_delete
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())
        target._delete_policy.side_effect = self.delete_policy
        result = target.uninstall_policy(self.data_dir)
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["changed"])
        self.assertEqual(len(self.writes), 2)
        self.assertTrue(self.registry["key_exists"])

    def test_uninstall_originally_absent_accepts_other_value_added_to_key(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        self.other_values["untouched"] = "other actor"
        result = target.uninstall_policy(self.data_dir)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["changed"])
        self.assertEqual(self.other_values, {"untouched": "other actor"})
        self.assertTrue(self.registry["key_exists"])
        self.assertEqual(self.writes, [("set", "http://127.0.0.1:8765", target.REG_SZ), ("delete", False)])
        self.assertFalse((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_uninstall_clears_pending_backup_after_other_key_value_added(self):
        target.check_target_quiescent.side_effect = [
            {"safe": True, "reasons": []}, {"safe": True, "reasons": []},
            {"safe": False, "reasons": ["Cowork started"]},
        ]
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.registry["key_exists"] = True  # another value now keeps key alive
        target.check_target_quiescent.side_effect = None
        target.check_target_quiescent.return_value = {"safe": True, "reasons": []}
        result = target.uninstall_policy(self.data_dir)
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["changed"])
        self.assertEqual(self.writes, [])
        self.assertTrue(self.registry["key_exists"])
        self.assertFalse((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_install_retry_pending_backup_does_not_overwrite_unrelated_policy_value(self):
        target.check_target_quiescent.side_effect = [
            {"safe": True, "reasons": []}, {"safe": True, "reasons": []},
            {"safe": False, "reasons": ["Cowork started"]},
        ]
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        target.check_target_quiescent.side_effect = None
        target.check_target_quiescent.return_value = {"safe": True, "reasons": []}
        self.registry.update(exists=True, key_exists=True, value="https://someone-else", type=1)
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(self.writes, [])
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_partial_wrong_write_is_never_retried_over_or_uninstalled(self):
        def wrong_write_then_raise(loc, value, kind):
            self.writes.append(("set", "https://unexpected", 2))
            self.registry.update(exists=True, key_exists=True, value="https://unexpected", type=2)
            raise OSError("partial write")
        target._set_policy.side_effect = wrong_write_then_raise
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        target._set_policy.side_effect = self.set_policy
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(self.writes, [("set", "https://unexpected", 2)])
        self.assertEqual(self.registry["value"], "https://unexpected")
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_missing_original_policy_value_is_not_mistaken_for_pending_write(self):
        self.registry.update(exists=True, key_exists=True, value="original", type=1)
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        self.registry.update(exists=False, key_exists=True, value=None, type=None)
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(self.writes, [("set", "http://127.0.0.1:8765", target.REG_SZ)])
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_install_retry_after_partial_owned_write_is_idempotent(self):
        def partial_write(loc, value, kind):
            self.set_policy(loc, value, kind)
            raise OSError("raised after setting owned value")
        target._set_policy.side_effect = partial_write
        self.assertFalse(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())
        target._set_policy.side_effect = self.set_policy
        result = target.install_policy(self.data_dir, 8765)
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["changed"])
        self.assertEqual(len(self.writes), 1)

    def test_install_final_prewrite_recheck_refuses_drift_during_guards(self):
        calls = 0
        def changing_quiescence():
            nonlocal calls
            calls += 1
            if calls == 3:  # after durable backup and before _set_policy
                self.registry.update(exists=True, key_exists=True, value="other actor", type=1)
            return {"safe": True, "reasons": []}
        target.check_target_quiescent.side_effect = changing_quiescence
        result = target.install_policy(self.data_dir, 8765)
        self.assertFalse(result["ok"], result)
        self.assertEqual(self.writes, [])
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())
        self.assertEqual(self.registry["value"], "other actor")

    def test_uninstall_final_prewrite_recheck_refuses_drift_during_guards(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        calls = 0
        def changing_quiescence():
            nonlocal calls
            calls += 1
            if calls == 3:  # after ownership check, before _delete_policy
                self.registry.update(value="other actor", type=1)
            return {"safe": True, "reasons": []}
        target.check_target_quiescent.side_effect = changing_quiescence
        result = target.uninstall_policy(self.data_dir)
        self.assertFalse(result["ok"], result)
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.registry["value"], "other actor")
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_install_registry_drift_before_backup_prevents_write(self):
        baseline = self.registry.copy()
        reads = iter([baseline, dict(baseline, exists=True, key_exists=True, value="other", type=1)])
        target._read_policy.side_effect = lambda loc: next(reads)
        result = target.install_policy(self.data_dir, 8765)
        self.assertFalse(result["ok"])
        self.assertEqual(self.writes, [])

    def test_install_target_becoming_active_after_backup_prevents_registry_write(self):
        snapshots = [
            {"safe": True, "reasons": []}, {"safe": True, "reasons": []},
            {"safe": False, "reasons": ["Cowork started"]},
        ]
        target.check_target_quiescent.side_effect = snapshots
        result = target.install_policy(self.data_dir, 8765)
        self.assertFalse(result["ok"])
        self.assertEqual(self.writes, [])
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_uninstall_target_becoming_active_after_preflight_prevents_restore(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        target.check_target_quiescent.side_effect = [
            {"safe": True, "reasons": []}, {"safe": True, "reasons": []},
            {"safe": False, "reasons": ["Cowork started"]},
        ]
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(len(self.writes), 1)
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_uninstall_restores_original_only_if_owned_and_quiescent(self):
        self.registry.update(exists=True, key_exists=True, value="old", type=1)
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        target.check_target_quiescent.return_value = {"safe": False, "reasons": ["target active"]}
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(len(self.writes), 1)
        target.check_target_quiescent.return_value = {"safe": True, "reasons": []}
        result = target.uninstall_policy(self.data_dir)
        self.assertTrue(result["ok"], result)
        self.assertEqual((self.registry["value"], self.registry["type"]), ("old", 1))
        self.assertFalse((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_uninstall_removes_only_owned_value_when_original_absent(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        self.assertTrue(target.uninstall_policy(self.data_dir)["ok"])
        # The now-empty parent key is intentionally retained: deleting it
        # would race unrelated values added after an emptiness snapshot.
        self.assertEqual(self.registry, {"exists": False, "key_exists": True, "value": None, "type": None})

    def test_uninstall_refuses_backup_changed_between_preflight_and_lock(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        original_lock = target._exclusive_lock
        backup_path = self.data_dir / target.BACKUP_FILENAME
        @contextmanager
        def changed_backup(data_dir):
            with original_lock(data_dir):
                record = json.loads(backup_path.read_text(encoding="utf-8"))
                record["owner_id"] = "another-owner"
                backup_path.write_text(json.dumps(record), encoding="utf-8")
                yield
        with patch.object(target, "_exclusive_lock", changed_backup):
            result = target.uninstall_policy(self.data_dir)
        self.assertFalse(result["ok"], result)
        self.assertEqual(self.writes, [("set", "http://127.0.0.1:8765", target.REG_SZ)])
        self.assertTrue(backup_path.exists())

    def test_uninstall_refuses_drift_and_keeps_backup(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        self.registry["value"] = "https://other.example/"
        result = target.uninstall_policy(self.data_dir)
        self.assertFalse(result["ok"])
        self.assertEqual(len(self.writes), 1)
        self.assertTrue((self.data_dir / target.BACKUP_FILENAME).exists())

    def test_uninstall_without_backup_cannot_claim_ownership(self):
        self.registry.update(exists=True, key_exists=True, value="http://127.0.0.1:8765", type=1)
        self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(self.writes, [])

    def test_uninstall_does_not_restore_backup_for_other_registry_target(self):
        self.assertTrue(target.install_policy(self.data_dir, 8765)["ok"])
        with patch.object(target, "_policy_location", return_value=target.PolicyLocation("OTHER", "egressProxyUrl", "test")):
            self.assertFalse(target.uninstall_policy(self.data_dir)["ok"])
        self.assertEqual(len(self.writes), 1)

    def test_documentation_has_manual_target_stop_not_shared_wsl_shutdown(self):
        instructions = target.STOP_TARGET_INSTRUCTIONS
        self.assertIn("Claude Desktop", instructions)
        self.assertIn("Cowork", instructions)
        self.assertNotIn("wsl --shutdown", instructions)
        self.assertNotIn("Stop-Service", instructions)


if __name__ == "__main__":
    unittest.main()
