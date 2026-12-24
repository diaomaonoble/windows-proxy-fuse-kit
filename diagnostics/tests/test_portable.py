"""Portable boundary tests: no production controller, browser, or external IO."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import diagnose
from netguard import health_network as n, health_local as h


class PortableContract(unittest.TestCase):
    def setUp(self):
        self.tmp_root=Path(__file__).resolve().parents[1]/'test-tmp'
        self.tmp_root.mkdir(exist_ok=True)
    def test_default_is_offline_and_output_is_independent(self):
        with patch.dict(os.environ, {'LOCALAPPDATA': 'C:/fixture/Local'}):
            args = diagnose.parse_args([])
        self.assertTrue(args.offline)
        self.assertIn('ClaudeEnvironmentKit', str(args.output_dir))
        self.assertNotIn('NetworkGuardAssistant', str(args.output_dir))
        self.assertFalse(diagnose.parse_args(['--online']).offline)
        with self.assertRaises(SystemExit):
            diagnose.parse_args(['--offline', '--online'])

    def test_snapshot_default_reads_only_own_binary_not_private_locations(self):
        with patch.object(diagnose.Path, 'read_bytes', autospec=True, return_value=b'fixture') as read:
            result = diagnose.production_snapshot(include_processes=False)
        paths = [str(x.args[0]) for x in read.call_args_list]
        self.assertTrue(paths)
        for p in paths:
            self.assertNotIn('.hermes', p.lower())
            self.assertNotIn('.claude', p.lower())
            self.assertNotIn('mihomo-party', p.lower())
        self.assertNotIn('hermes', json.dumps(result).lower())

    def test_online_explicit_controller_works_without_specific_app_directory(self):
        with patch.object(n, '_discover', side_effect=AssertionError('must not discover private config')):
            with patch.object(n, '_api', side_effect=lambda ctx, path, timeout: {'mode':'rule','mixed-port':0,'tun':{'enable':False}} if path=='/configs' else {}):
                with patch.object(n, '_dns', return_value={'status':'unknown'}), patch.object(n, '_ipv6', return_value={'status':'unknown'}), patch.object(n, '_udp', return_value={'status':'unknown'}):
                    rows=n.collect_network(timeout=5,controller='http://127.0.0.1:19999')
        self.assertEqual(rows[0]['status'],'pass')
        self.assertEqual(len(rows),10)

    def test_auto_discovery_accepts_any_unique_explicit_mihomo_workdir(self):
        with tempfile.TemporaryDirectory(dir=self.tmp_root) as root:
            base=Path(root); (base/'config.yaml').write_text('external-controller: 127.0.0.1:19999\nmixed-port: 19998\ntun:\n  enable: true\n',encoding='utf-8')
            with patch.object(n, '_running_cores', return_value=[{'ProcessId':42,'CommandLine':f'mihomo.exe -d "{base}" -f config.yaml'}]), patch.object(n,'_listener_ports',return_value=[19998,19999]):
                context=n._discover(1)
        self.assertEqual(context['controller'],'http://127.0.0.1:19999')
        self.assertEqual(context['mixed'],19998)

    def test_browser_requires_opt_in_endpoint_even_when_online(self):
        with patch.object(h, '_inventory', return_value=[]), patch.object(h, '_browser', side_effect=AssertionError('CDP should not run')):
            rows=h.collect_local(timeout=1,offline=False)
        self.assertEqual(next(x for x in rows if x['id']=='browser.transport')['status'],'unknown')

    def test_no_private_path_or_secret_in_report(self):
        with tempfile.TemporaryDirectory(dir=self.tmp_root) as root:
            secret=Path(root)/'private.ini';secret.write_text('Bearer PRIVATE_SENTINEL',encoding='utf-8')
            output=io.StringIO()
            code=diagnose.main(['--output-dir',str(Path(root)/'out'),'--protect-file',str(secret)],
                collectors=[lambda **kw: []], stream=output)
            self.assertEqual(code,0)
            text=output.getvalue()
            self.assertNotIn('PRIVATE_SENTINEL',text)
            self.assertNotIn(str(secret),text)
            self.assertTrue(json.loads(text)['run']['offline'])

    def test_isolated_subprocess_default_never_contacts_any_endpoint(self):
        with tempfile.TemporaryDirectory(dir=self.tmp_root) as root:
            root=Path(root); blocker=root/'blocker';blocker.mkdir()
            (blocker/'sitecustomize.py').write_text(
                'import socket, subprocess, types\n'
                'from pathlib import Path\n'
                f'_log=Path({str(root / "attempts.txt")!r})\n'
                'def blocked(*a,**k):\n _log.write_text("network-or-subprocess-attempt")\n raise AssertionError("unexpected IO")\n'
                'socket.socket.connect=blocked\n'
                'socket.socket.connect_ex=blocked\n'
                'socket.create_connection=blocked\n'
                'def fake_os_command(*a,**k):\n return types.SimpleNamespace(returncode=0,stdout=b"[]")\n'
                'subprocess.run=fake_os_command\n',encoding='utf-8')
            src=Path(__file__).resolve().parents[1]/'src'
            env=os.environ.copy()
            env.update({key:str(root/key) for key in ('USERPROFILE','HOME','APPDATA','LOCALAPPDATA')})
            env['SystemRoot']=str(root/'nonexistent-windows')
            env['PYTHONPATH']=os.pathsep.join((str(blocker),str(src)))
            proc=subprocess.run([sys.executable,str(src/'diagnose.py'),'--output-dir',str(root/'reports')],
                                cwd=root,env=env,capture_output=True,text=True,timeout=15)
            self.assertEqual(proc.returncode,0,proc.stderr)
            result=json.loads(proc.stdout)
            self.assertEqual(result['run']['offline'],True)
            self.assertEqual(len(result['checks']),19)
            self.assertEqual(result['score']['decision'],'incomplete')
            self.assertFalse((root/'attempts.txt').exists())
            self.assertEqual(json.loads((root/'reports'/'latest.json').read_text(encoding='utf-8')),result)

if __name__=='__main__': unittest.main()
