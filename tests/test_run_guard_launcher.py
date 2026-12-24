from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
HELPER=ROOT/'deployment'/'Run-Guard.ps1'
PS=Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'

class RunGuardLauncherTests(unittest.TestCase):
    def test_missing_configuration_refuses(self):
        self.assertTrue(HELPER.is_file(),'run launcher is missing')
        with tempfile.TemporaryDirectory() as td:
            p=subprocess.run([str(PS),'-NoProfile','-NonInteractive','-File',str(HELPER),'-DataDir',td],capture_output=True)
            self.assertEqual(p.returncode,1)
            self.assertIn(b'guard.json',p.stderr)
    def test_launches_only_bundled_executable_with_private_process_secret(self):
        self.assertTrue(HELPER.is_file(),'run launcher is missing')
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/'deployment').mkdir();(root/'bin').mkdir();(root/'data').mkdir()
            local=root/'deployment'/'Run-Guard.ps1';shutil.copyfile(HELPER,local)
            token='SYNTHETIC_ONLY_NOT_A_KEY'
            (root/'data'/'guard.json').write_text(json.dumps({'controller_secret_env':'GUARD_TEST_SECRET'}),encoding='utf-8')
            (root/'data'/'controller-secret.txt').write_text(token,encoding='utf-8')
            cs=root/'fake.cs'
            cs.write_text('using System; class X {static int Main(string[] a) {if(a.Length!=3 || a[0]!="--data-dir" || a[2]!="run")return 99; Console.WriteLine(Environment.GetEnvironmentVariable("GUARD_TEST_SECRET")=="SYNTHETIC_ONLY_NOT_A_KEY"?"secret-loaded":"secret-missing"); return 7;}}',encoding='utf-8')
            def quote(p):return "'"+str(p).replace("'","''")+"'"
            p=subprocess.run([str(PS),'-NoProfile','-NonInteractive','-Command',f'Add-Type -Path {quote(cs)} -OutputAssembly {quote(root/"bin"/"guard.exe")} -OutputType ConsoleApplication'],capture_output=True)
            self.assertEqual(p.returncode,0,p.stderr)
            env=os.environ.copy();env.pop('GUARD_TEST_SECRET',None)
            p=subprocess.run([str(PS),'-NoProfile','-NonInteractive','-File',str(local),'-DataDir',str(root/'data')],env=env,capture_output=True)
            self.assertEqual(p.returncode,7,p.stderr)
            self.assertIn(b'secret-loaded',p.stdout)
            self.assertNotIn(token.encode(),p.stdout+p.stderr)
            self.assertNotIn('GUARD_TEST_SECRET',os.environ)

if __name__=='__main__':unittest.main(verbosity=2)
