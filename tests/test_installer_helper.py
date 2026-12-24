from pathlib import Path
import json
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'deployment'/'Get-ClaudeInstaller.ps1'

class InstallerHelperTests(unittest.TestCase):
    def invoke(self,*args):
        return subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-File',str(SCRIPT),*args],capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=15)
    def test_default_is_plan_only(self):
        result=self.invoke()
        self.assertEqual(result.returncode,0,result.stderr)
        data=json.loads(result.stdout)
        self.assertEqual(data['mode'],'plan_only')
        self.assertFalse(data['installed'])
        self.assertEqual(data['source_url'],'https://claude.ai/api/desktop/win32/x64/msix/latest/redirect')
    def test_missing_verification_file_fails(self):
        result=self.invoke('-VerifyOnly','-PackagePath',str(ROOT/'nonexistent.msix'))
        self.assertNotEqual(result.returncode,0)
        self.assertNotIn('installed":true',result.stdout.replace(' ',''))
    def test_script_has_no_installer_execution(self):
        self.assertTrue(SCRIPT.is_file(),'download/verify helper not implemented')
        source=SCRIPT.read_text(encoding='utf-8-sig').lower()
        for forbidden in ['add-appxpackage','start-process','invoke-expression','set-executionpolicy','disable-windowsoptionalfeature']:
            self.assertNotIn(forbidden,source)

if __name__=='__main__':unittest.main(verbosity=2)
