from pathlib import Path
import hashlib
import json
import os
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'deployment'/'Verify-Package.ps1'

class PackageVerifierTests(unittest.TestCase):
    def test_manifest_detects_valid_tamper_and_escape(self):
        with tempfile.TemporaryDirectory(prefix='kit-manifest-',dir=ROOT) as tmp:
            root=Path(tmp)
            file=root/'example.txt';file.write_bytes(b'example')
            entry={'path':'example.txt','bytes':7,'sha256':hashlib.sha256(b'example').hexdigest()}
            manifest=root/'manifest.json'
            def call(row):
                manifest.write_text(json.dumps({'schema_version':'1.0','files':[row]}),encoding='utf-8')
                return subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-File',str(SCRIPT),'-Root',str(root)],capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=20)
            good=call(entry)
            self.assertEqual(good.returncode,0,good.stderr)
            self.assertEqual(json.loads(good.stdout)['verified_files'],1)
            file.write_bytes(b'Example')
            bad=call(entry)
            self.assertNotEqual(bad.returncode,0)
            escape=call(dict(entry,path='../outside.txt'))
            self.assertNotEqual(escape.returncode,0)
    def test_manifest_required(self):
        with tempfile.TemporaryDirectory(prefix='kit-empty-',dir=ROOT) as tmp:
            p=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-File',str(SCRIPT),'-Root',tmp],capture_output=True,timeout=20)
            self.assertNotEqual(p.returncode,0)

if __name__=='__main__':unittest.main(verbosity=2)
