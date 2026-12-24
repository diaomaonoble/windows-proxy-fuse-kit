from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest

class UnicodeOutputTests(unittest.TestCase):
    def test_json_stdout_is_utf8_even_under_non_utf8_parent(self):
        entry=Path(__file__).resolve().parents[1]/'guard.py'
        with tempfile.TemporaryDirectory() as td:
            data=Path(td)/'中文数据'
            env=os.environ.copy();env['PYTHONIOENCODING']='ascii';env['PYTHONUTF8']='0'
            p=subprocess.run([sys.executable,'-B',str(entry),'--data-dir',str(data),'init'],env=env,cwd=td,capture_output=True)
            self.assertEqual(p.returncode,0,p.stderr)
            result=json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(result['config'],str(data/'guard.json'))
            self.assertIs(result['approved'],False)

if __name__=='__main__':unittest.main(verbosity=2)
