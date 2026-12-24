import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import policy

class WindowsCurlPathTests(unittest.TestCase):
    def test_uses_system_curl_not_path_lookup(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); tool=root/'System32'/'curl.exe'; tool.parent.mkdir();tool.write_bytes(b'NOT_EXECUTED')
            response=subprocess.CompletedProcess([],0,b'ok\n__GUARD_METADATA__200|127.0.0.1',b'')
            with mock.patch.dict(os.environ,{'SystemRoot':str(root),'WINDIR':str(root),'PATH':''},clear=True),mock.patch.object(policy.subprocess,'run',return_value=response) as run:
                self.assertEqual(policy._curl({'listener':{'port':12345}},'https://example.org/test'),b'ok')
            self.assertEqual(Path(run.call_args.args[0][0]),tool)
    def test_missing_system_curl_is_explicit_no_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ,{'SystemRoot':td,'WINDIR':td},clear=True),mock.patch.object(policy.subprocess,'run') as run:
                with self.assertRaisesRegex(ValueError,'windows_system_curl_unavailable'):
                    policy._curl({'listener':{'port':12345}},'https://example.org/test')
                run.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
