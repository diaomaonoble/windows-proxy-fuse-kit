"""Compile a requested standalone CLI with bundled Python dependencies."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import subprocess
import sys

p=argparse.ArgumentParser()
p.add_argument('component',choices=['diagnostics','guard'])
a=p.parse_args()
root=Path(__file__).resolve().parents[1]
stage=root/'artifact'/'ClaudeEnvironmentKit'
source=root/'diagnostics'/'src' if a.component=='diagnostics' else root/'guard'
entry=source/('diagnose.py' if a.component=='diagnostics' else 'guard.py')
name='diagnose' if a.component=='diagnostics' else 'guard'
work=root/'build'/name
work.mkdir(parents=True,exist_ok=True)
(stage/'bin').mkdir(parents=True,exist_ok=True)
(root/'build-temp').mkdir(exist_ok=True)
cmd=[sys.executable,'-m','PyInstaller','--noconfirm','--clean','--onefile','--console',
     '--name',name,'--distpath',str(stage/'bin'),'--workpath',str(work),
     '--specpath',str(root/'build'),'--paths',str(source),
     '--hidden-import','psutil','--hidden-import','psutil._pswindows']
for module in (['websocket','websocket._core','websocket._exceptions'] if a.component=='diagnostics' else ['yaml','_yaml']):
    cmd+=['--hidden-import',module]
cmd+=[str(entry)]
env=os.environ.copy()
for key in ('TMP','TEMP','TMPDIR'):
    env[key]=str(root/'build-temp')
result=subprocess.run(cmd,cwd=source,env=env,capture_output=True,timeout=300)
(root/'evidence'/f'build-{name}.txt').write_bytes(result.stdout+result.stderr)
exe=stage/'bin'/f'{name}.exe'
record={'component':a.component,'exit':result.returncode,'exe':str(exe),'bytes':exe.stat().st_size if exe.exists() else None,
        'sha256':hashlib.sha256(exe.read_bytes()).hexdigest() if result.returncode==0 and exe.exists() else None}
(root/'evidence'/f'build-{name}.json').write_text(json.dumps(record,indent=2),encoding='utf-8')
print(json.dumps(record))
raise SystemExit(result.returncode)
