"""Offline subprocess acceptance in redirected profile; no live network or controller."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src'
OUT=ROOT/'evidence'/'isolated-smoke'
OUT.mkdir(parents=True,exist_ok=True)
BLOCK=OUT/'blocker';BLOCK.mkdir(exist_ok=True)
(BLOCK/'sitecustomize.py').write_text(
    'import socket,subprocess,types\n'
    'from pathlib import Path\n'
    f'_log=Path({str(OUT / "unexpected-io.txt")!r})\n'
    'def block(*a,**kw):\n _log.write_text("network attempted")\n raise OSError("network blocked")\n'
    'socket.socket.connect=block\n'
    'socket.socket.connect_ex=block\n'
    'socket.create_connection=block\n'
    'def fake(*a,**kw):\n return types.SimpleNamespace(returncode=0,stdout=b"[]")\n'
    'subprocess.run=fake\n', encoding='utf-8')
ENV=os.environ.copy()
ENV.update({name:str(OUT/name) for name in ('USERPROFILE','HOME','APPDATA','LOCALAPPDATA')})
ENV['SystemRoot']=str(OUT/'no-windows')
ENV['PYTHONPATH']=os.pathsep.join((str(BLOCK),str(SRC)))
result=subprocess.run([sys.executable,str(SRC/'diagnose.py'),'--output-dir',str(OUT/'reports')],
                      cwd=OUT,env=ENV,capture_output=True,text=True,timeout=20)
(OUT/'stdout.json').write_text(result.stdout,encoding='utf-8')
(OUT/'stderr.txt').write_text(result.stderr,encoding='utf-8')
assert result.returncode==0,(result.returncode,result.stderr)
report=json.loads(result.stdout)
assert report['run']['offline'] is True
assert len(report['checks'])==19
assert report['score']['decision']=='incomplete'
assert not (OUT/'unexpected-io.txt').exists()
assert json.loads((OUT/'reports'/'latest.json').read_text(encoding='utf-8'))==report
origin=subprocess.run([sys.executable,'-c','import netguard.health_network as n; print(n.__file__)'],
                     cwd=OUT,env=ENV,capture_output=True,text=True,timeout=10)
assert origin.returncode==0 and str(SRC).lower() in origin.stdout.lower(),origin.stderr
(OUT/'module-origin.txt').write_text(origin.stdout,encoding='utf-8')
print(json.dumps({'exit':result.returncode,'checks':len(report['checks']),
                  'decision':report['score']['decision'],'coverage_percent':report['score']['coverage_percent'],
                  'module_origin':origin.stdout.strip(),'report':str(OUT/'stdout.json'),
                  'network_attempts':0},ensure_ascii=False))
