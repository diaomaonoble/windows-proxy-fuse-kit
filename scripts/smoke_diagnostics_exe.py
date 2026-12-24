"""Actual frozen diagnostic smoke without developer PATH/profile or OS tools."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess

root=Path(__file__).resolve().parents[1]
case=root/'evidence'/'frozen-diagnostics-clean'
case.mkdir(parents=True,exist_ok=True)
exe=case/'diagnose.exe'
shutil.copyfile(root/'artifact'/'ClaudeEnvironmentKit'/'bin'/'diagnose.exe',exe)
env={k:v for k,v in os.environ.items() if not k.upper().startswith(('PYTHON','VIRTUAL_ENV','CONDA','HERMES','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY'))}
for name in ('USERPROFILE','HOME','APPDATA','LOCALAPPDATA','TEMP','TMP','TMPDIR'):
    folder=case/name;folder.mkdir(exist_ok=True);env[name]=str(folder)
env['PATH']=''
env['SystemRoot']=str(case/'missing-os-tools')
env['WINDIR']=env['SystemRoot']
rows=[]
for arguments in (['--help'],['--output-dir',str(case/'reports'),'--timeout','10']):
    process=subprocess.run([str(exe),*arguments],cwd=case,env=env,capture_output=True,timeout=35)
    label='help' if arguments[0]=='--help' else 'offline'
    (case/f'{label}-stdout.txt').write_bytes(process.stdout)
    (case/f'{label}-stderr.txt').write_bytes(process.stderr)
    assert process.returncode==0,(label,process.returncode,process.stderr)
    row={'case':label,'exit':process.returncode,'exe_sha256':hashlib.sha256(exe.read_bytes()).hexdigest()}
    if label=='offline':
        report=json.loads(process.stdout.decode('utf-8'))
        assert report['run']['offline'] is True
        assert len(report['checks'])==19
        assert report['score']['decision']=='incomplete'
        assert json.loads((case/'reports'/'latest.json').read_text(encoding='utf-8'))==report
        row.update(checks=len(report['checks']),decision=report['score']['decision'],coverage=report['score']['coverage_percent'])
    rows.append(row)
(root/'evidence'/'frozen-diagnostics-smoke.json').write_text(json.dumps(rows,indent=2),encoding='utf-8')
print(json.dumps({'rows':rows,'developer_path':'empty','profile':'new_empty','windows_tools':'unavailable','scope':'real frozen EXE; not a clean Windows VM, not live network validation'}))
