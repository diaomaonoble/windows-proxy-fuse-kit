"""Accept only the exact finished ZIP; extract once and run real entry points."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys
import zipfile

root=Path(__file__).resolve().parents[1]
meta=json.loads((root/'evidence/release-build.json').read_text(encoding='utf-8'))
archive=Path(meta['zip']);assert hashlib.sha256(archive.read_bytes()).hexdigest()==meta['sha256']
out=root/'evidence'/'final fresh extraction';assert not out.exists();out.mkdir()
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None
    for n in z.namelist():
        assert n.startswith('ClaudeEnvironmentKit/') and '..' not in Path(n).parts and '\\' not in n
    z.extractall(out)
kit=out/'ClaudeEnvironmentKit';runs=root/'evidence'/'final-zip-verification';runs.mkdir(exist_ok=True)
ps=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
def call(label,args,expected=0,env=None,stdin=None):
    p=subprocess.run([str(v) for v in args],cwd=out,env=env,capture_output=True,input=stdin,timeout=160)
    (runs/(label+'.stdout.txt')).write_bytes(p.stdout);(runs/(label+'.stderr.txt')).write_bytes(p.stderr)
    assert p.returncode==expected,(label,p.returncode,p.stdout[-1500:],p.stderr[-1500:])
    return p.stdout+p.stderr
verified=json.loads(call('manifest',[ps,'-NoProfile','-NonInteractive','-File',kit/'deployment/Verify-Package.ps1','-Root',kit]).decode('utf-8'))
assert verified['ok'] is True and verified['verified_files']==meta['entries']-1
# All archived files exactly match the staged whitelist, not just a plausible subset.
manifest=json.loads((kit/'manifest.json').read_text(encoding='utf-8'))
assert {x.relative_to(kit).as_posix() for x in kit.rglob('*') if x.is_file()}=={e['path'] for e in manifest['files']}|{'manifest.json'}
call('frozen',[sys.executable,'-B',kit/'build/verify_frozen_release.py',kit,'--output',runs/'frozen'])
raw=call('all-source-tests',[sys.executable,'-B',kit/'build/run_tests.py'])
import re
counts=[int(x) for x in re.findall(rb'Ran (\d+) tests in',raw)]
assert counts==[162,61,7],counts
# Actual CMD wrappers with no developer PATH, only a fresh user data directory.
env={k.upper():v for k,v in os.environ.items() if not k.upper().startswith(('PYTHON','HERMES','CONDA','VIRTUAL_ENV','GUARD_'))}
env['PATH']='';env['LOCALAPPDATA']=str(runs/'wrapper-user')
cmd=Path(env['SYSTEMROOT'])/'System32/cmd.exe'
call('wrapper-guard-help',[cmd,'/d','/c',kit/'Guard.cmd','--help'],env=env)
call('wrapper-diagnose-help',[cmd,'/d','/c',kit/'Diagnose.cmd','--help'],env=env)
call('wrapper-run-no-config',[cmd,'/d','/c',kit/'Run-Guard.cmd'],expected=1,env=env)
call('manifest-after-tests',[ps,'-NoProfile','-NonInteractive','-File',kit/'deployment/Verify-Package.ps1','-Root',kit])
frozen=json.loads((runs/'frozen/summary.json').read_text(encoding='utf-8'))
assert hashlib.sha256(archive.read_bytes()).hexdigest()==meta['sha256']
result={'zip':str(archive),'sha256':meta['sha256'],'zip_bytes':archive.stat().st_size,'zip_mib':round(archive.stat().st_size/1024/1024,2),'entries':meta['entries'],'manifest_verified_files':verified['verified_files'],'source_test_counts':counts,'source_tests_total':sum(counts),'frozen_cases':frozen['frozen_cases'],'cmd_wrapper_cases':3,'clean_windows_vm':False,'actual_recipient_live_network_validated':False,'zip_unchanged_after_tests':True,'result':'PASS_PACKAGE_ONLY'}
(root/'evidence/final-acceptance.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
print(json.dumps(result,ensure_ascii=False))
