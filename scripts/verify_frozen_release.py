"""Exercise an extracted release, without developer PATH or author profile.
Guard cases never approve, start a core, access a live controller or write registry.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import subprocess
import tempfile

p=argparse.ArgumentParser();p.add_argument('package');p.add_argument('--output',required=True);a=p.parse_args()
kit=Path(a.package).resolve(); output=Path(a.output).resolve();output.mkdir(parents=True,exist_ok=True)
base=output/'clean-user';base.mkdir(exist_ok=True)
env={k.upper():v for k,v in os.environ.items() if not k.upper().startswith(('PYTHON','CONDA','VIRTUAL_ENV','HERMES','GUARD_','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY'))}
for key in ['USERPROFILE','HOME','APPDATA','LOCALAPPDATA','TMP','TEMP','TMPDIR']:
    value=base/key;value.mkdir(exist_ok=True);env[key]=str(value)
env['PATH']=''
rows=[]
def run(label,args,expected=0,custom=None):
    proc=subprocess.run([str(x) for x in args],cwd=base,env=custom or env,capture_output=True,timeout=40)
    (output/f'{label}-stdout.txt').write_bytes(proc.stdout);(output/f'{label}-stderr.txt').write_bytes(proc.stderr)
    assert proc.returncode==expected,(label,proc.returncode,proc.stdout,proc.stderr)
    rows.append({'case':label,'exit':proc.returncode})
    return proc.stdout
exe=kit/'bin'/'guard.exe'
run('guard-help',[exe,'--help'])
run('guard-no-implicit-action',[exe],2)
for n,kind,doh in [(1,'http','https://cloudflare-dns.com/dns-query'),(2,'vless','https://dns.google/dns-query')]:
    data=base/f'数据{n}'; prefix=[exe,'--data-dir',data]
    created=json.loads(run(f'guard-init-{n}',[*prefix,'init']).decode('utf-8'))
    assert created['approved'] is False
    run(f'guard-init-repeat-{n}',[*prefix,'init'],2)
    run(f'guard-empty-validate-{n}',[*prefix,'validate'],2)
    assert not (data/'approved.json').exists()
    group=f'SyntheticGroup{n}';leaf=f'SyntheticLeaf{n}';listener=f'SyntheticInput{n}'
    source=data/'source.json-yaml';candidate=data/'candidate.yaml'
    port=18190+n; controller=19090+n
    node={'name':leaf,'type':kind,'server':f'proxy{n}.invalid','port':443}
    if kind=='http':node.update(username='SYNTHETIC',password='NOT_A_REAL_PASSWORD')
    else:node.update(uuid='00000000-0000-4000-8000-000000000001',tls=True)
    source.write_text(json.dumps({'external-controller':f'127.0.0.1:{controller}','mode':'rule','tun':{'enable':True},'proxies':[node],'rules':['MATCH,DIRECT'],'dns':{'enable':True,'nameserver':[doh]}}),encoding='utf-8')
    original_hash=hashlib.sha256(source.read_bytes()).hexdigest()
    made=json.loads(run(f'guard-prepare-{n}',[*prefix,'prepare-mihomo','--source-yaml',source,'--output-yaml',candidate,'--leaf-name',leaf,'--group-name',group,'--listener-name',listener,'--listener-port',str(port),'--doh-url',doh,'--protected-domain','example.org']).decode('utf-8'))
    assert made['sha256']==hashlib.sha256(candidate.read_bytes()).hexdigest()
    assert hashlib.sha256(source.read_bytes()).hexdigest()==original_hash
    cfg=json.loads((data/'guard.json').read_text(encoding='utf-8'))
    cfg.update(config_path=str(candidate),controller_url=f'http://127.0.0.1:{controller}',listener={'name':listener,'type':'http','listen':'127.0.0.1','port':port,'proxy':group},group=group,leaf=leaf,protected_domains=['example.org'],doh_url=doh,relay_port=18090+n,canary_host='example.org',trace_url='https://example.org/trace')
    (data/'guard.json').write_text(json.dumps(cfg,ensure_ascii=False),encoding='utf-8')
    validated=json.loads(run(f'guard-configurable-validate-{n}',[*prefix,'validate']).decode('utf-8'))
    assert validated['leaf']==leaf and validated['group']==group and validated['doh_url']==doh
    assert 'NOT_A_REAL_PASSWORD' not in json.dumps(validated)
    run(f'guard-unapproved-check-{n}',[*prefix,'check'],2)
    run(f'guard-unapproved-run-{n}',[*prefix,'run'],2)
    assert not (data/'approved.json').exists() and not (data/'runtime.json').exists()
    assert not (data/'.guard.lock').exists()
    # Missing baseline refuses before process/registry/control-plane checks.
    windows=env['SYSTEMROOT']; shell=Path(windows)/'System32/WindowsPowerShell/v1.0/powershell.exe'
    run(f'launcher-unapproved-{n}',[shell,'-NoProfile','-NonInteractive','-File',kit/'deployment/Run-Guard.ps1','-DataDir',data],2)

run('diagnose-help',[kit/'bin/diagnose.exe','--help'])
localenv=env.copy();localenv['SYSTEMROOT']=str(base/'missing-os-tools');localenv['WINDIR']=localenv['SYSTEMROOT']
report=json.loads(run('diagnose-offline',[kit/'bin/diagnose.exe','--output-dir',base/'reports','--timeout','10'],custom=localenv).decode('utf-8'))
assert report['run']['offline'] is True and len(report['checks'])==19
assert report['score']['decision']=='incomplete'
assert json.loads((base/'reports/latest.json').read_text(encoding='utf-8'))==report
run('mihomo-version',[kit/'third_party/mihomo/mihomo.exe','-v'])
shell=Path(env['SYSTEMROOT'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
plan=json.loads(run('installer-plan-only',[shell,'-NoProfile','-NonInteractive','-File',kit/'deployment/Get-ClaudeInstaller.ps1']).decode('utf-8'))
assert plan['mode']=='plan_only' and plan['installed'] is False
checks={'frozen_cases':len(rows),'cases':rows,'source_fixtures':'synthetic only; HTTP and VLESS, distinct groups/ports/DoH; no live proxy','developer_path':'empty','profile':'new empty','diagnostic_checks':len(report['checks']),'diagnostic_decision':report['score']['decision'],'clean_windows_vm':False,'live_registry_written':False,'production_core_started':False,
        'executables':{name:hashlib.sha256((kit/'bin'/name).read_bytes()).hexdigest() for name in ['guard.exe','diagnose.exe']}}
(output/'summary.json').write_text(json.dumps(checks,indent=2),encoding='utf-8')
print(json.dumps(checks,ensure_ascii=False))
