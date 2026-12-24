"""Final whitelist audit, evidence sanitization, manifest and ZIP creation."""
from pathlib import Path
import argparse
import hashlib
import json
import marshal
import os
import py_compile
import re
import shutil
import tarfile
import types
import zipfile
from PyInstaller.archive.readers import CArchiveReader

root=Path(__file__).resolve().parents[1]
kit=root/'artifact'/'ClaudeEnvironmentKit'
evidence=kit/'evidence';evidence.mkdir(exist_ok=True)
def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value,indent=2,ensure_ascii=False),encoding='utf-8')
def clean(text):
    prefixes=[str(root),str(root).replace('\\','/'),str(Path(os.environ.get('TMPDIR',root/'tmp'))),str(Path.home())]
    for item in sorted(set(prefixes),key=len,reverse=True):
        for pattern in (item.replace('\\','\\\\'),item):text=text.replace(pattern,'<LOCAL_BUILD_OR_TEMP>')
    return text
# Preserve actual test outcomes, changing only author-local path prefixes.
records={}
for src,dest in [('parent-guard-final-tests.txt','guard-tests.txt'),('parent-diagnostics-tests.txt','diagnostics-tests.txt'),('deployment-helpers-final.txt','deployment-tests.txt')]:
    body=(root/'evidence'/src).read_text(encoding='utf-8');counts=re.findall(r'Ran (\d+) tests? in',body)
    assert len(counts)==1 and re.search(r'^OK\s*$',body,re.M)
    records[dest]=int(counts[0]);(evidence/dest).write_text(clean(body),encoding='utf-8')
for name in ['curl-path-red.txt','curl-path-green.txt','bundled-api-red.txt','encoding-red.txt','encoding-green.txt','launcher-red.txt']:
    (evidence/name).write_text(clean((root/'evidence'/name).read_text(encoding='utf-8')),encoding='utf-8')
shutil.copyfile(root/'evidence/frozen-inventory.json',evidence/'frozen-inventory.json')
shutil.copyfile(root/'evidence/staged-frozen-check-v2/summary.json',evidence/'frozen-acceptance.json')
shutil.copyfile(root/'scripts/verify_frozen_release.py',kit/'build/verify_frozen_release.py')
notes=kit/'source/guard/repair-evidence';notes.mkdir(parents=True,exist_ok=True)
shutil.copyfile(root/'guard/repair-evidence/sources.md',notes/'sources.md')
# Code-only review hashes provide independently checked scope without private paths.
m=json.loads((root/'guard/repair-evidence/diff-manifest.json').read_text(encoding='utf-8'))
for item in m['files']:
    assert hashlib.sha256((root/item['file']).read_bytes()).hexdigest()==item['after_sha256']
old=(root/'guard/repair-evidence/before/windows_target.py').read_bytes().split(b'def _winreg():',1)[1]
new=(root/'guard/windows_target.py').read_bytes().split(b'def _winreg():',1)[1]
assert old==new and hashlib.sha256(new).hexdigest()==m['transaction_tail_sha256']
save(evidence/'windows-review-scope.json',{'original_scope_manifest':m,'parent_verified_scope':True,'parent_full_guard_test_count':records['guard-tests.txt'],'not_live_hcs_validation':True})
# One-file archives: required modules, x64 PE, and no author code filenames.
private_filenames=[]
markers=[m.strip() for m in os.environ.get('PRIVATE_AUDIT_MARKERS', '').split(',') if m.strip()]
def check_code(code):
    if isinstance(code,types.CodeType):
        if any(x in code.co_filename for x in markers):private_filenames.append(code.co_filename)
        for v in code.co_consts:check_code(v)
for name in ['guard','diagnose']:
    data=(kit/'bin'/f'{name}.exe').read_bytes();pe=int.from_bytes(data[60:64],'little');assert data[pe:pe+4]==b'PE\0\0' and int.from_bytes(data[pe+4:pe+6],'little')==0x8664
    archive=CArchiveReader(str(kit/'bin'/f'{name}.exe'));pyz=archive.open_embedded_archive('PYZ.pyz')
    required=['psutil','psutil._pswindows']+(['policy','relay','windows_target','prepare','yaml'] if name=='guard' else ['websocket','websocket._core','websocket._exceptions','netguard.health_network','netguard.health_local','netguard.health_score'])
    assert all(x in pyz.toc for x in required)
    for module,value in pyz.toc.items():
        if value[0]!=3:check_code(pyz.extract(module))
    for member,value in archive.toc.items():
        if value[-1]=='s':check_code(marshal.loads(archive.extract(member)))
assert not private_filenames
# Remove only generated caches in this dedicated distribution staging root.
for folder in sorted(kit.rglob('__pycache__'),key=lambda x:len(x.parts),reverse=True):
    assert not folder.is_symlink();shutil.rmtree(folder)
compiled=0
for f in kit.rglob('*.py'):
    cfile=root/'evidence'/'syntax'/f.relative_to(kit).with_suffix('.pyc');cfile.parent.mkdir(parents=True,exist_ok=True)
    py_compile.compile(str(f),cfile=str(cfile),doraise=True);compiled+=1
hits=[];nested=0
redflags=[re.compile(r'wxid_[A-Za-z0-9]{8,}'),re.compile(r'\d{10,}@chatroom'),re.compile(r'sk-[A-Za-z0-9]{24,}')]
def inspect_bytes(label,data):
    for token in markers:
        for enc in ['utf-8','utf-16le']:
            if token.encode(enc) in data:hits.append({'path':label,'marker':token})
    if not label.startswith('third_party/') and Path(label).suffix in ['.py','.json','.md','.txt','.ps1','.cmd','.yaml']:
        value=data.decode('utf-8',errors='replace')
        for pattern in redflags:
            if pattern.search(value):hits.append({'path':label,'pattern':pattern.pattern})
for f in kit.rglob('*'):
    if not f.is_file():continue
    rel=f.relative_to(kit).as_posix()
    assert f.suffix.lower() not in ['.msix','.asar','.pyc','.db','.sqlite']
    assert f.name not in ['approved.json','guard.json','runtime.json','controller-secret.txt']
    if f.name in ['manifest.json']:continue
    inspect_bytes(rel,f.read_bytes())
    if f.name.endswith('.tar.gz'):
        with tarfile.open(f) as archive:
            for member in archive.getmembers():
                if member.isfile():inspect_bytes(rel+'!'+member.name,archive.extractfile(member).read());nested+=1
assert not hits,hits
required=['README.md','AI_DEPLOYMENT.md','docs/VALIDATION.md','docs/CLIENT_COMPATIBILITY.md','docs/ARCHITECTURE.md','docs/GUARD_CLI.md','docs/DIAGNOSTICS_CLI.md','docs/给对方AI的第一句话.txt','bin/guard.exe','bin/diagnose.exe','third_party/mihomo/mihomo.exe','third_party/mihomo-source.tar.gz','deployment/Get-ClaudeInstaller.ps1','deployment/Verify-Package.ps1','deployment/Run-Guard.ps1','templates/mihomo.template.yaml','build/run_tests.py','build/rebuild.py','build/verify_frozen_release.py','build/requirements-build.txt','evidence/frozen-inventory.json']
assert all((kit/x).is_file() for x in required)
audit={'test_counts':records,'total_tests':sum(records.values()),'frozen_cases':json.loads((evidence/'frozen-acceptance.json').read_text())['frozen_cases'],'python_files_compiled':compiled,'nested_upstream_files_scanned':nested,'private_marker_hits':hits,'private_code_filename_hits':private_filenames,'required_files_checked':len(required),'commercial_installers_included':False,'author_runtime_data_included':False,'third_party_copyright_and_synthetic_test_credentials_retained':True}
save(evidence/'package-audit.json',audit)
files=[]
for f in sorted(kit.rglob('*')):
    if f.is_file() and f.name!='manifest.json':files.append({'path':f.relative_to(kit).as_posix(),'bytes':f.stat().st_size,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()})
save(kit/'manifest.json',{'schema_version':'1.0','package':'ClaudeEnvironmentKit','version':'1.0','files':files})
output=Path.home()/'Desktop'/'AI信息实践'/'Claude环境保险丝-通用独立包-v1.0.zip'
output.parent.mkdir(parents=True,exist_ok=True)
assert not output.exists(),'Never overwrite a delivered release implicitly.'
with zipfile.ZipFile(output,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
    for f in sorted(kit.rglob('*')):
        if f.is_file():z.write(f,Path('ClaudeEnvironmentKit')/f.relative_to(kit))
with zipfile.ZipFile(output) as z:
    assert z.testzip() is None
    assert len(z.namelist())==len(files)+1
result={'zip':str(output),'bytes':output.stat().st_size,'sha256':hashlib.sha256(output.read_bytes()).hexdigest(),'entries':len(files)+1,'audit':audit}
save(root/'evidence/release-build.json',result)
print(json.dumps(result,ensure_ascii=False))
