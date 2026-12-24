"""Whitelist-assemble the release; never copy runtime data or commercial packages."""
from pathlib import Path
import hashlib
import json
import shutil
import zipfile

root=Path(__file__).resolve().parents[1]
out=root/'artifact'/'ClaudeEnvironmentKit'
def copy(src,dest):
    src=Path(src);dest=out/dest;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dest)
def text(dest,body):
    p=out/dest;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(body,encoding='utf-8')
for name in ['README.md','AI_DEPLOYMENT.md','THIRD_PARTY_NOTICES.md','LICENSE.txt']:copy(root/name,name)
for f in (root/'docs').iterdir():
    if f.is_file():copy(f,Path('docs')/f.name)
for f in (root/'deployment').glob('*.ps1'):
    copy(f,Path('deployment')/f.name);copy(f,Path('source/deployment')/f.name)
for f in (root/'tests').glob('test_*.py'):copy(f,Path('source/tests')/f.name)
for f in (root/'guard').glob('*.py'):copy(f,Path('source/guard')/f.name)
for f in (root/'guard'/'tests').glob('*.py'):copy(f,Path('source/guard/tests')/f.name)
text('source/guard/test-results/README.txt','Synthetic test working directory. No recipient baseline or runtime data is distributed.\n')
for f in (root/'diagnostics'/'src').rglob('*.py'):copy(f,Path('source/diagnostics/src')/f.relative_to(root/'diagnostics'/'src'))
for f in (root/'diagnostics'/'tests').glob('*.py'):copy(f,Path('source/diagnostics/tests')/f.name)
for name in ['guard','diagnostics']:
    copy(root/name/'requirements-build.txt',Path('source')/name/'requirements-build.txt')
    contract=(root/name/'CLI_CONTRACT.md').read_text(encoding='utf-8')
    prefix=f'# Package path note\n\nThe following module contract uses paths relative to `source/{name}/`; run the frozen entry from package `bin/`. Parent release verification is in `docs/VALIDATION.md`.\n\n'
    text('docs/'+('GUARD_CLI.md' if name=='guard' else 'DIAGNOSTICS_CLI.md'),prefix+contract)
copy(root/'guard'/'mihomo.template.yaml','templates/mihomo.template.yaml')
for f in (root/'release-build').iterdir():
    if f.is_file():copy(f,Path('build')/f.name)
for f in (root/'third_party'/'licenses').rglob('*'):
    if f.is_file():copy(f,Path('third_party/licenses')/f.relative_to(root/'third_party'/'licenses'))
copy(root/'third_party'/'mihomo-LICENSE.txt','third_party/mihomo/LICENSE.txt')
copy(root/'third_party'/'mihomo-v1.19.32-source.tar.gz','third_party/mihomo-source.tar.gz')
archive=root/'third_party'/'mihomo-windows-amd64-compatible-v1.19.32.zip'
with zipfile.ZipFile(archive) as z:
    exes=[n for n in z.namelist() if n.lower().endswith('.exe')]
    assert len(exes)==1
    target=out/'third_party/mihomo/mihomo.exe';target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(z.read(exes[0]))
metadata=json.loads((root/'third_party/mihomo-release.json').read_text(encoding='utf-8'))
asset=next(a for a in metadata['assets'] if a['name']==archive.name)
assert asset['digest']=='sha256:'+hashlib.sha256(archive.read_bytes()).hexdigest()
text('third_party/PROVENANCE.json',json.dumps({'mihomo':{'version':'1.19.32','release':metadata['html_url'],
    'asset_url':asset['browser_download_url'],'official_asset_digest':asset['digest'],
    'exe_sha256':hashlib.sha256(target.read_bytes()).hexdigest(),
    'source_url':'https://codeload.github.com/MetaCubeX/mihomo/tar.gz/refs/tags/v1.19.32',
    'source_sha256':hashlib.sha256((out/'third_party/mihomo-source.tar.gz').read_bytes()).hexdigest()},
    'claude':{'redistributed':False,'source_url':'https://claude.ai/api/desktop/win32/x64/msix/latest/redirect','verification':'docs/CLIENT_COMPATIBILITY.md'}},indent=2))
cmds={
 'Guard.cmd':'@echo off\nsetlocal\nif not defined LOCALAPPDATA exit /b 2\n"%~dp0bin\\guard.exe" --data-dir "%LOCALAPPDATA%\\ClaudeEnvironmentKit\\guard" %*\nexit /b %errorlevel%\n',
 'Diagnose.cmd':'@echo off\nsetlocal\n"%~dp0bin\\diagnose.exe" %*\nexit /b %errorlevel%\n',
 'Run-Guard.cmd':'@echo off\nsetlocal\n"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0deployment\\Run-Guard.ps1" %*\nexit /b %errorlevel%\n',
 'Verify-Package.cmd':'@echo off\nsetlocal\n"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0deployment\\Verify-Package.ps1" -Root "%~dp0."\nset "Result=%errorlevel%"\npause\nexit /b %Result%\n',
}
for name,body in cmds.items(): (out/name).write_bytes(body.replace('\n','\r\n').encode('ascii'))
print(json.dumps({'output':str(out),'files':sum(p.is_file() for p in out.rglob('*')),'commercial_installer_included':False}))
