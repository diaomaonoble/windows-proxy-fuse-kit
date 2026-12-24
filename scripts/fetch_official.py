"""Fetch pinned official dependency artifacts; never start a proxy core."""
from pathlib import Path
import concurrent.futures
import hashlib
import json
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'third_party'
OUT.mkdir(parents=True, exist_ok=True)
release = json.loads((OUT / 'mihomo-release.json').read_text(encoding='utf-8'))
asset = next(a for a in release['assets'] if a['name'] == 'mihomo-windows-amd64-compatible-v1.19.32.zip')
items = [
    ('mihomo-windows-amd64-compatible-v1.19.32.zip', asset['browser_download_url']),
    ('mihomo-v1.19.32-source.tar.gz', 'https://codeload.github.com/MetaCubeX/mihomo/tar.gz/refs/tags/v1.19.32'),
    ('mihomo-LICENSE.txt', 'https://raw.githubusercontent.com/MetaCubeX/mihomo/v1.19.32/LICENSE'),
    ('claude-download.html', 'https://claude.com/download'),
]
def fetch(item):
    name, url = item
    dest = OUT / name
    p = subprocess.run(['curl.exe', '--disable', '--fail', '--silent', '--show-error', '--location',
                        '--proto', '=https', '--proto-redir', '=https', '--connect-timeout', '20',
                        '--max-time', '210', '--output', str(dest), '--write-out', '%{url_effective}', url],
                       capture_output=True, timeout=220)
    result = {'file': name, 'source_url': url, 'exit_code': p.returncode,
              'effective_url': p.stdout.decode(errors='replace').strip(),
              'error': p.stderr.decode(errors='replace')[:1000]}
    if p.returncode == 0:
        result.update(bytes=dest.stat().st_size, sha256=hashlib.sha256(dest.read_bytes()).hexdigest())
    return result
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    rows = list(pool.map(fetch, items))
(OUT / 'download-results.json').write_text(json.dumps(rows, indent=2), encoding='utf-8')
for row in rows:
    print(json.dumps(row))
archive = OUT / asset['name']
if rows[0]['exit_code'] == 0:
    expected = asset['digest'].removeprefix('sha256:')
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == expected
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        names = z.namelist()
        exe_names = [n for n in names if n.lower().endswith('.exe')]
        assert len(exe_names) == 1, names
        target = OUT / 'mihomo' / 'mihomo.exe'
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(z.read(exe_names[0]))
    version = subprocess.run([str(target), '-v'], capture_output=True, timeout=10)
    record = {'archive_sha256_verified': True, 'archive_members': names,
              'exe_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
              'version_exit': version.returncode,
              'version_stdout': version.stdout.decode(errors='replace'),
              'version_stderr': version.stderr.decode(errors='replace')}
    (OUT / 'mihomo-verification.json').write_text(json.dumps(record, indent=2), encoding='utf-8')
    print(json.dumps(record))
if any(row['exit_code'] for row in rows):
    raise SystemExit(1)
