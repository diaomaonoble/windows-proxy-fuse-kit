"""Collect redistribution notices from the actual build interpreter."""
from pathlib import Path
import importlib.metadata as md
import json
import shutil
import sys

root = Path(__file__).resolve().parents[1]
out = root / 'third_party' / 'licenses'
out.mkdir(parents=True, exist_ok=True)
records = []
for name in ['pyinstaller', 'psutil', 'PyYAML', 'websocket-client', 'requests', 'certifi', 'urllib3', 'charset-normalizer', 'idna']:
    dist = md.distribution(name)
    paths = []
    for item in dist.files or []:
        label = str(item)
        if any(term in label.lower() for term in ('license', 'copying', 'notice')) and '.dist-info' in label:
            source = Path(dist.locate_file(item))
            if source.is_file():
                dest = out / name / source.name
                dest.parent.mkdir(exist_ok=True)
                shutil.copyfile(source, dest)
                paths.append(dest.relative_to(out).as_posix())
    records.append({'name': name, 'version': dist.version, 'notices': paths,
                    'role': 'build' if name == 'pyinstaller' else 'runtime-if-imported'})
python_license = Path(sys.executable).parent / 'LICENSE.txt'
assert python_license.is_file()
shutil.copyfile(python_license, out / 'Python-LICENSE.txt')
records.append({'name':'Python', 'version':sys.version.split()[0], 'notices':['Python-LICENSE.txt'], 'role':'embedded-runtime'})
(out / 'components.json').write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps(records, ensure_ascii=False))
