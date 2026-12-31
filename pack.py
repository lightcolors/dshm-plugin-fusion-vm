"""Build a deterministic, dependency-free local DSHM bundle. No install step."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import xml.etree.ElementTree as ET


BASE = Path(__file__).resolve().parent
MANIFEST = json.loads((BASE / 'package.json').read_bytes())
# This allow-list intentionally excludes tests, build output and local files.
FILES = [
    'package.json', 'cordis.patch.yml', 'index.js', 'client.js', 'icon.svg', 'README.md', 'CHANGELOG.md', 'LICENSE',
    'src/bridge.js', 'src/ssh.js', 'src/terminal.js', 'src/files.py',
    'src/controller.js', 'src/automation.js', 'src/pairing.js', 'src/panel.js', 'src/profiles.js', 'src/routing.js',
    'src/requests.js', 'src/integration.js', 'src/services.js', 'src/supervisor.py',
    'locale/zh.json', 'locale/en.json',
]


def build():
    package_name = MANIFEST['name']
    assert package_name == '@lightcolors/dshm-plugin-fusion-vm'
    assert MANIFEST['exports']['./client'] == './client.js'
    assert MANIFEST['dsh']['client']['platform'] == 'web'
    assert f"id: '{package_name}'," in (BASE / 'client.js').read_text(encoding='utf-8')
    patch = BASE / MANIFEST['dsh']['bundle']['patch']
    assert any(line.strip() == f"name: '{package_name}'" for line in patch.read_text(encoding='utf-8').splitlines())
    assert not MANIFEST.get('dependencies') and not MANIFEST.get('scripts')
    icon = BASE / MANIFEST['exports']['./icon']
    assert icon.stat().st_size <= 256 * 1024 and ET.parse(icon).getroot().tag.endswith('}svg')
    for lang in ('zh', 'en'):
        meta = json.loads((BASE / 'locale' / (lang + '.json')).read_bytes())['meta']
        assert meta['title'] and '/fusionvm' in meta['description'].split()
    output = BASE / 'dist' / f"{package_name.split('/')[-1]}-{MANIFEST['version']}.tgz"
    output.parent.mkdir(exist_ok=True)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name in FILES:
            source = BASE / name
            if source.resolve() != source or not source.is_file():
                raise ValueError(name)
            data = source.read_bytes()
            entry = tarfile.TarInfo('package/' + name)
            entry.size = len(data)
            entry.mode = 0o644
            archive.addfile(entry, io.BytesIO(data))
    package = gzip.compress(buf.getvalue(), compresslevel=9, mtime=0)
    with tarfile.open(fileobj=io.BytesIO(package), mode='r:gz') as archive:
        assert archive.getnames() == ['package/' + f for f in FILES]
        for name in FILES:
            assert archive.extractfile('package/' + name).read() == (BASE / name).read_bytes()
    output.write_bytes(package)
    digest = hashlib.sha256(package).hexdigest()
    output.with_suffix('.tgz.sha256').write_bytes(f'{digest}  {output.name}\n'.encode('ascii'))
    print(output.name, len(FILES), 'files,', len(package), 'bytes, sha256:', digest)


if __name__ == '__main__':
    build()
