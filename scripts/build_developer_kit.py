"""Reproduce the audited source-only lab from explicit, pinned repository paths."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / 'experiments/developer-lab'
NAME = 'ipvx-node-003-lab.zip'
NODE_SHA = '33410aea8931bf9835e3ab3e75aef36d677653d09ba14bb6ca6921668fd4ca6d'
KIT_SHA = 'fa72279e92578b47dce2b47a73a95cd2aed98e61118d717e31f68effec19e5e6'


def digest(data):
    return sha256(data).hexdigest()


def read_inputs(paths, root=ROOT):
    files = {}
    for member, (source, expected) in paths.items():
        path = root / source
        if (not member or member.startswith('/') or '\\' in member
                or any(part in ('', '.', '..') for part in member.split('/'))
                or path.resolve() != path or not path.is_relative_to(root)
                or not path.is_file() or path.suffix not in {'.py', '.lock', '.json', '.md'}):
            raise ValueError(f'Unsafe input {member}')
        raw = path.read_bytes()
        if digest(raw) != expected:
            raise ValueError(f'Review and retest changed input {source}')
        if member.endswith('.py'):
            compile(raw, member, 'exec')
        files[member] = raw
    return files


def pack(entries, prefix=''):
    out = BytesIO()
    with ZipFile(out, 'w') as archive:
        for name, raw in sorted(entries.items()):
            info = ZipInfo(prefix + name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, raw)
    return out.getvalue()


def bundle():
    sources = json.loads((LAB / 'sources.json').read_text())
    node = pack(read_inputs(sources['node']))
    if digest(node) != NODE_SHA:
        raise ValueError('Unverified node archive')
    files = read_inputs(sources['kit'])
    files['ipvx-node.pyz'] = node
    files['SHA256SUMS'] = ''.join(
        f'{digest(raw)}  {name}\n' for name, raw in sorted(files.items())).encode()
    kit = pack(files, 'ipvx-node-003/')
    if digest(kit) != KIT_SHA:
        raise ValueError('Unverified lab archive')
    return kit, len(files)


def build(dest):
    kit, count = bundle()
    path = dest / NAME
    if path.is_symlink():
        raise ValueError('Lab download must be a regular file')
    path.write_bytes(kit)
    return dict(name=NAME, label='Лаборатория разработчика IPvX · 0.1',
                scope='Локальный опыт с четырьмя процессами. Исходный код и 11 сценариев для Python 3.13.',
                bytes=len(kit), sha256=KIT_SHA, files=count)


if __name__ == '__main__':
    print(build(ROOT / 'data/downloads'))
