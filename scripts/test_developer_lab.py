"""Keep the downloadable lab, published measurements and replay in agreement."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

import build_developer_kit as kit
import developer_lab as page


class DeveloperLab(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((kit.LAB / 'results.json').read_bytes())

    def test_artifact_and_nested_manifest(self):
        raw, count = kit.bundle()
        self.assertEqual(raw, (kit.ROOT / 'data/downloads' / kit.NAME).read_bytes())
        self.assertEqual(hashlib.sha256(raw).hexdigest(), self.data['kit_sha256'])
        with ZipFile(io.BytesIO(raw)) as archive:
            parts = {name.removeprefix('ipvx-node-003/'): archive.read(name)
                     for name in archive.namelist()}
        self.assertEqual(len(parts), count)
        manifest = parts.pop('SHA256SUMS').decode().splitlines()
        self.assertEqual(manifest, [hashlib.sha256(parts[k]).hexdigest() + '  ' + k
                                    for k in sorted(parts)])
        self.assertEqual(kit.digest(parts['ipvx-node.pyz']), self.data['node_sha256'])
        with ZipFile(io.BytesIO(parts['ipvx-node.pyz'])) as node:
            self.assertNotIn('test_adapter.py', node.namelist())
            self.assertEqual(node.read('requirements.lock'), parts['requirements.lock'])

    def test_input_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / 'src.py').write_bytes(b'pass\n')
            for name, file in [('ok.py', 'src.py'), ('../bad.py', 'src.py'),
                               ('ok.py', '../bad.py')]:
                with self.assertRaises(ValueError):
                    kit.read_inputs({name: [file, '0' * 64]}, root)

    def test_replay_matches_both_observations(self):
        self.assertEqual(len(self.data['runs']), 2)
        for run in self.data['runs']:
            self.assertEqual(set(run), set(page.CASES) | set(page.EXTRA) | {'baseline'})
            for case, (hops, a, b, result) in page.CASES.items():
                sample = run[case]
                self.assertEqual((hops, a, b, result), tuple(
                    sample[k] for k in ('first_block', 'confirmed', 'stored', 'result')))
                if a:
                    self.assertEqual(sample['routes'][len(hops):], 'RR')
                for text in page.TEXT.values():
                    states = page.steps(text, case)
                    self.assertEqual(''.join(s['via'] for s in states[:-1]), hops)
                    self.assertEqual((states[-1]['confirmed'], states[-1]['stored']), (a, b))

    def test_language_destinations(self):
        for language in ('ru', 'en', 'de', 'es'):
            ending = page.suffix(language) + '.html'
            name = 'developers' + ending
            for source in ('index', 'experiments', 'reproduce', 'downloads'):
                self.assertIn(f'href="{name}"', (kit.ROOT / (source + ending)).read_text())
            html = (kit.ROOT / name).read_text()
            self.assertIn(page.lab_title(language), html)
            self.assertIn('rfcs' + ending + '#internet-draft', html)
            self.assertIn(kit.KIT_SHA, html)
            self.assertIn('data/downloads/' + kit.NAME, html)
            self.assertIn('experiments/developer-lab/results.json', html)
            self.assertEqual(html.count('data-case="'), len(page.CASES))
