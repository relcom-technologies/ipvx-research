"""Keep the static registration diagram tied to the published fixture."""
from hashlib import sha256
import json
from pathlib import Path
import re
import unittest
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
VECTORS = "experiments/bcp02-net-001-l/selection-vectors.json"


class RegistryStages(unittest.TestCase):
    def test_nodes_stages_and_evidence_in_all_languages(self):
        public = json.loads((ROOT / VECTORS).read_bytes())
        css = sha256((ROOT / "assets/registry-stages.css").read_bytes()).hexdigest()[:16]
        labels = [f"{role} · {public['nodes'][role]}" for role in ("A", "R", "B")]
        labels += [row["stage"] for row in public["stages"]]
        for lang in ("", ".en", ".de", ".es"):
            with self.subTest(lang=lang):
                page = (ROOT / f"experiments{lang}.html").read_text()
                self.assertEqual(page.count('id="registry-stages"'), 1)
                section = page.split('id="registry-stages"', 1)[1].split('</section>', 1)[0]
                self.assertEqual(re.findall(r"<code>([^<]+)</code>", section), labels)
                clock = section.split('<div class="rs-clock">', 1)[1].split('<p class="rs-note">', 1)[0]
                self.assertEqual(clock.count("<strong>"), 3)
                self.assertEqual(re.sub(r"[^0-9]", "", clock), "2000020001")
                note = section.split('<p class="rs-note">', 1)[1].split('</p>', 1)[0]
                self.assertIn("N07b", note)
                self.assertIn("DATA", section)
                self.assertIn("HELLO", section)
                self.assertEqual(page.count(f'href="assets/registry-stages.css?v={css}"'), 1)
                self.assertEqual(re.findall(r'href="([^"]+)"', section), [
                    f"history{lang}.html#HX-0365", f"history{lang}.html#HX-0364", f"history{lang}.html#HX-0363", f"history{lang}.html#HX-0362", f"history{lang}.html#HX-0361", f"history{lang}.html#HX-0356", f"history{lang}.html#HX-0336", f"history{lang}.html#HX-0337",
                    f"https://github.com/relcom-technologies/ipvx-research/blob/main/{VECTORS}"])

    def test_reader_exercise_has_the_same_inputs_in_every_language(self):
        names = ("publication-exercise.md", "publication-input.txt.gz",
                 "publication-expected.txt", "publication-result.json")
        paths = ["data/reader-exercise/" + name for name in names]
        index = json.loads((ROOT / paths[3]).read_bytes())
        self.assertEqual(index["rows"], 562)
        self.assertTrue(all((ROOT / path).is_file() for path in paths))
        bundles = ["data/reader-exercise/implementer-v1.zip", "data/reader-exercise/reviewer-v1.zip"]
        report = (ROOT / "experiments/bcp02-net-001-l/publication-results.md").read_text()
        for bundle, members in zip(bundles, (paths[:2], paths[2:]), strict=True):
            self.assertIn(sha256((ROOT / bundle).read_bytes()).hexdigest(), report)
            with ZipFile(ROOT / bundle) as archive:
                self.assertEqual(archive.comment, b"aaad5da33e54040c5f93b29473159d1e3e129ab9")
                files = [entry for entry in archive.infolist() if not entry.is_dir()]
                self.assertCountEqual([entry.filename for entry in files], members)
                for entry in files:
                    self.assertEqual(archive.read(entry), (ROOT / entry.filename).read_bytes())
        links = [bundles[0], *paths[:2], bundles[1], *paths[2:]]
        for lang in ("", ".en", ".de", ".es"):
            with self.subTest(lang=lang):
                page = (ROOT / f"experiments{lang}.html").read_text()
                self.assertEqual(page.count('id="reader-exercise"'), 1)
                section = page.split('id="reader-exercise"', 1)[1].split('</section>', 1)[0]
                self.assertEqual(re.findall(r'href="([^"]+)"', section), links)
                self.assertIn(str(index["rows"]), section)

    def test_inclusion_diagram_in_all_languages(self):
        css = sha256((ROOT / "assets/inclusion-path.css").read_bytes()).hexdigest()[:16]
        for lang in ("", ".en", ".de", ".es"):
            with self.subTest(lang=lang):
                page = (ROOT / f"experiments{lang}.html").read_text()
                self.assertEqual(page.count('id="inclusion-path"'), 1)
                self.assertEqual(page.count(f'href="assets/inclusion-path.css?v={css}"'), 1)
                section = page.split('id="inclusion-path"', 1)[1].split('</section>', 1)[0]
                self.assertIn(f'href="history{lang}.html#HX-0338"', section)
                self.assertIn(f'href="history{lang}.html#HX-0339"', section)
                self.assertEqual(re.findall(r'class="ip-row (ip-\w+)"', section), ["ip-ok", "ip-stop"])
                self.assertEqual(re.findall(r"<code>(\d+)</code>", section),
                                 [str(n) for n in range(130, 121, -1)]*2)
                self.assertIn("<figcaption>", section)
                self.assertNotIn("<script", section)
