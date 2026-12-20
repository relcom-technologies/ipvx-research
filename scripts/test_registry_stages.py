"""Keep the static registration diagram tied to the published fixture."""
from hashlib import sha256
import json
from pathlib import Path
import re
import unittest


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
                self.assertEqual(page.count(f'href="assets/registry-stages.css?v={css}"'), 1)
                self.assertEqual(re.findall(r'href="([^"]+)"', section), [
                    f"history{lang}.html#HX-0336", f"history{lang}.html#HX-0337",
                    f"https://github.com/relcom-technologies/ipvx-research/blob/main/{VECTORS}"])
