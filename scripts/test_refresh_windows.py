"""Check the visual scale against the same recorded probes as the offline replay."""
import itertools
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]


class RegistryChart(unittest.TestCase):
    def test_scale_and_labels(self):
        path = ROOT / "experiments/bcp02-net-001-l/preflight/windows-20261220.jsonl"
        rows = [json.loads(row) for row in path.read_bytes().splitlines()]
        probes = [p for p in rows if p["event"] == "probe"]
        periods = [[p["elapsed_ms"] for p in group]
                   for ready, group in itertools.groupby(probes, lambda p: p["ready"]) if ready]
        self.assertEqual((len(probes), sum(map(len, periods)), len(periods)), (244, 20, 4))
        edges = [t for group in periods for t in (group[0], group[-1])]
        spans = [b-a for a, b in itertools.pairwise(edges)]
        css = (ROOT / "assets/refresh.css").read_text()
        self.assertIn("--rw-spans: " + " ".join(f"{n}fr" for n in spans) + ";", css)
        self.assertEqual(re.findall(r"300000 / (\d+)\)", css), list(map(str, spans[1::2])))
        for lang in ("", ".en", ".de", ".es"):
            page = (ROOT / f"experiments{lang}.html").read_text()
            section = page.split('id="refresh-windows"', 1)[1].split('</section>', 1)[0]
            markers = re.findall(r'<time datetime="PT([\d.]+)S">([\d:]+)</time>', section)
            self.assertEqual(markers, [(f"{t/1000:.3f}", f"{t//60000:02d}:{t//1000%60:02d}")
                                        for t in edges[::2]])
            labels = re.findall(r'class="rw-gap"><span>([^<]+)</span>', section)
            self.assertEqual([x.split()[0].replace(",", ".") for x in labels],
                             [f"{dt/1000:.3f}" for dt in spans[1::2]])
