"""Confirm that both language switches, previews and downloads survive regeneration."""
from html.parser import HTMLParser
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Guides(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.inside = False

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if values.get("id") == "how-ipvx-works":
            self.inside = True
        if self.inside:
            self.tags.append((tag, values))

    def handle_endtag(self, tag):
        if tag == "section":
            self.inside = False


class GuideTest(unittest.TestCase):
    def test_links_and_files(self):
        for suffix in ("", ".en", ".de", ".es"):
            with self.subTest(page=suffix):
                page = (ROOT / f"index{suffix}.html").read_text()
                self.assertEqual(page.count('id="how-ipvx-works"'), 1)
                parser = Guides()
                parser.feed(page)
                links = [a for tag, a in parser.tags if tag == "a"]
                images = [a for tag, a in parser.tags if tag == "img"]
                self.assertEqual(len(images), 2)
                self.assertEqual([a["href"] for a in links if "lang" in a],
                                 ["index.html#how-ipvx-works", "index.en.html#how-ipvx-works"])
                edition = "en" if suffix else "ru"
                for img, slug in zip(images, ("net-003", "125-500-789")):
                    self.assertTrue(img["alt"].strip())
                    for ext in ("png", "pdf"):
                        rel = f"assets/guides/ipvx-{slug}-{edition}.{ext}"
                        version = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()[:16]
                        url = f"{rel}?v={version}"
                        matches = [a for a in links if a["href"] == url and a["hreflang"] == edition]
                        if ext == "pdf":
                            self.assertEqual(len(matches), 1)
                            self.assertIn("download", matches[0])
                        else:
                            self.assertEqual(img["src"], url)
                            self.assertEqual(len(matches), 2)
