"""Verify the public pre-submission copy and its offline reading paths."""
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
import unittest
from xml.etree import ElementTree


ROOT = Path(__file__).resolve().parents[1]
NAME = "draft-ipvx-architecture-00"


class Links(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.links = set()
        self.ids = set()
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if "id" in values:
            self.ids.add(values["id"])
        for attr in ("href", "src", "poster"):
            if attr in values:
                self.links.add(values[attr].partition('?')[0])


class ArchitectureDraft(unittest.TestCase):
    def test_working_copy_has_unambiguous_status_and_references(self):
        rfc = ElementTree.parse(ROOT / "rfc" / (NAME+".xml")).getroot()
        self.assertEqual((rfc.get("docName"), rfc.get("category"), rfc.get("ipr")),
                         (NAME, "exp", "none"))
        self.assertIsNone(rfc.get("number"))
        refs = {ref.get("anchor") for ref in rfc.iter("reference")}
        self.assertEqual({ref.get("target") for ref in rfc.iter("xref")}, refs)
        text = " ".join((ROOT / "rfc" / (NAME+".txt")).read_text().split())
        for marker in (NAME, rfc.findtext("front/title"), "not been submitted to the IETF",
                       "Security Considerations", "Privacy Considerations", "IANA Considerations",
                       "IPX:NFT:SC", "568 plaintext octets"):
            self.assertIn(marker, text)
        self.assertTrue(all("["+anchor+"]" in text for anchor in refs))
        self.assertFalse((ROOT / "rfc" / (NAME+".md")).exists())

    def test_public_program_links_and_reading_copies(self):
        names = {f"draft-shkittin-ipvx-{topic}-00{ext}"
                 for topic in ("architecture", "bootstrap")
                 for ext in (".html", "-ru.html", "-ru.pdf")}
        for suffix in ("", ".en", ".de", ".es"):
            page = Links(ROOT / f"rfcs{suffix}.html")
            self.assertTrue({"internet-draft", "early-draft"} <= page.ids)
            self.assertEqual({f"rfc/{name}" for name in names},
                             {link for link in page.links if link.startswith("rfc/draft-shkittin-")})
        for name in names:
            path = ROOT / "rfc" / name
            if name.endswith(".pdf"):
                self.assertTrue(path.read_bytes().startswith(b"%PDF-"))
                continue
            doc = Links(path)
            self.assertIn("../rfcs.html#internet-draft", doc.links)
            self.assertIn("../assets/process.css", doc.links)
            text = path.read_text().lower()
            self.assertNotIn("<style", text)
            self.assertNotIn("mailto:", text)
            self.assertIn("<svg", text)
            vectors = "draft-shkittin-ipvx-bootstrap-00-vectors.json"
            allowed = names
            if name.startswith("draft-shkittin-ipvx-bootstrap-"):
                allowed = names | {vectors}
                self.assertIn(vectors, doc.links)
                self.assertGreaterEqual(text.count(f'href="{vectors}"'), 2)
            for link in doc.links:
                if link.startswith("draft-shkittin-"):
                    self.assertIn(link.split("#")[0], allowed)

    def test_published_bootstrap_vectors(self):
        path = ROOT / "rfc" / "draft-shkittin-ipvx-bootstrap-00-vectors.json"
        self.assertEqual(sha256(path.read_bytes()).hexdigest(),
                         "648f6b9d0dc7efe20a7ff55b373116d00b2b251b2061f9f7decb1c8e4b0fb34d")

    def test_public_paths_in_all_editions(self):
        for suffix in ("", ".en", ".de", ".es"):
            with self.subTest(edition=suffix):
                drafts = Links(ROOT / f"rfcs{suffix}.html")
                self.assertIn("internet-draft", drafts.ids)
                for ext in (".xml", ".txt"):
                    self.assertIn(f"rfc/{NAME}{ext}", drafts.links)
                architecture = Links(ROOT / f"architecture{suffix}.html")
                self.assertIn("process", architecture.ids)
                for name in ("address.png", "stack.mp4", "poster.png", "stack-ru.txt",
                             "route.mp4", "route.png", "routes.html"):
                    path = "assets/process/"+name
                    self.assertIn(path, architecture.links)
                    self.assertGreater((ROOT/path).stat().st_size, 0)
                self.assertFalse(any("chatgpt.site" in url for url in architecture.links))
