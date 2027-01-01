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
        topics = ("architecture", "bootstrap", "identity-registry", "packet-format",
                  "neighbor-discovery", "routing", "transit-authorization", "name-resolution",
                  "transport", "ethernet", "security", "interoperability")
        revisions = ("05", "03", "03", "01", "02", "03", "02", "01", "03", "01", "00", "03")
        formats = (".html", ".pdf", "-ru.html", "-ru.pdf")
        names = {f"draft-shkittin-ipvx-{topic}-{rev}{ext}"
                 for topic, rev in zip(topics, revisions) for ext in formats}
        archived = {f"draft-shkittin-ipvx-{topic}-{prev:02d}{ext}"
                    for topic, rev in zip(topics, revisions)
                    for prev in range(int(rev)) for ext in formats}
        vectors = "draft-shkittin-ipvx-bootstrap-00-vectors.json"
        sections = {f"rfc/draft-shkittin-ipvx-{slug}{ext}#{anchor}"
                    for slug, anchor in (("architecture-05", "kt-results"),
                                         ("interoperability-03", "kt-results"),
                                         ("interoperability-03", "node-004-auto4"))
                    for ext in (".html", "-ru.html")}
        runs = ("https://github.com/relcom-technologies/ipvx-research/blob/"
                "1036036812c7f713de29a7185c8353429cd23067/docs/net-002-kt.md")
        for suffix in ("", ".en", ".de", ".es"):
            page = Links(ROOT / f"rfcs{suffix}.html")
            self.assertTrue({"internet-draft", "early-draft", "usb-rfc", "net-002-rfc"} <= page.ids)
            self.assertIn(runs, page.links)
            self.assertEqual({f"rfc/{name}" for name in names | {vectors}} | sections,
                             {link for link in page.links if link.startswith("rfc/draft-shkittin-")})
        for name in names | archived:
            path = ROOT / "rfc" / name
            if name.endswith(".pdf"):
                self.assertTrue(path.read_bytes().startswith(b"%PDF-"))
                continue
            doc = Links(path)
            self.assertTrue({"../rfcs.html#internet-draft", "../rfcs.en.html#internet-draft"} & doc.links)
            slug = path.stem.removeprefix("draft-shkittin-ipvx-").removesuffix("-ru")
            topic, _, edition = slug.rpartition("-")
            revision = int(edition)
            stylesheet = "draft-series.css"
            if revision < 2 and topic in ("architecture", "bootstrap"):
                stylesheet = "process.css"
            elif revision < 2 and topic == "identity-registry":
                stylesheet = "draft-identity.css"
            elif name in names or revision >= 2:
                self.assertIn("../assets/draft-reading.css", doc.links)
            self.assertIn("../assets/" + stylesheet, doc.links)
            self.assertIn(name.removesuffix(".html") + ".pdf", doc.links)
            text = path.read_text().lower()
            self.assertNotIn("<style", text)
            self.assertNotIn("mailto:", text)
            self.assertNotRegex(text, r"(?i)\b(?:codex|openai|ai|ии)\b|artificial intelligence|искусственн\w* интеллект")
            self.assertNotRegex(text, r"document preparation|подготовка документа|#preparation\b|#appendix-a\b")
            self.assertIn("<svg", text)
            allowed = names | archived | {vectors}
            if name.startswith("draft-shkittin-ipvx-bootstrap-"):
                self.assertIn(vectors, doc.links)
                self.assertGreaterEqual(text.count(f'href="{vectors}"'), 2)
            for link in doc.links:
                if link.startswith("draft-shkittin-"):
                    self.assertIn(link.split("#")[0], allowed)

    def test_datatracker_status(self):
        base = "https://datatracker.ietf.org/doc/html/"
        revisions = {
            "architecture": "05", "bootstrap": "03", "identity-registry": "03",
            "packet-format": "01", "neighbor-discovery": "02", "routing": "03",
            "transit-authorization": "02", "name-resolution": "01", "transport": "03",
            "ethernet": "01", "security": "00", "interoperability": "03",
        }
        slugs = {f"draft-shkittin-ipvx-{topic}-{rev}" for topic, rev in revisions.items()}
        for edition in ("", ".en", ".de", ".es"):
            page = Links(ROOT / f"rfcs{edition}.html")
            self.assertEqual({link for link in page.links if link.startswith(base)},
                             {base + slug for slug in slugs})
        for topic, rev in revisions.items():
            slug = f"draft-shkittin-ipvx-{topic}-{rev}"
            for suffix in (".html", "-ru.html"):
                path = ROOT / "rfc" / (slug + suffix)
                doc = Links(path)
                self.assertIn(base + slug, doc.links)
                if rev != "00":
                    old = f"draft-shkittin-ipvx-{topic}-{int(rev)-1:02d}{suffix}"
                    self.assertIn(old, doc.links)
                text = path.read_text()
                self.assertEqual(text.count("<svg "), 7 if topic in ("architecture", "bootstrap", "identity-registry") else 4 if topic == "interoperability" else 3)
                if topic in ("architecture", "interoperability"):
                    peer = "interoperability-03" if topic == "architecture" else "architecture-05"
                    self.assertIn("draft-shkittin-ipvx-" + peer + suffix, doc.links)
                    for marker in ("HX-0404", "HX-0405", "HELLO"):
                        self.assertIn(marker, text)
                    self.assertNotIn(" style=", text)
                if topic == "interoperability":
                    self.assertIn("node-004-auto4", doc.ids)
                if topic in ("architecture", "routing", "transport", "interoperability"):
                    self.assertIn('id="net-002"', text)
                    tables = 3 if topic in ("architecture", "transport") else 2
                    self.assertEqual(text.count("<table"), tables)
                if topic in ("architecture", "identity-registry", "neighbor-discovery", "routing",
                             "transit-authorization", "transport", "interoperability"):
                    self.assertIn("kt-results", doc.ids)
                    self.assertIn('name="DC.date" content="2027-01-01"', text)
                    self.assertNotRegex(text, r"(?i)working copy|for review|на согласование|рабочая редакция|mailto:|[\w.+-]+@[\w.-]+\.[a-z]+")
                self.assertIn(f'name="DC.identifier" content="{slug}"', text)
                self.assertNotRegex(text, r"not been submitted|ещё не подан")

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
