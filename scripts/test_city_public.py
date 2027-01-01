"""Check the public CITY-001 main run, not the separate window exercise."""
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
DATA = "data/city-001.json"
RUN = json.loads((ROOT / DATA).read_bytes())
# Model disclaimer, operator, directory limit and timing of withdrawal.
LANGUAGES = {
    "ru": ("цель", "один оператор", "не проверяли", "между операциями"),
    "en": ("goal", "one operator", "outside this trial", "between operations"),
    "de": ("Ziel", "ein Betreiber", "nicht geprüft", "zwischen den Vorgängen"),
    "es": ("objetivo", "un solo operador", "no incluía", "entre operaciones"),
}


class Page(HTMLParser):
    """Inspect generated elements, excluding strings in comments or scripts."""

    def __init__(self, path):
        super().__init__()
        self.tags, self.anchors = [], []
        self.feed(path.read_text(encoding="utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append((tag, attrs))
        if tag == "a" and "hidden" not in attrs and attrs.get("aria-disabled") != "true":
            self.anchors.append(attrs.get("href", ""))


class CityPublic(unittest.TestCase):
    def test_scope_and_registry(self):
        self.assertEqual(set(RUN), {"profile", "history", "date_utc", "scope", "network",
                                    "registry", "operations", "routing", "delivery",
                                    "virtual_switch_ingress_frames", "limits"})
        self.assertEqual((RUN["profile"], RUN["history"], RUN["date_utc"]),
                         ("CITY-001", "HX-0799", "2027-01-01"))
        self.assertIn("Main scenario only", RUN["scope"])
        self.assertIn("window run is excluded", RUN["scope"])
        net, reg = RUN["network"], RUN["registry"]
        self.assertEqual((net["operators"], net["physical_macs"], net["linux_vms"]), (1, 1, 24))
        self.assertEqual((net["virtual_switches"], net["virtual_ports"]), (3, 50))
        self.assertEqual(net["routers"], ["R3", "R4"])
        self.assertEqual(net["virtual_ports"], net["linux_vms"] * 2 + len(net["routers"]))
        roles = [net[k] for k in ("clients", "html_services", "mail_services", "validators",
                                  "price_test_services")]
        self.assertEqual(roles, [14, 2, 2, 2, 1])
        self.assertEqual(sum(roles) + len(net["routers"]) + 1, net["linux_vms"])  # one directory
        self.assertEqual((net["directory_node"], net["static_names"]), (11, 2))
        self.assertEqual((reg["profile"], reg["storage"], reg["blocks"]), ("IXC1", "memory", 3))
        self.assertEqual(reg["signatures_required_per_block"], net["validators"])
        self.assertEqual((reg["withdrawn_at_H2"], reg["restored_at_H3"]), ("1 to 6", "1 to 6"))
        self.assertIs(reg["reverse_kept"], True)
        self.assertIs(reg["name_registration_tested"], False)
        for limit in ("outside the capture", "common control", "fixed mapping", "No DNS, HTTP or SMTP",
                      "between operations", "No in-flight revocation, restart or independent operator test"):
            self.assertIn(limit, " ".join(RUN["limits"]))

    def test_operations_and_switch_ingress(self):
        ops, route = RUN["operations"], RUN["routing"]
        self.assertEqual(ops, dict(total=49, answered=46, denied=2, unavailable=1, letters_stored=3))
        self.assertEqual(ops["answered"] + ops["denied"] + ops["unavailable"], ops["total"])
        self.assertEqual(route["client_1_costs"], {"R3": [10, 30], "R4": [20]})
        self.assertEqual((route["receipt_timeout_ms"], route["retries"], route["successful_failovers"]),
                         (900, 5, 4))
        self.assertEqual(route["retries"], route["successful_failovers"] + ops["unavailable"])
        d, f = RUN["delivery"], RUN["virtual_switch_ingress_frames"]
        sent, done, dropped = d["data_sent"], d["data_delivered"], d["data_stopped_at_first_router"]
        self.assertEqual((sent, done, dropped), (176, 170, 6))
        self.assertEqual(done, d["network_receipts_verified"])
        self.assertEqual(dropped, route["successful_failovers"] + 2 * ops["unavailable"])
        self.assertEqual(sent, done + dropped)
        self.assertEqual((f["data"], f["receipts"]), (2 * done + dropped, 2 * done))
        self.assertEqual(f["bcp_control"], 66 + 132 + 132 + 2900)  # HELLO, CHALLENGE, CONFIRM, ROUTE
        self.assertEqual(f["registry"], 2 + 3 * (RUN["registry"]["blocks"] - 1))
        self.assertEqual(f["total"], 3924)
        self.assertEqual(f["total"], sum(f[k] for k in ("registry", "bcp_control", "data", "receipts")))
        self.assertEqual((f["ipv4_ipv6_arp"], f["unaccounted"]), (0, 0))

    def test_four_language_navigation_and_assets(self):
        for language in LANGUAGES:
            with self.subTest(language=language):
                ending = ".html" if language == "ru" else f".{language}.html"
                target = "experiments" + ending
                for source in ("index", "developers"):
                    page = Page(ROOT / (source + ending))
                    self.assertIn(target + "#city-001", page.anchors, source)
                trial = Page(ROOT / target)
                self.assertEqual([a.get("lang") for tag, a in trial.tags if tag == "html"], [language])
                for href in (DATA, "#city-measurements",
                             "https://github.com/relcom-technologies/ipvx-research/tree/main/experiments/name-001"):
                    self.assertIn(href, trial.anchors)
                ids = [attrs.get("id") for _, attrs in trial.tags]
                for marker in ("city-001", "city-title", "city-names", "city-measurements"):
                    self.assertEqual(ids.count(marker), 1, marker)
                self.assertEqual(sum("data-ipvx-city" in attrs for _, attrs in trial.tags), 1)
                for tag, attr, path in (("link", "href", "assets/city.css"), ("script", "src", "assets/city.js")):
                    version = sha256((ROOT / path).read_bytes()).hexdigest()[:16]
                    tags = [a for name, a in trial.tags if name == tag and a.get(attr, "").split("?")[0] == path]
                    self.assertEqual([a[attr] for a in tags], [path + "?v=" + version])
                    if tag == "link":
                        self.assertEqual(tags[0]["rel"], "stylesheet")
                    else:
                        self.assertIn("defer", tags[0])

    def test_model_and_measured_scope(self):
        for language, (model, operator, registration, timing) in LANGUAGES.items():
            with self.subTest(language=language):
                suffix = "" if language == "ru" else "." + language
                html = (ROOT / f"experiments{suffix}.html").read_text(encoding="utf-8")
                section = html.split('id="city-001"', 1)[1].split("</section>", 1)[0]
                intro, rest = section.split("data-ipvx-city", 1)
                names, measured = rest.split('id="city-names"', 1)[1].split('id="city-measurements"', 1)
                self.assertIn('href="#city-measurements"', intro)
                self.assertIn(f'href="{DATA}"', intro)
                for marker in (RUN["profile"], RUN["history"], "24", "14", "49", "46", model, operator):
                    self.assertIn(marker, intro)
                self.assertRegex(intro, r"\bR1\b.*\bR2\b.*CITY-001.*\bR3\b.*\bR4\b")
                for marker in ("LOPUX", "HTTPS", "DNS", "HTML", "11", "NAME-001", registration):
                    self.assertIn(marker, names)
                self.assertNotRegex(measured, r"\bR[12]\b")
                for marker in ("R3", "R4", "900", "IXC1", "H2", "1 → 6", "6 → 1", "H3", "DATA",
                               "RECEIPT", "340", "346", "IPv4", "IPv6", "ARP", "Ed25519", timing):
                    self.assertIn(marker, measured)
                self.assertEqual(len(re.findall(r"\b170\b", measured)), 2)
                self.assertRegex(measured, r"\b3[.,\s]?924\b")
                if language != "ru":
                    self.assertNotRegex(section, "[А-Яа-яЁё]")
