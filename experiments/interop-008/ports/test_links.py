"""Check saved Linux observations and negative controls with synthetic counters."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from check_links import check
from fixture import ROUTES


HERE = Path(__file__).resolve().parent


def trial(row, edges):
    # Compute independently from batch geometry. Each DATA record includes 138
    # bytes of framing. Intermediate ACKs are empty, final ACKs carry 32 bytes.
    if row["fault"] == "prefix7":
        batches = [(24, 0, 2), (16, 1, 3)]
        frames, octets = 322, 403_067
    else:
        batches = [(32, 1, 5), (0, 1, 1)]
        frames, octets = 280, 325_822
    deltas = {f'r{e["source"]}p{e["destination"]}': [0]*6 for e in edges}
    for path, (full, last, acks) in zip(ROUTES, batches, strict=True):
        nodes = path if row["sender"] == "go" else path[::-1]
        data = [full+last, full*1418+last*139]
        replies = [acks, acks*138+last*32]
        for a, b in zip(nodes, nodes[1:]):
            deltas[f"r{a}p{b}"] = data + replies + [0, 0]
            deltas[f"r{b}p{a}"] = replies + data + [0, 0]
    return dict(sender=row["sender"], fault=row["fault"], pcap_sha256=row["trace"]["pcap_sha256"],
                frames=frames, octets=octets, elapsed_us=100, link_deltas=deltas, loopback_delta=[0]*6)


class PublishedRun(unittest.TestCase):
    def test_linux_matches_pipe_schedule_with_fresh_labels(self):
        self.assertEqual(check(HERE/"ethernet"), (1_204, 1_457_778))
        old, new = [json.loads((HERE/d/"results.json").read_bytes()) for d in ("evidence", "ethernet")]
        self.assertTrue({r["label"] for r in old}.isdisjoint(r["label"] for r in new))
        for a, b in zip(old, new, strict=True):
            self.assertNotEqual(a.pop("label"), b.pop("label"))
            self.assertNotEqual(a["trace"].pop("pcap_sha256"), b["trace"].pop("pcap_sha256"))
            self.assertEqual(a, b)


class Links(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.folder = shutil.copytree(HERE/"evidence", Path(work)/"sample")
        rows = json.loads((self.folder/"results.json").read_bytes())
        edges = json.loads((HERE.parents[1]/"route-003/evidence/inputs.json").read_bytes())["edges"]
        self.log = self.folder/"attempts.jsonl"
        self.lines = [json.dumps({k: r[k] for k in ("sender", "fault", "label")})+"\n" for r in rows]
        self.log.write_text("".join(self.lines))
        self.links = self.folder/"links.json"
        self.report = dict(schema="INTEROP-008/veth/1", peer_sha256="ab"*32, relay_sha256="01"*32,
                           no_ip=True, all_carrier=True, links_removed=True, elapsed_us=500,
                           frames=1204, octets=1_457_778, trials=[trial(r, edges) for r in rows])
        self.links.write_text(json.dumps(self.report))

    def test_isolated_cli(self):
        self.assertEqual(check(self.folder), (1204, 1_457_778))
        result = subprocess.run([sys.executable, "-I", "-B", HERE/"check_links.py", self.folder],
                                cwd=self.folder, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"1204 edge frames, 1457778 Ethernet bytes", result.stdout)

    def test_journal(self):
        a, b, c, d = self.lines
        wrong = json.loads(a)
        wrong["label"] = json.loads(b)["label"]
        for log in (a+b+c, b+a+c+d, a+b+c+d+a, (a+b+c+d).rstrip(),
                    json.dumps(wrong)+"\n"+b+c+d, a.replace("{", '{"sender":"python",')+b+c+d,
                    a.replace("{", '{"extra":true,')+b+c+d):
            self.log.write_text(log)
            with self.assertRaises(ValueError):
                check(self.folder)

    def test_counters_even_when_aggregate_is_unchanged(self):
        # Exchange two active links in one direction, then exchange two
        # whole trials. Both preserve the total number of Ethernet octets.
        for change in ("links", "trials", "missing", "extra"):
            report = deepcopy(self.report)
            first, second = [t["link_deltas"] for t in report["trials"][:2]]
            if change == "links":
                first["r1p3"], first["r3p1"] = first["r3p1"], first["r1p3"]
            elif change == "trials":
                report["trials"][0]["link_deltas"] = second
                report["trials"][1]["link_deltas"] = first
            elif change == "missing":
                del first["r3p5"]
            else:
                first["r1p2"] = [0]*6
            self.links.write_text(json.dumps(report))
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(self.folder)

    def test_increments_and_types(self):
        for name in ("r1p3", "r3p5", "lo"):
            for column in range(6):
                report = deepcopy(self.report)
                row = report["trials"][0]
                values = row["loopback_delta"] if name == "lo" else row["link_deltas"][name]
                for bad in (values[column]+1, float(values[column]), False):
                    values[column] = bad
                    self.links.write_text(json.dumps(report))
                    with self.subTest(name=name, column=column, bad=bad), self.assertRaises(ValueError):
                        check(self.folder)

    def test_metadata(self):
        for key, bad in (("schema", 1), ("peer_sha256", "F"*64), ("relay_sha256", "a"*63),
                         ("extra", True), ("all_carrier", 1), ("no_ip", False), ("links_removed", 1),
                         ("frames", 1204.0), ("octets", 1_457_777), ("elapsed_us", 399),
                         ("elapsed_us", 100_000_001), ("trials", self.report["trials"][::-1]),
                         ("trials", self.report["trials"][:-1])):
            self.links.write_text(json.dumps({**self.report, key: bad}))
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(self.folder)
        for key, bad in (("frames", 322.0), ("octets", 403_067.0), ("elapsed_us", True),
                         ("elapsed_us", 0), ("pcap_sha256", "0"*64), ("unused", 0)):
            report = deepcopy(self.report)
            report["trials"][0][key] = bad
            self.links.write_text(json.dumps(report))
            with self.subTest(key=key), self.assertRaises(ValueError):
                check(self.folder)
        original = json.dumps(self.report)
        for bad in ('{"no_ip":true,'+original[1:], original+" "*65_536):
            self.links.write_text(bad)
            with self.assertRaises(ValueError):
                check(self.folder)

    def test_capture_is_checked_even_if_both_reports_agree(self):
        capture = self.folder/"python-prefix7.pcap"
        raw = bytearray(capture.read_bytes())
        raw[-1] ^= 1
        capture.write_bytes(raw)
        digest = sha256(raw).hexdigest()
        self.report["trials"][0]["pcap_sha256"] = digest
        self.links.write_text(json.dumps(self.report))
        results = self.folder/"results.json"
        rows = json.loads(results.read_bytes())
        rows[0]["trace"]["pcap_sha256"] = digest
        results.write_text(json.dumps(rows))
        with self.assertRaisesRegex(ValueError, "link authenticator"):
            check(self.folder)
