"""Cross-check captures, decisions, timing bounds and portable deployment."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from capture_reader import HEADER, read_capture
from inputs import inputs
from topology import HERE, PEERS, PEER_LINKS, state
from verify_mesh import verify

EVIDENCE = HERE/"evidence"
CAPTURES = ("2335f257edd157e0e0b79a1a85a8cc867aeb28ce2ff3f59508f184f8afa12f6a",
            "450b28eeddc914215389902d3303a7c071f39266d7c27562db0ecadc057c12fb")


class Mesh(unittest.TestCase):
    def test_published_trials(self):
        for i, times in enumerate(((9720, 1558, 3934, 7437), (7462, 1447, 3529, 7080))):
            with self.subTest(source=i+1), patch("socket.socket", side_effect=AssertionError("network")):
                summary = verify(EVIDENCE/("a", "b")[i], i+1)
                self.assertEqual(summary["sha256"], CAPTURES[i])
                self.assertEqual((summary["frames"], summary["octets"]), (383, 316282))
                self.assertEqual(tuple(summary[k+"_us"] for k in ("cut", "backup_choice", "backup_delivery",
                                                                  "backup_receipt")), times)
                self.assertEqual((summary["unique_deliveries"], summary["duplicate_deliveries"],
                                  summary["receipts"], summary["final_refusals"]), (6, 1, 6, 2))

    def test_deployment(self):
        doc = inputs()
        raw = (EVIDENCE/"inputs.json").read_bytes()
        self.assertEqual((json.dumps(doc, sort_keys=True, indent=2)+"\n").encode(), raw)
        self.assertEqual(sha256(raw).hexdigest(),
                         "fbe2dc3d2bd3ee7a168e704b246acdf2a93e6e6f5262144048760e0a32e55ecd")
        self.assertEqual([row["sha256"] for row in doc["trials"]], list(CAPTURES))
        self.assertEqual((len(PEERS), len(doc["edges"]), len(doc["connections"])), (42, 104, 2))
        self.assertEqual(max(map(len, PEER_LINKS.values())), 4)
        self.assertEqual(Counter(row["region"] for row in doc["interfaces"]),
                         {"left": 9, "middle": 24, "right": 9})
        edges = {e["rule"]: e for e in doc["edges"]}
        for height, change in enumerate(doc["changes"], 2):
            self.assertEqual(len(change["replace_edges"]), 2)
            for e in change["replace_edges"]:
                self.assertEqual(e, dict(edges[e["rule"]], status=2, version=2))
                edges[e["rule"]] = e
            self.assertEqual(change["checkpoint"], state(height-1).latest.checkpoint.encode().hex())
            self.assertEqual(sum(r["status"] == 2 for r in edges.values()), 2*(height-1))

    def test_incomplete_capture_kept_separate(self):
        d = (EVIDENCE/"incomplete.pcap").read_bytes()
        self.assertEqual(sha256(d).hexdigest(),
                         "611803dd9bb22d8f0df2d2a005331b50f1b6ac23d6acb41799ea9194539d5ed7")
        self.assertTrue(d.startswith(HEADER))
        pos = len(HEADER)
        kinds = []
        while pos < len(d):
            size = struct.unpack_from("<I", d, pos+8)[0]
            kinds.append(d[pos+16+20])
            pos += 16+size
        self.assertEqual(pos, len(d))
        self.assertEqual(kinds, [1, 2, 3]*52+[4]*14)

    def rejected(self, mutate):
        # Recompute file digests. A rejection must depend on content.
        src = EVIDENCE/"a"
        d = json.loads((src/"decisions.json").read_bytes())
        raw = bytearray((src/"transfer.pcap").read_bytes())
        report = json.loads((src/"report.json").read_bytes())
        mutate(d, raw, report)
        encoded = json.dumps(d).encode()
        report.update(sha256=sha256(raw).hexdigest(), decisions_sha256=sha256(encoded).hexdigest())
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder/"transfer.pcap").write_bytes(raw)
            (folder/"decisions.json").write_bytes(encoded)
            (folder/"report.json").write_text(json.dumps(report))
            with self.assertRaises(ValueError):
                verify(folder, 1)

    def test_false_observations(self):
        for mutate in (lambda d, p, r: d["packets"][1].update(disposition="NEW"),
                       lambda d, p, r: d["updates"][0].update(latest=d["checkpoint"]),
                       lambda d, p, r: d["packets"][2].update(delivered_us=d["both_down_us"]+2_000_001),
                       lambda d, p, r: d.update(control_us=d["observed_us"][156]+5_000_000),
                       lambda d, p, r: d.update(without_withdrawals=[]),
                       lambda d, p, r: d["occupancy"]["7"].update(routes=0),
                       lambda d, p, r: d.update(anchor_us=d["anchor_us"]+1_000_000),
                       lambda d, p, r: r["link_deltas"]["r1p3"].__setitem__(4, 1)):
            with self.subTest(line=mutate.__code__.co_firstlineno):
                self.rejected(mutate)

    def test_tampered_wire(self):
        def flip(d, p, r):
            end = len(HEADER)+sum(16+size for _, _, size in d["frames"][:200])
            p[end-1] ^= 1
        self.rejected(flip)
        self.rejected(lambda d, p, r: p.__setitem__(-1, p[-1] ^ 1))
        self.rejected(lambda d, p, r: p.extend(b"x"))
        with self.assertRaises(ValueError):
            read_capture(EVIDENCE/"a", 2)
