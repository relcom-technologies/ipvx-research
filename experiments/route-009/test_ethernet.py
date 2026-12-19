"""Public-data checks. No Ethernet access or process launch is needed here."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from audit9 import (CASES, HERE, Router, audit, best, capture, delayed, identity, parameters,
                    replay_handshakes, series, unpack, verify)
from profile8 import canonical

RECORDS = HERE/"ethernet"


class Ethernet(unittest.TestCase):
    def test_recorded_series(self):
        report = series(RECORDS)
        self.assertEqual(report, json.loads((HERE/"ethernet-results.json").read_bytes()))
        self.assertEqual(report["public_keys"], 1008)
        self.assertEqual([r["case"] for r in report["trials"]], list(CASES))
        for r in report["trials"]:
            with self.subTest(case=r["case"]):
                self.assertEqual((r["exchanges"], r["refusals"], r["final_hops"]), (6, 2, 4))
                self.assertEqual((r["losses"], r["handshake_replay"]["superseded"]), (0, 1))
                self.assertEqual(r["handshake_replay"]["links"], 52)

    def test_outer_digest_cannot_replace_signed_decision(self):
        case = "passive-challenge-pending"
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)/"trial"
            unpack(RECORDS/(case+".tar"), folder)
            node = folder/"node-13.json"
            row = json.loads(node.read_bytes())
            next(e for e in row["events"] if e[1] == "superseded")[1] = "loss"
            data = canonical(row)+b"\n"
            node.write_bytes(data)
            report = folder/"report.json"
            value = json.loads(report.read_bytes())
            value["files"][node.name] = sha256(data).hexdigest()
            report.write_bytes(canonical(value)+b"\n")
            with self.assertRaisesRegex(ValueError, "invalid log signature"):
                audit(folder, case, set())


class Decisions(unittest.TestCase):
    case = "cross-confirm-installed"

    @classmethod
    def setUpClass(cls):
        mode, _, _, n, peer = parameters(cls.case)
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)/"trial"
            unpack(RECORDS/(cls.case+".tar"), folder)
            scope = dict(schema="ROUTE-009", failures=CASES)
            hashes = {}
            cls.state, cls.rows = identity(folder, cls.case, hashes, set(),
                                           domain=Router.domain, **scope)
            _, cls.wires, cls.traffic, *_ = capture(
                folder, hashes, cls.rows, cls.case, cls.state,
                select=lambda _, node, j: best(mode, node, j), **scope)
        cls.target, _ = delayed(cls.rows, cls.wires, cls.traffic, cls.case)
        assert cls.target[:2] == (n, peer)

    def test_presentation_phase(self):
        with self.assertRaisesRegex(ValueError, "presentation phase"):
            delayed(self.rows, self.wires, self.traffic, "cross-confirm-pending")

    def test_missing_presentation(self):
        rows = deepcopy(self.rows)
        events = rows[self.target[0]]["events"]
        events[:] = [e for e in events if e[1] != "resume"]
        with self.assertRaisesRegex(ValueError, "presentation order"):
            verify(self.state, rows, self.wires, *self.target)
        with self.assertRaisesRegex(ValueError, "missing resume"):
            replay_handshakes(self.state, rows, self.wires, deferred=self.target)

    def test_wrong_reply(self):
        rows = deepcopy(self.rows)
        events = rows[self.target[0]]["events"]
        next(e for e in events if e[1] == "resume")[3] = "00"*32
        with self.assertRaisesRegex(ValueError, "delay port or digest"):
            delayed(rows, self.wires, self.traffic, self.case)

    def test_missing_final_hop(self):
        traffic = list(self.traffic)
        index = max(i for i, (a, b, *_, frame) in enumerate(traffic)
                    if {a, b} == {7, 13} and frame.kind == 6)
        traffic.pop(index)
        with self.assertRaisesRegex(ValueError, "missing final hop"):
            delayed(self.rows, self.wires, traffic, self.case)
