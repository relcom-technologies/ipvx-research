"""Reproduce the documentation-only port trial and its first discrepancies."""
from copy import deepcopy
from hashlib import sha256
import json
import subprocess
import unittest
from unittest.mock import patch

from challenge import HERE, canonical, matrix
from check_manual import REQUEST, EXPECTED, check, load
from check_port import grade
from histories import replay


def sha(raw):
    return sha256(raw).hexdigest()


def js(data):
    return subprocess.check_output(["node", str(HERE/"port.mjs"), "-"], input=data, timeout=60)


def py(data):
    with patch("socket.socket", side_effect=AssertionError("network")):
        return dict(request_sha256=sha(data), answers=[
            replay(row, allow_failed_commission=True) for row in json.loads(data)["cases"]])


class ManualPort(unittest.TestCase):
    def test_published_first_answer(self):
        raw = (HERE/"first.json").read_bytes()
        self.assertEqual(sha(raw), "cd67b742948045aba6be9930928a4f0f1a17fa08aeb71a3d1a67295352d894ac")
        self.assertEqual(grade(json.loads(raw))["matched"], 40)
        self.assertEqual(js((HERE.parent/"interop-004/cases.json").read_bytes()), raw)

    def test_new_deployments(self):
        data, oracle = matrix()
        self.assertEqual((sha(data), sha(oracle)), (REQUEST, EXPECTED))
        self.assertEqual(data, (HERE/"cases.json").read_bytes())
        self.assertEqual(oracle, (HERE/"oracle.json").read_bytes())
        cases = json.loads(data)["cases"]
        self.assertEqual(len(cases), 96)
        self.assertEqual(sum(len(c["events"]) for c in cases), 364)
        self.assertEqual(sum(e["restart"] for c in cases for e in c["events"]), 356)
        self.assertEqual(canonical(py(data)), oracle)
        answer = js(data)
        self.assertEqual(canonical(json.loads(answer)), oracle)
        stats = check(json.loads(answer))
        self.assertEqual(stats["matched"], 96)
        self.assertFalse(stats["release_approved"] or stats["independent_implementation_established"])

    def test_first_disagreements_preserved(self):
        data, original = matrix(original=True)
        self.assertEqual(sha(data), "27e8a7edf57221bfb00d575a5c6ad16bfc95ec4ae6b626ee7fbe86daa1a2bcb5")
        self.assertEqual(sha(original), "522053a4b677e20cac52b146493809c2cf9a7ac82193c6817f711dc4edb860f7")
        first = (HERE/"expanded-first.json").read_bytes()
        self.assertEqual(sha(first), "d7b05d42042f541bf4c96c19151c37ac5b80de61aba6ebc1f9096a372b44d4f2")
        answers = json.loads(first)
        self.assertEqual(answers["answers"][:88], json.loads(original)["answers"])
        self.assertEqual(check(answers)["first_difference"], {"90": 1, "92": 1})
        for i in [90, 92]:
            self.assertEqual([x["code"] for x in answers["answers"][i-1]["steps"]],
                             ["INITIAL", "ACTIVE", "ACTIVE"])

    def test_new_keys(self):
        data, oracle = matrix("third-reader-regression")
        self.assertNotEqual(sha(data), REQUEST)
        self.assertEqual(canonical(py(data)), oracle)
        self.assertEqual(canonical(json.loads(js(data))), oracle)

    def test_bad_text_precedes_clock_and_proof(self):
        row = load(HERE.parent/"interop-004/cases.json")["cases"][6]
        good = row["events"][0]
        cases = []
        for field in ("successor", "proof"):
            for bad in ("0", " "+good[field], good[field].upper()):
                event = dict(good, now=good["now"]+8, **{field: bad})
                cases.append(dict(row, id=len(cases)+1, events=[event, good]))
        data = canonical(dict(cases=cases))
        actual = py(data)
        self.assertEqual(actual, json.loads(js(data)))
        for row in actual["answers"]:
            self.assertEqual(row["steps"][0], dict(code="REJECT", head=""))
            self.assertEqual(row["steps"][1]["code"], "ACTIVE")

    def test_report_binding(self):
        valid = load(HERE/"oracle.json")
        for change in (lambda r: r["answers"][0]["steps"].pop(),
                       lambda r: r.update(request_sha256="00"*32),
                       lambda r: r["answers"][0]["steps"][1].update(head=None),
                       lambda r: r["answers"][0].update(id=True)):
            copy = deepcopy(valid)
            change(copy)
            with self.assertRaises(ValueError):
                check(copy)
        valid["answers"][-1]["steps"][-1]["head"] = "00"*32
        self.assertEqual(check(valid)["first_difference"], {"96": 3})
