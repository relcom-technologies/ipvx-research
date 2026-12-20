"""Replay checks for the retained receiver-driven exchange."""
import json
import os
from pathlib import Path
import unittest

from verify15 import MODES, audit_order, chain, verify_path
from query15 import Source

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/"evidence"/f"{name}.json").read_bytes())


class Retained(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        history = read("chain-1")
        cls.heads, cls.frames, _, _ = chain(history, 1, set())
        cls.local = bytes.fromhex(history["local"])

    def replay(self, doc, mode="reply-loss"):
        return verify_path(doc, 1, mode, self.heads, self.frames)[0]

    def test_loss_accounting(self):
        for mode, tx, rx in zip(MODES, (939, 412, 1466, 1581, 2520, 757),
                                (939, 412, 1466, 1466, 1581, 412), strict=True):
            with self.subTest(mode=mode):
                result = self.replay(read("1-"+mode), mode)
                self.assertEqual((result["emitted_octets"], result["received_octets"]), (tx, rx))
                self.assertEqual(result["relay_octets"]+result["provider_octets"], rx)
                self.assertEqual(result["provider_octets"], 115*{"pull": 1, "request-loss": 1,
                                                                 "reply-loss": 2}.get(mode, 0))
                self.assertEqual(result["unserved_octets"], 345 if mode == "silent" else 0)
                self.assertEqual(result["certificate_to_install_ns"] is None, mode == "silent")

    def test_query_on_both_sides(self):
        doc = read("1-reply-loss")
        raw = bytearray.fromhex(doc["queries"][0]["frame"])
        raw[-1] ^= 1
        doc["queries"][0]["frame"] = doc["service"][0]["frame"] = raw.hex()
        with self.assertRaisesRegex(ValueError, "request signature"):
            self.replay(doc)

    def test_duplicated_query(self):
        doc = read("1-reply-loss")
        doc["queries"][1]["frame"] = doc["service"][1]["frame"] = doc["queries"][0]["frame"]
        with self.assertRaisesRegex(ValueError, "query number"):
            self.replay(doc)

    def test_unmatched_timing_or_delivery(self):
        for key, value in (("observed_ns", True), ("observed_ns", 1), ("response", None),
                           ("frame", "00"), ("result", "REQUEST_LOST")):
            doc = read("1-reply-loss")
            doc["service"][0][key] = value
            with self.assertRaisesRegex(ValueError, "provider"):
                self.replay(doc)
        doc = read("1-reply-loss")
        doc["service"][1]["decided_ns"] = doc["dispatch"][1]["start_ns"]+1
        with self.assertRaisesRegex(ValueError, "unsolicited"):
            self.replay(doc)

    def test_missing_result_or_record(self):
        doc = read("1-reply-loss")
        doc["service"].pop()
        with self.assertRaisesRegex(ValueError, "provider count"):
            self.replay(doc)
        doc = read("1-reply-loss")
        doc["controls"][1]["frame"] = doc["dispatch"][1]["frame"] = self.frames[2, 3].hex()
        with self.assertRaisesRegex(ValueError, "delivered control"):
            self.replay(doc)

    def test_no_send_while_unavailable(self):
        doc = read("1-silent")
        probes = doc["path"]["probes"]
        probes[-1]["output"] = probes[1]["output"]
        with self.assertRaisesRegex(ValueError, "output on refusal"):
            self.replay(doc, "silent")

    def test_higher_target_survives_reopen(self):
        doc = read("1-silent")
        doc["controls"][0]["reopened"] = 1
        with self.assertRaisesRegex(ValueError, "control state"):
            self.replay(doc, "silent")
        doc = read("1-silent")
        doc["controls"][0]["target"] = 2
        with self.assertRaisesRegex(ValueError, "control state"):
            self.replay(doc, "silent")

    def test_single_thread_order(self):
        traces = {mode: read("1-"+mode) for mode in MODES}
        audit_order(traces, 1, [])
        with self.assertRaisesRegex(ValueError, "overlapping"):
            audit_order(traces, 1, [(1, 2)])
        traces["silent"]["dispatch"][0]["start_ns"] = 0
        with self.assertRaisesRegex(ValueError, "rotation"):
            audit_order(traces, 1, [])

    @unittest.skipUnless(os.environ.get("QUERY15"), "use a local Go verifier")
    def test_repeated_delivery_consumes_no_new_answer(self):
        full = self.frames[3, 3]
        provider = Source(os.environ["QUERY15"], self.local, 3, full[511:543], full)
        q1, q2, q3 = [bytes.fromhex(q["frame"]) for q in read("1-silent")["queries"]]
        for q, expected in ((q2, full), (q1, None), (q2, None), (q3, full), (q3, None)):
            self.assertEqual(provider.answer(q), expected)
