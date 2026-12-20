"""Replay the first publication once, then mutate individual traces in memory."""
import json
from pathlib import Path
import unittest

from chain12 import chain
from verify12 import NO_ROUTE, encode, verify, verify_path


HERE = Path(__file__).resolve().parent
PUBLIC = HERE/"evidence"


def trace(source=1, mode="gap"):
    return json.loads((PUBLIC/f"{source}-3-{mode}.json").read_bytes())


def at(rows, ms):
    return next(row for row in rows if row["ms"] == ms)


class FirstPublication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chains = {}
        keys = set()
        for src in (1, 2):
            doc = json.loads((PUBLIC/f"chain-{src}.json").read_bytes())
            history = chain(doc, src, keys)
            withdrawal = min(h for h, flag in history[3].items() if flag)
            cls.chains[src] = (*history, withdrawal)

    def rejected(self, doc, reason, source=1, mode="gap"):
        with self.assertRaisesRegex(ValueError, reason):
            verify_path(doc, source, 3, mode, *self.chains[source])

    def test_receipt(self):
        review = verify(PUBLIC)
        self.assertEqual(encode(review), (HERE/"review.json").read_bytes())
        self.assertEqual((review["checks"], review["issued_data"], review["late_sends"]),
                         (816, 796, 18))
        self.assertEqual(review["outcomes"][NO_ROUTE], 20)
        self.assertEqual(review["still_permitted_direction"][NO_ROUTE], 10)
        self.assertEqual(sum(p["sink_frames"] for p in review["paths"]), 528)

    def test_repair_order_and_persistent_notice(self):
        for ms, field, value in ((18000, "result", "INSTALLED"), (18001, "target", 5),
                                 (18002, "installed", 7), (18003, "target", 6),
                                 (18005, "result", "INSTALLED")):
            doc = trace()
            event = at(doc["events"], ms)
            self.assertNotEqual(event[field], value)
            event[field] = value
            with self.subTest(ms=ms, field=field):
                self.rejected(doc, "arrivals")
        doc = trace()
        events = doc["events"]
        events[0], events[1] = events[1], events[0]
        self.rejected(doc, "arrivals")
        doc = trace()
        doc["events"].remove(at(doc["events"], 18003))
        self.rejected(doc, "arrivals")

    def test_missing_observations_and_reordered_packets(self):
        for key in ("samples", "probes", "renewals"):
            for operation in ("drop", "swap"):
                doc = trace()
                rows = doc[key] if key == "samples" else doc["path"][key]
                if operation == "drop":
                    rows.pop()
                else:
                    rows[0], rows[1] = rows[1], rows[0]
                with self.subTest(ledger=key, operation=operation):
                    self.rejected(doc, {"samples": "sample", "probes": "packet",
                                        "renewals": "renewal"}[key])

    def test_delay_and_expiry_boundaries(self):
        # Change both accounts of the same decision. Signed times still govern.
        for mode, ms, outcome in (("late", 13749, "POLICY_DENIED"), ("late", 13750, "SENT"),
                                  ("late", 17500, "POLICY_DENIED"), ("gap", 16499, "EXPIRED"),
                                  ("gap", 16500, "SENT"), ("gap", 18003, "POLICY_DENIED"),
                                  ("gap", 18004, "UNAVAILABLE")):
            doc = trace(mode=mode)
            packet = at(doc["path"]["probes"], ms)
            self.assertEqual(packet["src"], 1)
            self.assertNotEqual(packet["outcome"], outcome)
            packet["outcome"] = outcome
            at(doc["samples"], ms)["decisions"][0] = outcome
            with self.subTest(mode=mode, ms=ms):
                self.rejected(doc, "packet decision", mode=mode)

    def test_missing_route_is_not_relay_refusal(self):
        # The route works at age 5000. At 5001..5005 no packet exists,
        # including after the relay has installed the decision at 20004.
        for ms, replacement in ((20000, NO_ROUTE), (20001, "UNAVAILABLE"),
                                (20004, "POLICY_DENIED"), (20005, "SENT")):
            doc = trace(2)
            sample = at(doc["samples"], ms)
            self.assertNotEqual(sample["decisions"][1], replacement)
            sample["decisions"][1] = replacement
            with self.subTest(ms=ms):
                self.rejected(doc, "sample", source=2)
        doc = trace(2)
        probes = doc["path"]["probes"]
        i = probes.index(at(probes, 21000))
        probes.insert(i, dict(probes[i], ms=20004))
        self.rejected(doc, "packet decision", source=2)

    def test_authenticate_packets_including_blocked_ingress(self):
        for ms, field in ((3000, "output"), (16500, "ingress"), (18000, "ingress"),
                          (18004, "ingress")):
            doc = trace()
            packet = at(doc["path"]["probes"], ms)
            raw = bytearray.fromhex(packet[field])
            raw[-1] ^= 1
            packet[field] = raw.hex()
            with self.subTest(ms=ms, field=field):
                self.rejected(doc, "AUTH_FAILED")
        doc = trace()
        probes = doc["path"]["probes"]
        at(probes, 18000)["output"] = probes[0]["output"]
        self.rejected(doc, "output on refusal")

    def test_initial_grant_and_held_ticket(self):
        other = trace(2)["path"]
        for field, value, reason in (("initial_update", other["initial_update"], "initial registration"),
                                     ("initial", other["initial"], "old ticket"),
                                     ("release", "SENT", "old ticket"),
                                     ("retry_ticket", "STALE", "old ticket")):
            doc = trace()
            doc["path"][field] = value
            with self.subTest(field=field):
                self.rejected(doc, reason)


if __name__ == "__main__":
    unittest.main()
