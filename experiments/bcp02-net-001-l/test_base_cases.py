"""Check the case reviewer against the files that the real NET-001-F run left behind."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from base_cases import BASE, COUNTS, FORMAT, REQUESTS, STATE_MODE, portable, review_case
from review import encode
from runners.bcp02.scenarios import observed
from runners.bcp02.verifier import events, tables

F = Path(__file__).resolve().parents[1] / "bcp02-net-001-f"


def recorded(case):
    """Real events and journals. Only the envelope that L adds is written here."""
    folder = F / "raw/run/cases" / case
    rows, journals = [], {}
    with tempfile.TemporaryDirectory() as copy:
        for node in "ARB":
            rows += events(folder / node / "events.jsonl")
            journals[node] = portable(tables(shutil.copy(folder / node / "core.sqlite", Path(copy) / node)))
    times = [e["monotonic"] for e in rows]
    return dict(format=FORMAT, case=case, run_id="bcp-net001-run-0003", state_mode=STATE_MODE, journal="00"*32,
                nodes=dict(A=1, R=3, B=2), checkpoints=sorted({e["checkpoint_C"] for e in rows} - {None}),
                started_ms=int(min(times)*1000), finished_ms=int(max(times)*1000), closed_ms=int(max(times)*1000),
                events=rows, journals=journals,
                relay_stopped=json.loads((folder / "closed.json").read_bytes())["relay_stopped_monotonic"])


class BaseCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {case: recorded(case) for case in BASE}

    def refused(self, case, change, reason):
        record = deepcopy(self.records[case])
        change(record)
        with self.subTest(case=case, reason=reason), self.assertRaisesRegex(ValueError, reason):
            review_case(encode(record))

    def test_same_verdict_and_counts_as_the_f_verifier(self):
        self.assertEqual(BASE, ("P01", "P02", "N01", "N02", "N03", "N04", "N05", "N09", "N10", "N11"))
        published = json.loads((F / "result.json").read_bytes())["case_results"]
        attempts = 0
        for case, record in self.records.items():
            with self.subTest(case=case):
                result = review_case(encode(record))
                attempts += result.pop("data_attempts")
                expected = dict(published[case], case=case)
                self.assertIs(expected.pop("pass_criteria_met"), True)
                self.assertEqual(result, expected)
                self.assertEqual(COUNTS[case], tuple(expected[k] for k in ("originals", "deliveries", "worker_rows")))
        self.assertEqual((REQUESTS, attempts), (27, 25))

    def test_missing_deciding_event_is_refused(self):
        deciding = dict(
            P01=lambda e: e["decision"] == "DELIVER" and e["kind"] == 7,
            P02=lambda e: e["decision"] == "COMPLETED",
            N01=lambda e: e["reject_code"] == "PACKET_TOO_LARGE",
            N02=lambda e: e["decision"] == "UNKNOWN",
            N04=lambda e: e["reject_code"] == "SESSION_REPLAY",
            N05=lambda e: e.get("disposition") == "DUPLICATE",
            N09=lambda e: e["node"] == "B" and e["reject_code"] == "AUTH_FAILED",
            N10=lambda e: e["reject_code"] == "MESSAGE_CONFLICT",
            N11=lambda e: e["decision"] == "WORKER_GAP_UNKNOWN")
        for case, match in deciding.items():
            self.refused(case, lambda r: r.update(events=[e for e in r["events"] if not match(e)]), "outcome")

    def test_startup_noise_does_not_stand_in_for_the_injected_frame(self):
        def noise_only(record):
            record["events"] = [e for e in record["events"] if (e["reject_code"], e["kind"]) != ("AUTH_FAILED", 5)]
            self.assertTrue(observed(record["events"], "N03"))  # the F condition alone would still pass

        self.refused("N03", noise_only, "injected frame was not refused")

    def test_evidence_of_one_case_is_not_another(self):
        for case in BASE:
            for other in BASE:
                # N09 repeats everything N05 asks for and then goes on.
                if other != case and (case, other) != ("N09", "N05"):
                    def relabel(record):
                        record["case"] = other
                        for e in record["events"]:
                            e["case_id"] = other
                    self.refused(case, relabel, other + ": ")

    def test_journal_contradictions_are_refused(self):
        def event(record, node, decision, **fields):
            return next(e for e in record["events"] if e["node"] == node and e["decision"] == decision
                        and all(e.get(k) == v for k, v in fields.items()))

        def more_attempts(record):
            record["events"] += [event(record, "A", "TX", kind=5)] * 2

        def renamed(record):
            event(record, "A", "TX", kind=5)["message_id"] = "ab"*32

        def forwarded(record):
            event(record, "R", "FORWARD")["node"] = "B"

        for case, change, reason in (
                ("P01", lambda r: r["journals"]["B"]["deliveries"].pop(), "journal differs from events"),
                ("P01", lambda r: r["journals"]["A"]["receipts"].pop(), "unfinished request"),
                ("P01", lambda r: r["journals"]["A"]["requests"][0].__setitem__(4, "00"), "journal linkage"),
                ("P02", lambda r: r["journals"]["B"]["worker"][0].__setitem__(4, "00"*32), "journal linkage"),
                ("P02", lambda r: event(r, "A", "TX", kind=5).update(ethernet_bytes=1513), "frame size"),
                ("P02", lambda r: r["journals"]["R"].update(worker=r["journals"]["B"]["worker"]), "relay executed"),
                ("P02", forwarded, "wrong relay node"),
                ("N02", lambda r: r.update(relay_stopped=None), "relay barrier"),
                ("N02", lambda r: r.update(relay_stopped=r["closed_ms"]/1000), "relay barrier"),
                ("N02", lambda r: event(r, "A", "UNKNOWN").update(attempts=4), "bounded unknown"),
                ("N05", more_attempts, "attempts per ID"),
                ("N09", renamed, "replacement message ID"),
                ("N11", lambda r: r["journals"].pop("A"), "missing evidence"),
                ("N03", lambda r: r.update(finished_ms=None), "unfinished"),
                ("N03", lambda r: r.update(started_ms=r["finished_ms"]-90_001), "too long"),
                ("N03", lambda r: r.update(checkpoints=["00"*len(bytes.fromhex(r["checkpoints"][0]))]), "foreign"),
                ("N03", lambda r: r.update(events=[e for e in r["events"] if e["node"] != "B"]), "process evidence"),
                ("N04", lambda r: r.update(run_id="other-run"), "event scope"),
                ("N04", lambda r: r.update(started_ms=r["finished_ms"]), "event time"),
                ("N04", lambda r: r.update(state_mode="fixture-state-ethernet"), "case record")):
            self.refused(case, change, reason)


if __name__ == "__main__":
    unittest.main()
