"""N08 outcome on disk: order of writes, one-use steps and independent recomputation.

Answers, counters, rules and clocks are test inputs. The end-to-end cases with
the real publisher and pipes are in test_inclusion_prefix.py.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bcp.wire import Checkpoint, Reject
from decision import check_copy
from outage_evidence import OutageEvidence, changes, review_outage
from review import encode
from timeline import CHANGES, TimelineError

RULES = sha256(b"test policy").digest()
BLOCKED = dict(blocked_packets=2, emitted_frames=0, replacement_ids=0)
START = 5_000


def chain(rows):
    raw, tip = b"", bytes(32)
    for n, row in enumerate(rows):
        line = encode(dict(row, sequence=n, previous=tip.hex())) + b"\n"
        raw, tip = raw + line, sha256(line).digest()
    return raw, tip


def closed_run():
    """Four synthetic delivery reports and the end of a journal that names them."""
    points = [Checkpoint(100+i, bytes([i+1])*32, bytes([i+9])*32, 7000+400*i) for i in range(4)]
    reports = [encode(dict(stage="setup", checkpoint=points[0].encode().hex()))]
    for i, (stage, (kind, reason)) in enumerate(CHANGES.items(), 1):
        at = START + i*400_000
        reports.append(encode(dict(
            stage=stage, transaction=bytes([i]*32).hex(), checkpoint=points[i].encode().hex(),
            inclusion_height=points[i].number, submitted_ms=at-300_000, included_ms=at-250_000,
            finalized_ms=at-2_000, accepted_ms=at-1_000, observed_ms=at, rejected_ms=at+1_000,
            closed_ms=at+1_500, kind=kind, reason=reason, forbidden_frames=0)))
    journal = chain(dict(event="observed", stage=stage, evidence=sha256(report).hexdigest())
                    for stage, report in zip(("setup", *CHANGES), reports, strict=True))
    return points[-1], reports, *journal


class Port:
    """One node's local channel. It never reaches a source."""

    def __init__(self, case, name, fd):
        self.case, self.name, self.fd = case, name, fd

    def follows(self, publisher):
        return publisher is self.case.publisher

    def read(self, selection, *, now, clock_trusted):
        code = self.case.answers[self.name]
        if code != "AVAILABLE":
            raise Reject(code)
        return SimpleNamespace(view=SimpleNamespace(latest=SimpleNamespace(checkpoint=self.case.point)))


class Outage(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.point, self.reports, self.journal, self.journal_tip = closed_run()
        self.tick = START + 1_210_000
        self.polls = 0
        self.publisher = SimpleNamespace(publication_number=40, poll=self.poll)
        files = [self.enterContext(tempfile.TemporaryFile()) for _ in range(3)]
        self.ports = {name: Port(self, name, f.fileno()) for name, f in zip("RAB", files, strict=True)}
        self.reset()

    def reset(self, **changed):
        self.answers = dict.fromkeys(("reader", "R", "A", "B"), "AVAILABLE")
        self.delivery = SimpleNamespace(**dict(dict(
            timeline=changes(START, self.reports[1:]), publisher=self.publisher, failed=False, pending=None,
            now_ms=lambda: self.tick, utc=lambda: self.point.timestamp + 800 + (self.tick-START-1_210_000)//1000,
            slot=SimpleNamespace(tip=self.journal_tip)), **changed))
        for path in self.root.glob("*"):
            path.unlink()

    def poll(self, *, clock_trusted, barrier):
        self.assertIs(barrier, True)
        self.polls += 1
        self.publisher.publication_number += 1
        if self.answers["reader"] != "AVAILABLE":
            raise Reject(self.answers["reader"])

    def open(self):
        self.outage = OutageEvidence(self.root, self.delivery, ports=self.ports, selection=None)
        self.addCleanup(self.outage.close)
        return self.outage

    def cut_off(self, **changed):
        self.open().baseline(rules=RULES)
        self.answers = dict.fromkeys(self.answers, "STATE_UNAVAILABLE") | changed
        self.tick += 1_000
        return self.outage

    def restore(self, **changed):
        self.tick += 1_000
        self.outage.restored(**dict(dict(rules=RULES, execution_reachable=True, consensus_reachable=True), **changed))

    def raw(self):
        path, = self.root.iterdir()
        self.assertEqual(path.name, f"n08-{self.journal_tip.hex()[:32]}.jsonl")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        return path.read_bytes()

    def rows(self):
        return check_copy(self.raw(), self.outage.tip)

    def review(self, raw=None, tip=None, **changed):
        return review_outage(self.raw() if raw is None else raw, tip or self.outage.tip, **dict(dict(
            journal=self.journal, journal_tip=self.journal_tip, reports=self.reports), **changed))

    def test_expected_outage_is_kept_and_recomputed(self):
        self.cut_off().required(lambda: BLOCKED)
        self.answers = dict.fromkeys(self.answers, "STATE_STALE")
        self.tick += 1_001_000
        self.outage.expired(lambda: dict(BLOCKED, blocked_packets=5))
        self.restore()
        rows = self.rows()
        self.assertEqual([r["event"] for r in rows], ["baseline", "required", "expired", "restored"])
        self.assertEqual(rows[1]["answers"], dict.fromkeys(("reader", "R", "A", "B"), "STATE_UNAVAILABLE"))
        self.assertEqual(rows[2]["answers"], dict.fromkeys("RAB", "STATE_STALE"))
        self.assertEqual([r["forced_reads"] for r in rows[1:3]], [1, 1])
        self.assertEqual((self.polls, self.delivery.timeline.phase), (1, "finished"))
        self.assertEqual(self.review(), dict(phase="finished", failure=None, recovery_verified=True,
                                             first_answer="STATE_UNAVAILABLE"))

    def test_every_row_is_on_disk_before_it_is_judged(self):
        kept = []

        def judged(run, row):
            kept.append(json.loads(self.raw().splitlines()[-1]) == row)
            raise KeyboardInterrupt

        for step in (lambda: self.open().baseline(rules=RULES), lambda: self.outage.required(lambda: BLOCKED),
                     lambda: self.outage.expired(lambda: BLOCKED), self.restore):
            with patch("outage_evidence.judge", judged), self.assertRaises(KeyboardInterrupt):
                step()
            self.outage._next = ("required", "expired", None, None)[len(kept)-1]
        self.assertEqual(kept, [True]*4)

    def test_wrong_first_answer_stops_the_steps_and_keeps_the_cleanup(self):
        def broken():
            raise OSError("no counters")

        for changed, counters, failure in (
                (dict.fromkeys(("reader", "R", "A", "B"), "AVAILABLE"), lambda: dict(BLOCKED, blocked_packets=0),
                 "first outage read returned data"),
                (dict(B="AVAILABLE"), lambda: BLOCKED, "first outage read"),
                (dict(reader="STATE_CONFLICT"), lambda: BLOCKED, "first outage read"),
                ({}, lambda: dict(BLOCKED, blocked_packets=0), "no attributed drops"),
                ({}, lambda: dict(BLOCKED, emitted_frames=1), "outage traffic"),
                ({}, lambda: dict(BLOCKED, emitted_frames=False), "outage traffic"),
                ({}, lambda: None, "outage traffic"), ({}, broken, "outage traffic")):
            with self.subTest(changed=changed, failure=failure):
                self.reset()
                self.polls = 0
                self.cut_off(**changed)
                with self.assertRaisesRegex(TimelineError, failure) as stopped:
                    self.outage.required(counters)
                if counters is broken:
                    self.assertIsInstance(stopped.exception.__context__, OSError)
                for again in (self.outage.required, self.outage.expired):
                    with self.assertRaisesRegex(ValueError, "unexpected"):
                        again(lambda: BLOCKED)
                self.assertEqual(self.polls, 1)
                self.restore()
                self.assertEqual([r["event"] for r in self.rows()], ["baseline", "required", "restored"])
                self.assertEqual(self.rows()[1]["answers"], self.answers)
                result = self.review()
                self.assertEqual((result["failure"], result["first_answer"], result["recovery_verified"]),
                                 (failure, self.answers["reader"], True))
                self.assertNotEqual(result["phase"], "finished")

    def test_an_extra_read_before_the_forced_one_is_not_the_first_answer(self):
        self.cut_off()
        self.publisher.publication_number += 1
        with self.assertRaisesRegex(TimelineError, "required read count"):
            self.outage.required(lambda: BLOCKED)
        self.assertEqual(self.rows()[1]["forced_reads"], 2)

    def test_an_unexpected_fault_during_the_forced_read_cannot_be_retried(self):
        self.cut_off()
        with patch.object(self.publisher, "poll", side_effect=RuntimeError("reader died")) as poll:
            with self.assertRaisesRegex(RuntimeError, "reader died"):
                self.outage.required(lambda: BLOCKED)
            with self.assertRaisesRegex(ValueError, "unexpected required"):
                self.outage.required(lambda: BLOCKED)
            poll.assert_called_once()
        with self.assertRaisesRegex(TimelineError, "expected unavailable"):
            self.restore()
        self.assertEqual([r["event"] for r in self.rows()], ["baseline", "restored"])
        self.assertEqual((self.review()["first_answer"], self.review()["recovery_verified"]), (None, True))

    def test_disk_failure_keeps_the_result_in_memory_and_allows_no_second_read(self):
        for target, fault in (("os.write", dict(return_value=1)), ("os.fsync", dict(side_effect=OSError("disk")))):
            with self.subTest(target=target):
                self.reset()
                self.polls = 0
                self.cut_off()
                with patch("outage_evidence."+target, **fault), self.assertRaises((OSError, ValueError)):
                    self.outage.required(lambda: BLOCKED)
                self.assertEqual(self.delivery.timeline.first_outage_read.reason, "STATE_UNAVAILABLE")
                for again in (self.outage.required, self.outage.expired):
                    with self.assertRaisesRegex(ValueError, "unexpected"):
                        again(lambda: BLOCKED)
                self.assertEqual(self.polls, 1)
                # The physical cleanup still happens. Its result stays in memory only.
                with self.assertRaises((ValueError, TimelineError)):
                    self.restore()
                self.assertTrue(self.delivery.timeline.recovery.verified)
                self.assertNotEqual(self.delivery.timeline.phase, "finished")

    def test_an_unready_node_leaves_no_permission_for_the_barrier(self):
        for changed in (dict(A="STATE_UNAVAILABLE"), dict.fromkeys("RAB", "STATE_STALE")):
            with self.subTest(changed=changed):
                self.reset()
                self.answers |= changed
                with self.assertRaisesRegex(TimelineError, "unverified outage baseline"):
                    self.open().baseline(rules=RULES)
                with self.assertRaisesRegex(ValueError, "unexpected required"):
                    self.outage.required(lambda: BLOCKED)
                self.assertEqual(self.review()["failure"], "unverified outage baseline")
        self.assertEqual(self.polls, 0)

    def test_failed_cleanup_is_kept_once(self):
        for changed in (dict(rules=bytes(32)), dict(rules=None), dict(execution_reachable=False),
                        dict(consensus_reachable=1)):
            with self.subTest(changed=changed):
                self.reset()
                self.cut_off().required(lambda: BLOCKED)
                with self.assertRaises(TimelineError):
                    self.restore(**changed)
                with self.assertRaisesRegex(ValueError, "unexpected cleanup"):
                    self.restore()
                self.assertIs(self.review()["recovery_verified"], False)

    def test_a_stopped_process_leaves_an_open_outcome(self):
        self.cut_off()
        self.assertEqual(self.review(), dict(phase="unavailable", failure=None, first_answer=None,
                                             recovery_verified=None))
        self.outage.required(lambda: BLOCKED)
        self.assertEqual(self.review(), dict(phase="stale", failure=None, first_answer="STATE_UNAVAILABLE",
                                             recovery_verified=None))

    def test_one_record_per_closed_journal(self):
        self.cut_off().required(lambda: BLOCKED)
        before = self.raw()
        # A restarted process rebuilds its clock but cannot repeat the experiment.
        self.delivery.timeline = changes(START, self.reports[1:])
        with self.assertRaises(FileExistsError):
            OutageEvidence(self.root, self.delivery, ports=self.ports, selection=None)
        self.assertEqual(self.raw(), before)
        unfinished = SimpleNamespace(phase="next")
        for changed in (dict(failed=True), dict(pending=object()), dict(timeline=unfinished)):
            self.reset(**changed)
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "unfinished changes"):
                self.open()
            self.assertEqual(list(self.root.iterdir()), [])
        self.reset()
        self.ports["B"] = self.ports["A"]
        with self.assertRaisesRegex(ValueError, "three receivers"):
            self.open()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_review_accepts_only_this_run_and_its_order(self):
        self.cut_off().required(lambda: BLOCKED)
        with self.assertRaisesRegex(TimelineError, "expected stale"):
            self.restore()
        self.assertEqual(self.review()["failure"], "expected stale")
        raw, rows = self.raw(), self.rows()
        with self.assertRaisesRegex(ValueError, "wrong journal tip"):
            self.review(raw=raw.splitlines(keepends=True)[0])
        with self.assertRaisesRegex(ValueError, "delivery reports"):
            self.review(reports=self.reports[:3] + [self.reports[0]])
        other, other_tip = chain(dict(event="observed", stage=stage, evidence=sha256(report).hexdigest(), note=1)
                                 for stage, report in zip(("setup", *CHANGES), self.reports, strict=True))
        with self.assertRaisesRegex(ValueError, "N08 rows"):
            self.review(journal=other, journal_tip=other_tip)
        base, first, last = rows
        failed = dict(first, blocked_packets=0)
        for changed, reason in (([first, last], "N08 rows"), ([base, last, first], "N08 rows"),
                                ([base, first, last, last], "N08 rows"), ([base, first, first], "N08 rows"),
                                ([dict(base, note=1), first], "N08 rows"), ([last], "N08 rows"),
                                ([base, dict(first, answers=base["answers"])], "N08 rows"),
                                ([base, failed, dict(first, event="expired", answers=base["answers"])],
                                 "row after a failure")):
            forged, tip = chain(changed)
            with self.subTest(events=[r["event"] for r in changed]), self.assertRaisesRegex(ValueError, reason):
                self.review(raw=forged, tip=tip)


if __name__ == "__main__":
    unittest.main()
