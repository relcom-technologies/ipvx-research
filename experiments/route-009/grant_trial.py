"""Paired offline runs with the sender's current trusted view updated locally."""
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from gap_trial import (Gap, OFFER, POLL, REFRESH, Outbox, Reject, check, connection, digest,
                       elapsed, message, payload, run_matrix)
from grant_updates import CASES, change
from grants import PairedOutbox


class Grants(Gap):
    def run_gap(self, i, j, mode, case, policy):
        origin, flow = self.prepare(i, j, mode)
        core = flow.core
        receipt = (connection(3-origin, origin), 1)
        box = Outbox(flow) if policy == "original" else PairedOutbox(flow, receipt)
        events, heights, points = [], [], []

        def current(us):
            return dict(up=self.up(origin), now=elapsed(us)["now"], clock_trusted=True)

        def publish(us):
            # Synthetic sender-only publication. The packet and the registry
            # shown to every other participant remain at the original C.
            updated = change(core.state, origin, case, us)
            point = updated.latest.checkpoint
            updated.check(core.profile, self.point, elapsed(us)["now"])
            core.journal.checkpoint(point, updated.attestation.latest_extends_saved)
            core.state = updated
            heights.append(point.number)
            points.append(point.encode().hex())

        def observe(us):
            try:
                result = box.wake(us, **current(us))
            except Reject as err:
                check(box.waiting is None and flow.pending is None, "refusal retained work")
                events.append(err.code)
                return None
            if result is not None:
                check(box.waiting is None and flow.pending is not None, "start state")
                events.append("started")
            else:
                check(flow.pending is None, "unsent receipt timer")
                events.append("waiting" if box.waiting else "empty")
            return result

        def counters():
            return len(self.frames), self.sent.copy()

        before = counters()
        check(box.offer(OFFER, REFRESH+1, message(origin, 11), payload(origin, 11),
                        **current(OFFER)) is None and box.waiting is not None, "offer during gap")
        original = box.waiting
        events.append("waiting")
        publish(POLL)
        check(observe(POLL) is None and counters() == before, "premature send")
        early_drop = policy == "original" and case in ("advance", "enroll")
        check(events[-1] == ("POLICY_DENIED" if early_drop else "waiting"), "poll decision")
        if not early_drop:
            check(box.waiting is original and box.waiting.deadline == REFRESH+1, "changed request")
        self.journals(origin, 11)

        self.announce(self.primary, REFRESH)
        self.announce(self.primary[::-1], REFRESH)
        before = counters()
        publish(REFRESH)
        start = observe(REFRESH)
        sent = start is not None
        check(sent == (case == "same" or policy == "paired" and case in ("advance", "enroll")),
              "unexpected release")
        if sent:
            self.complete_start(origin, start)
            check(len(self.frames) == before[0]+14, "final transfer")
            before = counters()
        else:
            expected = "empty" if early_drop else "KEY_REVOKED" if case == "owner" else "POLICY_DENIED"
            check(events[-1] == expected, "release decision")
        for us in (REFRESH, 7_000_000):
            check(observe(us) is None and events[-1] == "empty", "work reappeared")
        self.journals(origin, 11+sent)
        check(before == counters() and self.completed == 12+sent
              and self.duplicates == int(mode == "receipt"), "unexpected traffic")
        saved, = core.journal.db.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchone()
        check(saved.hex() == points[-1], "saved checkpoint")
        capture = dict(schema="IPvX/ROUTE-009/grants/1", primary=i, backup=j, mode=mode,
                       case=case, policy=policy, roster=self.roster, frames=self.frames)
        local = dict(events=events, heights=heights, points=points, completed=self.completed,
                     content=digest(b"".join(self.files[origin])).hex(), duplicates=self.duplicates)
        return capture, local


if __name__ == "__main__":
    check(len(sys.argv) == 4, "usage: grant_trial.py TASK ROUTER.wasm NEW_DIRECTORY")
    trials = product(range(3), (1, 2), ("data", "receipt"), CASES, ("original", "paired"))
    run_matrix(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve(strict=True),
               Path(sys.argv[3]), trials, Grants, 192)
