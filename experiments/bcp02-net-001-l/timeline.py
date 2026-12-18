"""Time accounting and L1 measurements for a single proposed NET-001-L run.

Inputs are observations on one monotonic clock in integer milliseconds. Block
times are UTC seconds and are used solely for age checks. Callers must supply
the first occurrence of each event from the run journal. This state machine
checks the order and budgets. It cannot certify chain proofs or captures.
"""
from dataclasses import dataclass

from bcp.wire import Checkpoint


class TimelineError(ValueError):
    """Stop the run. There is no implicit retry or reset."""


@dataclass(frozen=True)
class Measurement:
    case: str
    transaction: bytes
    checkpoint: Checkpoint
    submitted: int
    included: int
    finalized: int
    accepted: int
    observed: int
    rejected: int

    @property
    def l1_ms(self):
        return self.rejected - self.submitted


# The reverse receipt must be tested before losing the R-B adjacency.
CHANGES = {
    "N07b": (6, "POLICY_DENIED"),
    "N07a": (5, "POLICY_DENIED"),
    "N06": (5, "KEY_REVOKED"),
}
LIMITS = dict(active_seconds_max=1200, wall_seconds_max=7200, finality_waits_max=4,
              case_seconds_max=90, fault_outcome_deadline_seconds=20)
FINALITY_SECONDS = 1500


class Timeline:
    """Bound active, waiting and wall time, including the final N08 outage."""

    def __init__(self, start_ms):
        if type(start_ms) is not int or start_ms < 0:
            raise TimelineError("invalid start")
        self.start = self.last = start_ms
        self.waited = 0
        self.phase = "baseline"
        self.measurements = []
        self.failure = None
        self._times = {}
        self._case_start = self._wait_start = None

    def _ensure(self, valid, reason):
        if not valid:
            self.failure = reason
            raise TimelineError(reason)

    def advance(self, now):
        """Check timeouts even if no transaction or packet event arrives."""
        if self.failure:
            raise TimelineError(self.failure)
        self._ensure(type(now) is int and now >= self.last, "non-monotonic clock")
        self.last = now
        wall = now - self.start
        self._ensure(wall <= LIMITS["wall_seconds_max"] * 1000, "wall limit")
        waiting = 0 if self._wait_start is None else now - self._wait_start
        self._ensure(waiting <= FINALITY_SECONDS * 1000, "finality wait limit")
        active = wall - self.waited - waiting
        self._ensure(active <= LIMITS["active_seconds_max"] * 1000, "active limit")
        if self._case_start is not None:
            duration = now - self._case_start
            self._ensure(duration <= LIMITS["case_seconds_max"] * 1000, "case deadline")
            if self.phase == "reject":
                self._ensure(duration <= LIMITS["fault_outcome_deadline_seconds"] * 1000,
                             "first rejection deadline")
        return active

    def _expect(self, now, phase):
        self.advance(now)
        self._ensure(self.phase == phase, "expected " + self.phase)

    def submitted(self, now, case, tx):
        expected = "baseline" if not self.measurements else "next"
        self._expect(now, expected)
        self._ensure(case == tuple(CHANGES)[len(self.measurements)], "wrong change order")
        self._ensure(type(tx) is bytes and len(tx) == 32 and any(tx)
                     and all(tx != m.transaction for m in self.measurements), "transaction id")
        self._times = {"submitted": now}
        self._case, self._tx = case, tx
        self._wait_start = now
        self.phase = "included"

    def included(self, now, tx, block):
        self._expect(now, "included")
        self._ensure(tx == self._tx and type(block) is int and block > 0, "inclusion mismatch")
        if self.measurements:
            self._ensure(block > self.measurements[-1].checkpoint.number, "overlapping changes")
        self._block = block
        self._times["included"] = now
        self.phase = "finalized"

    def finalized(self, now, checkpoint):
        self._expect(now, "finalized")
        self._ensure(type(checkpoint) is Checkpoint and checkpoint.number >= self._block,
                     "wrong finalized checkpoint")
        try:
            checkpoint.encode()
        except (ValueError, TypeError):
            self._ensure(False, "invalid checkpoint")
        self._checkpoint = checkpoint
        self._times["finalized"] = now
        self.phase = "accepted"

    def accepted(self, now, checkpoint):
        self._expect(now, "accepted")
        self._ensure(checkpoint == self._checkpoint, "adapter checkpoint mismatch")
        self._times["accepted"] = now
        self.phase = "observed"

    def _end_wait(self, now):
        self.waited += now - self._wait_start
        self._wait_start = None

    def observed(self, now, checkpoint):
        self._expect(now, "observed")
        self._ensure(checkpoint == self._checkpoint, "relay checkpoint mismatch")
        self._times["observed"] = now
        self._end_wait(now)
        self._case_start = now
        self.phase = "reject"

    def rejected(self, now, *, node, kind, reason, checkpoint):
        self._expect(now, "reject")
        self._ensure(node == "R" and (kind, reason) == CHANGES[self._case]
                     and checkpoint == self._checkpoint, "wrong refusal")
        record = Measurement(self._case, self._tx, checkpoint, **self._times, rejected=now)
        self.measurements.append(record)
        self.phase = "close"
        return record

    def close_case(self, now, *, forbidden_frames):
        self._expect(now, "close")
        self._ensure(type(forbidden_frames) is int and forbidden_frames == 0, "forbidden forwarding")
        self._case_start = None
        self.phase = "outage" if len(self.measurements) == len(CHANGES) else "next"

    def barrier(self, now, *, last_checkpoint, utc):
        self._expect(now, "outage")
        self._ensure(type(last_checkpoint) is Checkpoint and type(utc) is int
                     and -5 <= utc - last_checkpoint.timestamp <= 1800, "invalid outage baseline")
        previous = self.measurements[-1].checkpoint
        self._ensure(last_checkpoint.number > previous.number or last_checkpoint == previous,
                     "outage checkpoint rollback")
        self._wait_start = now
        self._header_time = last_checkpoint.timestamp
        self._barrier_utc = utc
        self.phase = "unavailable"

    def outage_result(self, now, *, utc, reason, emitted_frames):
        self.advance(now)
        self._ensure(self.phase in ("unavailable", "stale"), "unexpected outage result")
        self._ensure(type(utc) is int and abs((utc - self._barrier_utc) * 1000
                                              - (now - self._wait_start)) <= 5000, "outage clock")
        self._ensure(type(emitted_frames) is int and emitted_frames == 0, "outage traffic")
        age = utc - self._header_time
        if self.phase == "unavailable":
            self._ensure(reason == "STATE_UNAVAILABLE" and -5 <= age <= 1800, "first outage read")
            self.phase = "stale"
        else:
            self._ensure(reason == "STATE_STALE" and age > 1800, "state did not expire")
            self._end_wait(now)
            self.phase = "finished"
