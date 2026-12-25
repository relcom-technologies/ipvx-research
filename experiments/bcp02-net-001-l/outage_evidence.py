"""Keep the N08 outcome on disk. The 53-row registry journal ends with N06.

N08 gets its own one-use file whose first row names the hash of that closed
journal. A row is synchronized before the timeline judges it, so a wrong first
answer, a failed cleanup or a stopped process cannot erase an observation.
The answers come from the publisher and the three ports. Drop counters, rules
and reachability come from the stand. A row records them and proves no capture.
"""
from hashlib import sha256
import json
import os

from bcp.wire import Checkpoint, Reader, Reject
from decision import _create, check_copy
from delivery_evidence import receivers
from review import encode, need, unique
from timeline import Timeline, TimelineError

COUNTERS = ("blocked_packets", "emitted_frames", "replacement_ids")
REACHABLE = ("execution_reachable", "consensus_reachable")
COMMON = {"event", "sequence", "previous", "at_ms", "utc"}
READ = COMMON | {"answers", "forced_reads", *COUNTERS}
# In order. Cleanup may follow any of the first three rows and is always the last one.
FIELDS = dict(baseline=COMMON | {"journal", "start_ms", "checkpoint", "answers", "rules"},
              required=READ, expired=READ, restored=COMMON | {"rules", *REACHABLE})
NODES = {"A", "R", "B"}
ANSWERS = dict(baseline=NODES, required=NODES | {"reader"}, expired=NODES, restored=set())


def checkpoint(value):
    if value is None:
        return None
    reader = Reader(bytes.fromhex(value))
    point = Checkpoint.read(reader)
    reader.done()
    return point


def judge(run, row):
    """The live run and a later reviewer apply the same rule to the same stored row."""
    at, event = row["at_ms"], row["event"]
    if event in ("baseline", "restored"):
        rules = None if row["rules"] is None else bytes.fromhex(row["rules"])
    if event == "restored":
        run.restored(at, rules_after=rules, **{k: row[k] for k in REACHABLE})
        return
    answers = set(row["answers"].values())
    if event == "baseline":
        run.barrier(at, last_checkpoint=checkpoint(row["checkpoint"]), utc=row["utc"],
                    rules_before=rules, reader_ready=answers == {"AVAILABLE"})
        return
    run.outage_result(at, utc=row["utc"], reason=answers.pop() if len(answers) == 1 else "UNEQUAL",
                      forced_reads=row["forced_reads"], **{k: row[k] for k in COUNTERS})


class OutageEvidence:
    """One baseline, one forced read, one expiry and one cleanup observation. No retry."""

    def __init__(self, directory, delivery, *, ports, selection):
        need(not delivery.failed and delivery.pending is None and delivery.timeline.phase == "outage",
             "unfinished changes")
        receivers(ports, delivery.publisher)
        self.run, self.publisher = delivery.timeline, delivery.publisher
        self.now_ms, self.utc = delivery.now_ms, delivery.utc
        self.ports, self.selection = ports, selection
        self.journal = delivery.slot.tip
        self.tip = bytes(32)
        self._rows = 0
        self._next = "baseline"
        # Claim the file before anyone touches the firewall. Never reopen it.
        self._fd = _create(directory, "n08-" + self.journal.hex()[:32])

    def close(self):
        fd, self._fd = self._fd, None
        if fd is not None:
            os.close(fd)

    def _step(self, event):
        need(self._next == event and self.run.failure is None and self._fd is not None,
             "unexpected " + event)
        self._next = None  # an exception from here on leaves only the cleanup

    def _answers(self):
        answers, points = {}, set()
        for name in ("R", "A", "B"):
            try:
                bundle = self.ports[name].read(self.selection, now=self.utc(), clock_trusted=True)
            except Reject as err:
                answers[name] = err.code
            else:
                answers[name] = "AVAILABLE"
                points.add(bundle.view.latest.checkpoint)
        return answers, points

    def _clock(self):
        return dict(at_ms=self.now_ms(), utc=self.utc())

    def _keep(self, event, **fields):
        row = dict(fields, event=event, sequence=self._rows, previous=self.tip.hex())
        try:
            need(self._fd is not None, "closed N08 record")
            raw = encode(row) + b"\n"
            need(os.write(self._fd, raw) == len(raw), "short write")
            os.fsync(self._fd)
            self.tip, self._rows = sha256(raw).digest(), self._rows + 1
        except BaseException:
            self.close()
            raise
        finally:
            # A disk fault stops the run, but the result still reaches the timeline.
            judge(self.run, row)

    def baseline(self, *, rules):
        """Before the firewall changes: all three nodes must serve one fresh checkpoint."""
        self._step("baseline")
        answers, points = self._answers()
        self._published = self.publisher.publication_number
        self._keep("baseline", **self._clock(), journal=self.journal.hex(), start_ms=self.run.start,
                   checkpoint=points.pop().encode().hex() if len(points) == 1 else None,
                   answers=answers, rules=known_rules(rules))
        self._next = "required"

    def required(self, counters):
        """The only forced read behind the barrier, then the local answer at every node."""
        self._step("required")
        try:
            self.publisher.poll(clock_trusted=True, barrier=True)
        except Reject as err:
            answer = err.code
        else:
            answer = "AVAILABLE"
        self._observe("required", counters, reader=answer)
        self._next = "expired"

    def expired(self, counters):
        """No new read. The retained checkpoint itself must be older than 1800 s."""
        self._step("expired")
        self._observe("expired", counters)

    def _observe(self, event, counters, **answers):
        """Counters are cumulative since the barrier and exclude independent probes."""
        answers.update(self._answers()[0])
        clock, counted = self._clock(), None
        try:
            counted = counters()
        finally:
            # Keep the answer even if the stand cannot report its counters.
            counted = counted if type(counted) is dict else {}
            self._keep(event, **clock, answers=answers,
                       forced_reads=self.publisher.publication_number - self._published,
                       **{k: counted[k] if type(counted.get(k)) is int else None for k in COUNTERS})

    def restored(self, *, rules, execution_reachable, consensus_reachable):
        """One cleanup observation, also after a failed or unfinished step. Success never erases a failure."""
        need(self._rows and self.run.recovery is None, "unexpected cleanup")
        self._next = None
        reached = dict(zip(REACHABLE, (execution_reachable, consensus_reachable), strict=True))
        try:
            self._keep("restored", **self._clock(), rules=known_rules(rules),
                       **{k: v if type(v) is bool else None for k, v in reached.items()})
        finally:
            self.close()


def known_rules(value):
    return value.hex() if type(value) is bytes and len(value) == 32 else None


def changes(start_ms, reports):
    """Rebuild the clock and its budgets from the N07b, N07a and N06 reports."""
    run = Timeline(start_ms)
    for report in reports:
        d = json.loads(report, object_pairs_hook=unique)
        tx, point = bytes.fromhex(d["transaction"]), checkpoint(d["checkpoint"])
        run.submitted(d["submitted_ms"], d["stage"], tx)
        run.included(d["included_ms"], tx, d["inclusion_height"])
        run.finalized(d["finalized_ms"], point)
        run.accepted(d["accepted_ms"], point)
        run.observed(d["observed_ms"], point)
        run.rejected(d["rejected_ms"], node="R", kind=d["kind"], reason=d["reason"], checkpoint=point)
        run.close_case(d["closed_ms"], forbidden_frames=d["forbidden_frames"])
    return run


def review_outage(raw, tip, *, journal, journal_tip, reports):
    """Recompute N08 from retained bytes. Run audit() separately for the registry calls.

    Every N08 row is judged again after the three recorded changes. The result
    restates recorded observations. It is not a verdict on the stand, whose
    captures and firewall state need their own evidence.
    """
    closed = check_copy(journal, journal_tip)
    need((closed[-1]["event"], closed[-1].get("stage")) == ("observed", "N06")
         and [row["evidence"] for row in closed if row["event"] == "observed"]
         == [sha256(report).hexdigest() for report in reports], "delivery reports")
    rows = check_copy(raw, tip)
    events = [row.get("event") for row in rows]
    steps = events[:-1] if events[-1] == "restored" else events
    need(1 <= len(steps) <= 3 and steps == list(FIELDS)[:len(steps)]
         and all(set(row) == FIELDS[row["event"]] and set(row.get("answers", ())) == ANSWERS[row["event"]]
                 for row in rows)
         and rows[0]["journal"] == journal_tip.hex(), "N08 rows")
    run = changes(rows[0]["start_ms"], reports[1:])
    for row in rows:
        need(run.failure is None or row["event"] == "restored", "row after a failure")
        try:
            judge(run, row)
        except TimelineError:
            need(run.failure is not None, "unexplained N08 row")
    return dict(phase=run.phase, failure=run.failure,
                first_answer=rows[1]["answers"]["reader"] if len(steps) > 1 else None,
                recovery_verified=None if run.recovery is None else run.recovery.verified)
