"""Reconcile STREAM-014 sender and receiver clocks with validated bulk groups."""
import re

from audit_bulk import ACK, BATCH, CHUNK, DATA, EXTENDED, GRANT, TOTAL, require


SLACK = 150_000


def same(event, **fields):
    # All fields here are scalars. In particular, True cannot stand for 1.
    require(event.keys() == fields.keys() and all(type(event[k]) is type(v) and event[k] == v
            for k, v in fields.items()), "unexpected " + fields.get("op", "terminal") + " event")


def hex_bytes(value, size):
    return type(value) is str and len(value) == 2*size and re.fullmatch("[0-9a-f]*", value)


class Clock:
    """Bound one endpoint's unknown start offset using all its observations."""

    def __init__(self, events):
        self.events = iter(events)
        self.at = self.seen = self.lower = 0
        self.upper = SLACK+1

    def follows(self, observer, local):
        # Even an earlier command must fit a tighter bound learned later.
        self.lower = max(self.lower, observer-local)
        require(self.lower <= self.upper, "inconsistent clock offset")

    def tick(self, at, seen, after):
        require(type(at) is int and type(seen) is int and self.at <= at and self.seen <= seen
                and 0 <= seen-at <= SLACK, "clock order or reporting delay")
        self.at, self.seen = at, seen
        self.upper = min(self.upper, seen-at+1)
        self.follows(after, at)

    def done(self):
        require(not list(self.events), "trailing event")


class Sender(Clock):
    def event(self, op, *, after=0, **expected):
        event = next(self.events, None)
        require(type(event) is dict, "missing sender event")
        self.tick(event.get("at"), event.get("seen"), after)
        if op == "batch" and "deadline" not in expected:
            last = expected["first"]+BATCH >= TOTAL
            expected["deadline"] = self.at + (5_000_000 if last else 1_000_000)
        same(event, op=op, at=self.at, seen=self.seen, **expected)
        return event


class Receiver(Clock):
    def event(self, op, *, command=False, ack_size=0, **expected):
        event = next(self.events, None)
        require(type(event) is list and len(event) == 3, "missing receiver event")
        sent, seen, reply = event
        require(type(seen) is int and seen >= self.seen and type(reply) is dict,
                "receiver observation")
        if command:
            require(type(sent) is int and self.seen <= sent <= seen, "receiver command")
        else:
            require(sent is None, "unexpected receiver command")
        if op == "done":
            same(reply, done=True)
            self.seen = seen
            self.done()
            return
        self.tick(reply.get("at"), seen, sent if command else 0)
        if op == "data":
            # The caller matches these bytes to hop zero or the lost submission.
            require(hex_bytes(reply.get("ack"), ack_size), "receiver ACK shape")
            expected["ack"] = reply["ack"]
        elif op == "sealed":
            expected["limit"] = self.at+7_000_000
        same(reply, op=op, at=self.at, **expected)
        return sent


def renew(rx, tx, timing):
    sent = rx.event("granted", command=True, lane=1, until=EXTENDED)
    require(type(timing["renewed"]) is int and sent == timing["renewed"]
            and timing["stopped"] < sent and 2_500_000 <= sent <= 3_150_000, "refresh dispatch")
    tx.event("granted", after=rx.seen, lane=1, until=EXTENDED)
    require(sent < tx.seen and rx.seen <= tx.seen, "grant order")
    for clock in (rx, tx):
        require(clock.at < GRANT and EXTENDED-clock.at <= 4_500_000, "grant lifetime")


def verify(row, groups):
    """Check each endpoint in its own time and cross-check each handoff."""
    require(type(row) is dict and type(row.get("source")) is int and row["source"] in (1, 2)
            and row.get("fault") in ("prefix7", "final") and hex_bytes(row.get("sha256"), 32),
            "trial identity")
    final = row["fault"] == "final"
    cut = 40_960 if final else 20_480
    timing = row.get("timing")
    require(type(timing) is dict and timing.keys() == {"events", "stopped", "renewed", "finished"}
            and type(timing["stopped"]) is int and type(timing["finished"]) is int
            and (final or timing["renewed"] is None), "timing fields")
    require(type(timing["events"]) is list and len(timing["events"]) == (12 if final else 11)
            and type(row.get("receiver")) is list and len(row["receiver"]) == (40 if final else 43)
            and type(row.get("exit_us")) is int, "endpoint events")
    require(type(groups) is list and len(groups) == (41 if final else 46), "group count")
    tx, rx = Sender(timing["events"]), Receiver(row["receiver"])
    frames = iter(groups)
    stopped = timing["stopped"]
    frontier = previous = 0
    grant = GRANT
    seal_limit = None

    for first in range(0, TOTAL, BATCH):
        end = min(first+BATCH, TOTAL)
        lanes = (0, 1) if first == cut else (int(first > cut),)
        for lane in lanes:
            retry = first == cut and lane == 1
            interrupted = first == cut and lane == 0
            if retry:
                deadline = initial["at"] + (7_000_000 if final else 2_000_000)
                tx.event("batch", after=stopped+1, lane=lane, first=first, deadline=deadline)
                require(stopped < tx.seen and initial["deadline"] <= tx.at < deadline, "retry time")
                wait = tx.at-initial["at"]
            else:
                initial = tx.event("batch", lane=lane, first=first)
                deadline = initial["deadline"]
            require(tx.at < grant, "sender grant")
            # The lost submission never reached the first link.
            stop = 29_440 if interrupted and not final else end
            for pos in range(first, stop, CHUNK):
                start, ingress = group(frames, lane, DATA, first, pos)
                require(tx.seen < start and previous <= start <= ingress < grant, "DATA ingress")
                cursor = pos+CHUNK
                repeat = pos < frontier
                frontier = max(frontier, cursor)
                size = 0 if cursor != end else (170 if end == TOTAL else 138)
                sent = rx.event("data", command=True, ack_size=size, lane=lane, p=cursor,
                                f=frontier, matches=int(repeat))
                require(ingress <= sent <= ingress+SLACK and rx.at < grant, "DATA dispatch or grant")
                if cursor == TOTAL and lane == 0:
                    rx.event("sealed")
                    seal_limit = rx.at+7_000_000
                previous = rx.seen

            if interrupted:
                require(ingress < stopped < GRANT and previous <= stopped, "loss order")
                tx.follows(stopped+1, deadline)
                if final:
                    renew(rx, tx, timing)
                    grant = EXTENDED
                    previous = rx.seen
                continue

            if end == TOTAL:
                rx.event("closed", reason="retry", partial=False)
                require(rx.at < grant and (seal_limit is None or rx.at < seal_limit),
                        "receiver closed after cutoff")
                rx.event("done")
                require(rx.seen <= row["exit_us"] <= rx.seen+SLACK, "receiver exit")
                previous = row["exit_us"]
            start, ingress = group(frames, lane, ACK, first, end)
            require(previous <= start <= ingress < grant, "ACK ingress")
            tx.event("accepted", after=ingress, end=end, digest=row["sha256"] if end == TOTAL else "")
            require(ingress < tx.seen and tx.at < min(deadline, grant), "ACK acceptance")
            if retry:
                recovery = tx.at-initial["at"]
            previous = ingress

    tx.done()
    require(not list(frames), "trailing group")
    require(tx.seen < timing["finished"] <= 20_000_000, "sender completion")
    return dict(wait_us=wait, recovery_us=recovery, grant_left_us=grant-tx.at)


def group(frames, lane, kind, first, pos):
    row = next(frames, None)
    require(type(row) is list and len(row) == 6 and all(type(n) is int for n in row)
            and row[:4] == [lane, kind, first, pos], "unexpected ingress group")
    return row[4:]
