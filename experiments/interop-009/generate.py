"""Write the public INTEROP-009 sender inputs to stdout without a reference sender."""
from hashlib import sha256, shake_256
import json
import sys


TOTAL = 40_961
BATCH = 10_240
SEED = bytes(range(16))  # INTEROP-008's Python object, whichever device sends it.
DIGEST = sha256(b"".join(
    shake_256(SEED + first.to_bytes(4, "big")).digest(min(BATCH, TOTAL - first))
    for first in range(0, TOTAL, BATCH)
)).hexdigest()
WRONG = DIGEST[:-1] + format(int(DIGEST[-1], 16) ^ 1, "x")


def grant(now, lane, until):
    return dict(op="grant", now=now, lane=lane, until=until)


def send(now):
    return dict(op="send", now=now)


def ack(now, batch, lane=0, digest=DIGEST):
    first = batch * BATCH
    end = min(first + BATCH, TOTAL)
    return dict(op="ack", now=now, lane=lane, first=first, end=end,
                digest=digest if end == TOTAL else "")


def timeout(now):
    return dict(op="timeout", now=now)


def finish(now):
    return dict(op="finish", now=now)


def series(start=0, stop=5, lane=0, now=1_000):
    events = []
    for batch in range(start, stop):
        events.extend([send(now), ack(now + 1, batch, lane)])
        now += 1_000
    return events


def histories():
    # 1–2. Ordinary delivery and an entire transfer within one clock tick.
    yield series()
    yield [event for i in range(5) for event in (send(0), ack(0, i))]

    # 3–10 and 11–18. Isolate the same eight boundaries on the middle and
    # final batches. Renew the relevant grant independently of the wait.
    for batch, wait, limit in ((2, 1_000_000, 2_000_000), (4, 5_000_000, 7_000_000)):
        start = (batch + 1) * 1_000
        switch, stop = start + wait, start + limit
        attempt = series(stop=batch) + [send(start)]
        primary = attempt + ([grant(2_000_000, 0, 6_000_000)] if batch == 4 else [])
        backup = attempt + ([grant(3_000_000, 1, 7_500_000)] if batch == 4 else [])
        # Primary ACK on the last tick, then exactly at the wait boundary.
        yield primary + [ack(switch - 1, batch)] + series(batch + 1, now=switch)
        yield primary + [ack(switch, batch), timeout(switch), send(switch)]
        # Timeout one tick early, then the earliest allowed retry.
        yield backup + [timeout(switch - 1), timeout(switch), send(switch)]
        yield (backup + [timeout(switch), send(switch), ack(switch + 1, batch, 1)]
               + series(batch + 1, lane=1, now=switch + 1_000))
        # Delaying the switch must not move the original recovery limit.
        late = backup + [timeout(switch + 100)]
        yield (late + [send(stop - 1), ack(stop - 1, batch, 1)]
               + series(batch + 1, lane=1, now=stop))
        yield backup + [timeout(stop), send(stop)]
        yield late + [send(stop), ack(stop, batch, 1)]
        yield late + [send(stop - 1), ack(stop, batch, 1), send(stop)]

    # 19–23. No pending batch, more than one outstanding, early close,
    # and a second receipt for an already acknowledged batch.
    yield [timeout(0), send(1)]
    yield [ack(0, 0), send(1)]
    yield [send(0), send(1), ack(2, 0)]
    yield [send(0), finish(1), ack(2, 0)]
    yield [send(0), ack(1, 0), ack(2, 0), send(3)]

    # 24–28. Structurally valid ACKs for a different batch, a different
    # lane or a retry that has not yet been sent.
    yield series(stop=1) + [send(2_000), ack(2_001, 0), ack(2_002, 1)]
    yield [send(0), ack(1, 1), ack(2, 0)]
    yield [send(0), ack(1, 0, 1), ack(2, 0)]
    retry = [send(0), timeout(1_000_000), send(1_000_000)]
    yield retry + [ack(1_000_001, 0), ack(1_000_002, 0, 1)]
    yield [send(0), timeout(1_000_000), ack(1_000_001, 0, 1), send(1_000_002)]

    # 29–32. Final digest conflicts on both lanes, a second timeout,
    # and another send after the file has been acknowledged.
    final = series(stop=4) + [send(5_000)]
    yield final + [ack(5_001, 4, digest=WRONG), ack(5_002, 4)]
    yield final + [grant(2_000_000, 1, 6_000_000), timeout(5_005_000), send(5_005_000),
                   ack(5_005_001, 4, 1, WRONG), ack(5_005_002, 4, 1)]
    yield retry + [timeout(2_000_000), send(2_000_001)]
    yield series() + [send(5_002), grant(5_003, 0, 4_100_000)]

    # 33–38. Maximum grant duration and one tick more, equal and shorter
    # deadlines, then extensions on either side of the exclusive expiry.
    yield [grant(0, 0, 4_500_000)] + series(now=4_000_000)
    yield [grant(0, 0, 4_500_001), send(0)]
    yield [grant(0, 1, 4_000_000), send(0)]
    yield [grant(0, 0, 3_999_999), send(0)]
    yield [grant(3_999_999, 0, 8_000_000)] + series(now=4_000_000)
    yield [grant(4_000_000, 0, 8_000_000), send(4_000_001)]

    # 39–43. Expiry at send, primary ACK, timeout, retry send and retry ACK.
    yield [send(4_000_000), ack(4_000_001, 0)]
    yield [send(3_999_999), ack(4_000_000, 0), send(4_000_001)]
    yield [grant(2_000_000, 0, 6_000_000), send(3_000_000), timeout(4_000_000),
           send(4_000_001)]
    pending = [send(2_500_000), timeout(3_500_000)]
    yield pending + [send(4_000_000), ack(4_000_001, 0, 1)]
    yield pending + [send(3_999_999), ack(4_000_000, 0, 1), send(4_000_001)]

    # 44–48. Losing the primary grant does not cancel the alternate.
    # Check delayed renewal, clock regression on ACK and across lanes,
    # then renew the active alternate between consecutive batches.
    yield ([grant(2_000_000, 1, 6_000_000), send(3_000_000), timeout(4_000_000)]
           + series(lane=1, now=4_000_000))
    yield [grant(2_000_000, 1, 6_000_000), grant(6_000_001, 1, 7_000_000), send(6_000_002)]
    yield [send(10), ack(9, 0), ack(11, 0)]
    yield [grant(100, 0, 4_200_000), grant(99, 1, 4_200_000), send(101)]
    yield (retry + [ack(1_000_001, 0, 1), grant(2_000_000, 1, 6_000_000)]
           + series(1, lane=1, now=4_000_000))

    # 49–50. Reach the absolute horizon through uninterrupted extensions.
    # The last pair differs only in the requested expiry, by one tick.
    renewals = []
    until = 4_000_000
    for _ in range(41):
        now = until - 1
        until = now + 4_500_000
        renewals.append(grant(now, 0, until))
    for horizon in (190_000_000, 190_000_001):
        yield renewals + [grant(until - 1, 0, horizon)] + series(now=until)


def main():
    cases = []
    for ident, events in enumerate(histories(), 1):
        # Even a failed history continues through a final close attempt.
        cases.append(dict(id=ident, events=events + [finish(events[-1]["now"] + 1)]))
    inputs = dict(schema=1, total=TOTAL, sha256=DIGEST, cases=cases)
    sys.stdout.buffer.write((json.dumps(inputs, separators=(",", ":")) + "\n").encode())


if __name__ == "__main__":
    main()
