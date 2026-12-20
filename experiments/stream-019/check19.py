"""Closed-form STREAM-019 accounting. No sender, receiver or packet replay."""
from collections import Counter
from itertools import product
import json
import sys


SHORT, LARGE = 706_561, 1_000_000_000
SERIES = {
    "short": (SHORT, (1, 2)),
    "large": (LARGE, (1, 2)),
    "large-1": (LARGE, (1,)),
    "large-2": (LARGE, (2,)),
}
FAULTS = {SHORT: ("control", "loss", "revoked", "unavailable", "ack"),
          LARGE: ("control", "loss")}
# Short object independently generated from STREAM-007 replay.md (see test).
# The billion-byte digest is the published value in STREAM-007 plan.md.
DIGESTS = {SHORT: "92247e3fb2be791d972786d5b8e2781b99e378fbdd46c4fe9df615d60034d73a",
           LARGE: "1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f"}
CHUNK = 1_280
BATCH = 8 * CHUNK
PREFIX = 7 * CHUNK
GUARD = 178_000_000
TIMEOUT = 1_000_000
LINE_LIMIT = 4096


def _count(length, unit):
    return (length + unit - 1) // unit


def _wire(payload):
    return _count((138 + payload) * 8, 250)


def _charge(length, wait_us, final):
    """One group, with DATA and ACK lengths rounded per frame."""
    whole, tail = divmod(length, CHUNK)
    data = whole * _wire(CHUNK) + (_wire(tail) if tail else 0)
    replies = _count(length, BATCH) * _wire(0)
    return wait_us + data + replies + (_wire(32) - _wire(0) if final else 0)


def expected(source, width, wait_us, size, fault):
    """Compute one scheduled record using the two predeclared object sizes."""
    if (any(type(v) is not int for v in (source, width, wait_us, size))
            or source not in (1, 2) or width not in (1, 16, 32)
            or wait_us not in (1_000, 25_000) or size not in FAULTS
            or type(fault) is not str or fault not in FAULTS[size]):
        raise ValueError("outside the STREAM-019 series")
    span = width * BATCH
    regular = _charge(span, wait_us, False)
    before_last, tail = divmod(size - 1, span)
    final = _charge(tail + 1, wait_us, True)
    middle = (size // 2) // span
    cut = refusal = switches = discarded = 0
    extra_us = extra_groups = extra_sent = extra_delivered = extra_replies = 0
    budget = GUARD - 1

    # In both series the middle group is full. Charge an interrupted group
    # separately, leaving only ordinary groups to fit in the remaining time.
    # In the longest width-one schedule even the fault is out of reach.
    if fault in ("loss", "revoked", "unavailable") and (middle + 1) * regular <= budget:
        cut = middle * span
        extra_groups, extra_us = 1, regular
        extra_sent, extra_delivered = span // CHUNK, 7
        discarded = extra_sent - extra_delivered
        if fault == "loss":
            extra_us += TIMEOUT
            budget -= extra_us
            switches = 1
        else:
            refusal = 5 if fault == "revoked" else 4
            budget = middle * regular

    full = min(before_last, budget // regular)
    finished = full == before_last and full * regular + final <= budget
    groups = full + int(finished)
    elapsed = full * regular + (final if finished else 0)
    confirmed = size if finished else full * span
    stored = confirmed
    duplicate = 0
    if extra_delivered:
        stored = max(confirmed, cut + PREFIX)
        duplicate = confirmed + PREFIX - stored

    # ACK loss occurs only on the short object. The receiver already has
    # every byte. Only its last batch is charged a second time.
    if fault == "ack":
        cut = ((size - 1) // BATCH) * BATCH
        duplicate = size - cut
        extra_groups = extra_replies = switches = 1
        extra_sent = extra_delivered = _count(duplicate, CHUNK)
        extra_us = TIMEOUT + _charge(duplicate, wait_us, True)

    elapsed += extra_us
    accepted = _count(confirmed, BATCH)
    frames = _count(confirmed, CHUNK)
    result = fault if refusal else ("complete" if finished else "guard")
    return dict(source=source, width=width, wait_us=wait_us, bytes=size, fault=fault,
                result=result, scheduled_us=elapsed, groups=groups + extra_groups,
                peak=span, sent=frames + extra_sent, delivered=frames + extra_delivered,
                replies=accepted + extra_replies, accepted=accepted, stored=stored,
                confirmed=confirmed, duplicate=duplicate, switches=switches, cut=cut,
                discarded=discarded, refusal=refusal, renewals=elapsed // 3_000_000,
                digest=DIGESTS[size] if finished else "")


def _unique(pairs):
    row = dict(pairs)
    if len(pairs) != len(row):
        raise ValueError("duplicate member")
    return row


def check(series, stream):
    """Verify a complete binary JSON Lines stream in the planned order."""
    size, sources = SERIES[series]
    counts = Counter()
    cases = product(sources, (1, 16, 32), (1_000, 25_000), FAULTS[size])
    for line, (source, width, wait_us, fault) in enumerate(cases, 1):
        raw = stream.readline(LINE_LIMIT + 1)
        if len(raw) > LINE_LIMIT or not raw.endswith(b"\n"):
            raise ValueError(f"line {line}: missing, oversized or unterminated record")
        try:
            row = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        except (ValueError, RecursionError) as err:
            raise ValueError(f"line {line}: invalid JSON record") from err
        want = expected(source, width, wait_us, size, fault)
        if type(row) is not dict or row.keys() != want.keys():
            raise ValueError(f"line {line}: wrong record fields")
        for key, value in want.items():
            if type(row[key]) is not type(value) or row[key] != value:
                raise ValueError(f"line {line}: unexpected {key}")
        counts[want["result"]] += 1
    if stream.read(1):
        raise ValueError("trailing data after series")
    return dict(series=series, checked=sum(counts.values()), outcomes=dict(counts))


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in SERIES:
        sys.exit("usage: check19.py " + "|".join(SERIES) + " FILE")
    try:
        with open(sys.argv[2], "rb") as records:
            report = check(sys.argv[1], records)
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
    print(json.dumps(report, sort_keys=True))
