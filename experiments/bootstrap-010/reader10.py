"""Offline IXR1 reader using the existing BOOTSTRAP receiver and local pins."""
from contextlib import closing
from pathlib import Path
import sqlite3
from struct import Struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"bootstrap-003"))
from provision import parse
from bootstrap import BODY, DOMAIN, Pins, Port, digest, require
from link_record import UPDATE, accept
from network import EPOCH, LABELS, RECORD, commitment, owner, prove, registry

LIMIT = 16384
EVENT = Struct(">BHHH")
H1, H2, PARTIAL = 1003, 939, 938


def _parse(raw):
    require(type(raw) is bytes and 319 <= len(raw) <= LIMIT and raw[:4] == b"IXR1", "header")
    pins = parse(raw[4:316])
    relay, source, count = raw[316:319]
    require(relay in (3, 4) and source in (1, 2) and 2 <= count <= 12, "roles or count")
    cursor, lower, upper = 319, 0, 0
    updates = []
    for i in range(count):
        require(cursor+EVENT.size <= len(raw), "event")
        op, lo, hi, size = EVENT.unpack_from(raw, cursor)
        cursor += EVENT.size
        require(lower <= lo <= hi <= 12000 and upper <= hi, "clock")
        lower, upper = lo, hi
        require(cursor+size <= len(raw), "frame")
        if i == count-1:
            require(op == 3 and size == 0, "check")
        else:
            if i == 0:
                require(op == 1 and hi == 0 and size == H1, "hold")
            else:
                require(op == 2 and (size == H1 or (size in (H2, PARTIAL) and hi >= 4000)), "update")
            updates.append((hi, raw[cursor:cursor+size]))
        cursor += size
    require(cursor == len(raw), "trailing bytes")
    return pins, relay, updates, lower, upper


def _expected(pins, initial):
    """Derive both proofs and all allowed signed bodies from the pinned pairs."""
    pairs = initial[-556:-300]
    require(tuple(digest(pairs[i:i+64]) for i in range(0, 256, 64)) == pins.devices, "device pins")
    devices = tuple(pairs[i:i+32] for i in range(0, 256, 32))
    require(all(map(any, devices)) and len(set(pins.witnesses+devices)) == 12, "public keys")
    rows = [[devices[i].hex(), devices[i+1].hex()] for i in range(0, 8, 2)]
    leaves = {label: RECORD.pack(1, EPOCH, EPOCH+300, n.to_bytes(32, "big"), owner(n), 1)
              for n, label in LABELS.items()}
    (root, one), (other, two) = [
        prove(leaves, label, profile=pins.profile, namespace=pins.namespace) for label in leaves]
    require(root == other and len(one) == len(two) == 150, "name proofs")

    def body(height, timestamp, prior, withdrawn):
        state = commitment(registry(rows, withdrawn))
        return BODY.pack(b"IXB1", pins.profile, height, timestamp, prior, state, pins.namespace, root)

    first = body(1, EPOCH, pins.start, None)
    prior = digest(DOMAIN+first)
    return pairs+one+two, (first, body(2, EPOCH+4, prior, [1, 2]), body(2, EPOCH+4, prior, [2, 1]))


def read(raw: bytes) -> bytes:
    pins, relay, updates, lower, upper = _parse(raw)
    initial = updates[0][1]
    support, bodies = _expected(pins, initial)
    trust = Pins(pins.profile, 0, pins.start, pins.witnesses)
    selector, refused, complete = 0, 0, False
    # The H1-only port validates even refused rollbacks in full. The second
    # port follows the actual chain and rejects conflicting H2 identities.
    with tempfile.TemporaryDirectory() as work, \
            closing(Port(Path(work)/"first", trust, provision=True)) as first, \
            closing(Port(Path(work)/"tip", trust, provision=True)) as tip:
        for i, (hi, frame) in enumerate(updates):
            old, partial = len(frame) == H1, len(frame) == PARTIAL
            if partial:
                # The missing byte is known from verified H1. Use it only to
                # check this prefix. It cannot confer complete support.
                frame += initial[-1:]
            _, _, policy, _ = UPDATE.unpack_from(frame, 14)
            require(policy in ((0,) if old else (1, 2)) and frame.endswith(support), "support")
            bundle = accept(first if old else tip, relay, frame, now=EPOCH+hi//1000,
                            trusted=True, namespace=pins.namespace)
            record = bytes.fromhex(bundle["record"])
            require(record[:BODY.size] == bodies[policy], "signed body")
            require(record[BODY.size].bit_count() == (4 if old else 3), "votes")
            if i == 0:
                tip.receive(record, now=EPOCH, trusted=True)
            elif old:
                refused += int(selector != 0)
            else:
                selector = policy
                complete = complete or not partial

    # A change of height invalidates the queued binding in either direction.
    height, signed = (2, 4000) if selector else (1, 0)
    if lower < signed or (selector and not complete):
        return bytes((height, refused, 3, 0))
    if upper >= signed+4500:
        return bytes((height, refused, 2, 0))
    return bytes((height, refused, height-1, 3 ^ selector))


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 1, "arguments")
        result = read(sys.stdin.buffer.read(LIMIT+1))
    except (ValueError, OSError, sqlite3.Error):
        sys.exit("REJECT")
    sys.stdout.buffer.write(result)
