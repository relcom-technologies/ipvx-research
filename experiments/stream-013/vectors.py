"""Generate STREAM-013 inputs and hand-selected decisions without either ranker."""

from hashlib import sha256
import json
from pathlib import Path
import struct


HERE = Path(__file__).resolve().parent
MAX32 = 2**32 - 1
TOP = 2**255


def offer(*via, mask=3, cost=1, edges=None, session=0, source=1, destination=2):
    nodes = (source, *via, destination)
    hops = len(nodes) - 1
    if edges is None:
        edges = [(0, 0)] * hops
    if len(edges) != hops:
        raise ValueError("one rule and version per edge")
    return (struct.pack(">BQB", mask, cost, hops)
            + b"".join(n.to_bytes(32, "big") for n in nodes)
            + b"".join(rule.to_bytes(32, "big") + version.to_bytes(8, "big")
                       for rule, version in edges)
            + session.to_bytes(32, "big"))


def document(*records):
    return struct.pack(">H", len(records)) + b"".join(records)


def pair(primary, backup):
    return struct.pack(">BHH", 1, primary, backup)


def cases():
    """Each result is literal. None denotes malformed input, zero means no pair."""
    direct, a, b = offer(), offer(3), offer(4)
    yield document(), b"\x00"
    yield document(direct), b"\x00"
    yield document(direct, offer(session=1), offer(edges=[(1, 0)])), b"\x00"
    yield document(offer(5, 6, 7), offer(4, 5)), b"\x00"
    yield document(offer(3, mask=1), offer(4, mask=1)), b"\x00"

    # Mask 1 can lead, but cannot take the longer phase 2 receipt.
    yield document(a, offer(4, mask=1, cost=2)), pair(1, 0)
    yield document(offer(3, mask=1, cost=0), offer(4, mask=1), offer(5, cost=2)), pair(0, 2)
    yield document(offer(mask=1, cost=0), a, b), pair(0, 1)
    yield document(a, direct), pair(1, 0)
    yield document(offer(cost=2), a), pair(1, 0)

    # The cheapest route intersects both others. Keep the original indices.
    blocked = offer(3, 4, cost=0)
    yield document(blocked, a, b), pair(1, 2)
    yield document(blocked, b, a), pair(2, 1)
    yield document(a, blocked, b), pair(0, 2)
    yield document(a, b, blocked), pair(0, 1)
    yield document(b, blocked, a), pair(2, 0)
    yield document(b, a, blocked), pair(1, 0)
    # Once a partner exists, primary rank wins over total pair cost.
    yield document(a, blocked, b, offer(5, cost=99)), pair(1, 3)

    # Exercise unsigned comparisons, including values above a 32-bit cost.
    yield document(offer(3, cost=MAX32 + 1), offer(4, cost=MAX32)), pair(1, 0)
    yield document(offer(3, 4, 5, 6, 7, 8, cost=7 * MAX32), direct), pair(1, 0)
    yield document(offer(TOP, source=2*TOP-1), offer(TOP-1, source=2*TOP-1)), pair(1, 0)
    yield document(offer(TOP+9, destination=2*TOP-1), offer(TOP+8, destination=2*TOP-1)), pair(1, 0)
    yield document(offer(3, 4), offer(5)), pair(1, 0)
    yield document(offer(3, 5), offer(3, 4), offer(6, cost=2)), pair(1, 2)

    # The first differing (rule, version) wins, then the whole session.
    yield document(offer(3, edges=[(TOP, 0), (0, 0)]),
                   offer(3, edges=[(TOP-1, 0), (0, 0)]), b), pair(1, 2)
    yield document(offer(3, edges=[(1, 2**63), (0, 0)]),
                   offer(3, edges=[(1, 2**63-1), (2*TOP-1, 0)]), b), pair(1, 2)
    yield document(offer(3, edges=[(7, 0), (1, 2**64-1)]),
                   offer(3, edges=[(7, 0), (1, 2**64-2)], session=1), b), pair(1, 2)
    yield document(offer(3, session=TOP), offer(3, session=TOP-1), b), pair(1, 2)
    yield document(offer(3, session=TOP+3), offer(3, session=TOP+2), b), pair(1, 2)

    # Reject the entire document even after an apparently usable pair.
    for repeated in (a, offer(3, cost=2), offer(3, mask=1)):
        yield document(a, b, repeated), None
    for malformed in (offer(0), offer(source=0), offer(destination=0), offer(3, 3),
                      offer(1), offer(2), offer(source=5), offer(destination=5),
                      offer(3, 4, 5, 6, 7, 8, 9), offer(cost=MAX32+1),
                      offer(3, 4, 5, 6, 7, 8, cost=7*MAX32+1), offer(cost=2**64-1),
                      offer(mask=0), offer(mask=2), offer(mask=4), offer(mask=255)):
        yield document(offer(10, 11), malformed), None
    # Zero hops with the exact would-be layout for one node and no edges.
    yield document(struct.pack(">BQB", 3, 0, 0) + (1).to_bytes(32, "big") + bytes(32)), None
    for raw in (b"", b"\x00", b"\x01\x01", b"\xff\xff", document() + direct,
                document(a, b) + b"\x00", document(a, b)[:-1], document(direct)[:11]):
        yield raw, None


def encode(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode("ascii")


def generate():
    inputs, answers = [], []
    for i, (raw, result) in enumerate(cases(), 1):
        inputs.append(dict(id=i, bytes=raw.hex()))
        answers.append(dict(id=i, exit=int(result is None), bytes="" if result is None else result.hex()))
    request = encode(dict(schema="STREAM-013/cases/1", cases=inputs))
    response = encode(dict(schema="STREAM-013/expected/1", cases_sha256=sha256(request).hexdigest(),
                           answers=answers))
    return request, response


if __name__ == "__main__":
    for name, content in zip(("cases.json", "expected.json"), generate(), strict=True):
        (HERE / name).write_bytes(content)
