"""Build the portable IXT3 exercise from a verified BOOTSTRAP-013 recording."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from steps13 import STEPS
from worker13 import evaluate, require

ROOT = Path(__file__).resolve().parent/"evidence"


def controls(raw):
    """Use one authentic exact H2 round per path as the base for boundary cases."""
    header, body = raw[:201], raw[208:]
    replies = [body[i:i+102] for i in range(0, 408, 102)]

    def frame(order=(0, 1, 2, 3), rtt=0, age=0, floor=3000):
        timing = pack(">HHHB", rtt, age, floor, len(order))
        return header+timing+b"".join(replies[i] for i in order)

    # Six complete rounds exercise reordering, omission and inclusive limits.
    yield frame((3, 0, 1)), True
    yield frame((3, 2, 1, 0), rtt=250), True
    yield frame(age=5000, floor=8000), True
    yield frame((2, 1, 3), rtt=250, age=5000), True
    yield frame(age=1, floor=3001), True
    yield frame((0, 2, 3), rtt=1), True
    yield frame(rtt=251), False
    yield frame(age=5001), False
    yield frame(floor=3001), False
    yield frame(age=5000, floor=8001), False
    yield frame((0, 1, 1)), False
    yield frame((0, 1, 2, 2)), False
    yield raw[:-1], False
    yield raw+b"\0", False
    yield header[:4]+header[36:68]+raw[36:], False
    yield header[:4]+bytes(32)+raw[36:], False
    yield header[:169]+bytes(32)+raw[201:], False
    yield raw[:168]+bytes([7-raw[168]])+raw[169:], False
    yield raw[:207]+b"\x03"+body, False
    yield raw[:208]+body[:-1]+bytes([body[-1] ^ 1]), False


def cases():
    batch = {}
    for source in (1, 2):
        doc = json.loads((ROOT/f"chain-{source}.json").read_bytes())
        pins = bytes.fromhex(doc["clock_keys"])
        for relay in (3, 4):
            path = json.loads((ROOT/f"{source}-{relay}.json").read_bytes())
            floor = 0
            for event, step in zip(path["events"], STEPS, strict=True):
                ex = event["exchange"]
                if ex:
                    timing = pack(">HHHB", step[3], 0, floor, len(ex["replies"]))
                    raw = (b"IXT3"+pins+bytes.fromhex(ex["request"])+timing
                           +bytes.fromhex("".join(ex["replies"])))
                    # An earlier, correctly signed view can pass a *stateless*
                    # round even when the persistent relay refuses to use it.
                    batch[raw] = ex["result"] != "REJECT"
                    if step[0] == 3000:
                        batch.update(controls(raw))
                floor = event["check"]["ledger"]["floor"]
    require(len(batch) == 160, "case coverage")
    result = []
    for raw in sorted(batch, key=lambda x: sha256(x).digest()):
        try:
            expected = evaluate(raw)
        except ValueError:
            expected = None
        require((expected is not None) == batch[raw], "control result")
        result.append((raw, expected))
    return result
