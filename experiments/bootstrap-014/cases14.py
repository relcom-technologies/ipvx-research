"""Reconstruct the IXN4 exercise from the published BOOTSTRAP-013 chains."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-012"))
from chain12 import chain
from bootstrap import require

ROOT = HERE.parent/"bootstrap-013"


def _input(local, relay, frame):
    # These IXU2 copies have already been verified by the full chain reader.
    # Use their certificate length directly, independent of both notice readers.
    size = int.from_bytes(frame[20:22], "big")
    return local+bytes([relay])+frame[:14]+b"IXN4"+frame[22:22+size]


def _controls(samples):
    """Seven controls per group, specified in absolute offsets from manual.md."""
    def replace(raw, offset, value):
        return raw[:offset]+value+raw[offset+len(value):]

    # Envelope length, certificate shape, and a valid signed initial record
    # outside the allowed notice range.
    a = samples[1, 3, 2]
    yield samples[1, 3, 1]
    yield a[:-1]
    yield a+b"\0"
    yield a+bytes(65)
    yield a+a[-64:]
    yield replace(a, 499, b"\x0f")
    yield replace(a, 499, b"\x16")

    # Local commissioning. Device pins are outside the profile hash but
    # must still be distinct and nonzero.
    b = samples[1, 4, 3]
    yield replace(b, 0, b"IXP2")
    yield replace(b, 4, bytes(32))
    yield replace(b, 36, bytes(20))
    yield replace(b, 56, b[88:120])
    yield replace(b, 184, bytes(32))
    yield replace(b, 184, b[216:248])
    yield replace(b, 280, b[56:88])

    # A complete, authentic certificate is insufficient on a different link
    # or under a different deployment's pins.
    c = samples[2, 3, 4]
    yield b[:312]+c[312:]
    yield replace(c, 312, b"\x04")
    yield replace(replace(c, 312, b"\x02"), 318, b"\x02")
    yield replace(c, 318, b"\x04")
    yield replace(c, 324, b"\x03")
    yield replace(c, 325, b"\x88\xb6")
    yield replace(c, 327, b"IXU2")

    # Inconsistent body fields and wrong witness ordering.
    d = samples[2, 4, 8]
    yield replace(d, 331, b"IXB2")
    yield replace(d, 367, (9).to_bytes(8, "big"))
    yield replace(d, 375, (2000000022).to_bytes(8, "big"))
    yield replace(d, 383, bytes(32))
    yield replace(d, 415, bytes(32))
    yield replace(d, 467, bytes(32))
    yield d[:500]+d[564:628]+d[500:564]+d[628:]


def cases():
    """Return unique inputs in digest order with the full chain's answer or None."""
    sums = json.loads((ROOT/"review.json").read_bytes())["sha256"]
    keys, samples, batch = set(), {}, {}
    for source in (1, 2):
        name = f"chain-{source}.json"
        data = (ROOT/"evidence"/name).read_bytes()
        require(sha256(data).hexdigest() == sums[name], "chain digest")
        doc = json.loads(data)
        del doc["clock_keys"]
        heads, frames, _, _ = chain(doc, source, keys)
        local = bytes.fromhex(doc["local"])
        for (height, relay), frame in frames.items():
            raw = _input(local, relay, frame)
            samples[source, relay, height] = raw
            if height >= 2:
                batch[raw] = bytes([height])+heads[height].checkpoint.block_hash
    require(len(batch) == 28 and len(keys) == 24, "notice coverage")
    for raw in _controls(samples):
        require(raw not in batch, "repeated control")
        batch[raw] = None
    require(len(batch) == 56, "control coverage")
    return sorted(batch.items(), key=lambda pair: sha256(pair[0]).digest())
