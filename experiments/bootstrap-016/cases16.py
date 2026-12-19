"""Derive offline H4 examples from two published histories. No signing keys."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE/"evidence"
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-014")]
from chain14 import chain
from rotation16 import verify_fourth


def _record(source, keys):
    doc = json.loads((EVIDENCE/f"chain-{source}.json").read_bytes())
    base = {name: doc[name] for name in ("local", "enrollment", "updates")}
    _, frames, _, _ = chain(base, source, keys)
    relay = source+2
    local, pin, new = (bytes.fromhex(doc[k]) for k in ("local", "pin", "fourth"))
    old = frames[3, relay]
    head = verify_fourth(local, relay, pin, old, new)
    answer = b"\x02"+sha256(b"IPvX/BOOTSTRAP-001\0"+new[22:190]).digest()
    if answer != bytes([head.nodes[relay].epoch])+head.checkpoint.block_hash:
        raise ValueError("unexpected public transition")
    return local+bytes([relay])+pin+old+new, answer


def _controls(raw, other):
    yield raw[:-1]
    yield raw+b"\0"
    yield raw+raw[1284:]
    # Mix authentic public records from the two directions.
    for start, end in ((312, 313), (313, 345), (345, 1284), (1284, 2223)):
        yield raw[:start]+other[start:end]+raw[end:]
    # The retiring relay's original pin is valid for H3 alone.
    start = 184+32*(raw[312]-1)
    yield raw[:313]+raw[start:start+32]+raw[345:]
    for i in (0, 56, 184):
        yield raw[:i]+bytes([raw[i] ^ 1])+raw[i+1:]
    for frame in (345, 1284):
        for offset in (5, 19, 190, 191, 383, 938):
            i = frame+offset
            yield raw[:i]+bytes([raw[i] ^ 1])+raw[i+1:]


def cases():
    keys = set()
    originals = [_record(source, keys) for source in (1, 2)]
    rows = originals.copy()
    for i, (raw, _) in enumerate(originals):
        rows.extend((bad, None) for bad in _controls(raw, originals[1-i][0]))
    if len(dict(rows)) != len(rows):
        raise ValueError("duplicate public input")
    return sorted(rows, key=lambda row: sha256(row[0]).digest())
