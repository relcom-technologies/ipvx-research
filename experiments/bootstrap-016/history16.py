"""Public fixtures and two fixed-size binary interfaces for the offline lab."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), *(str(HERE.parent/("bootstrap-%03d" % i)) for i in (15, 14, 13, 11))]
from chain14 import chain, require
from rotation16 import verify_fourth
from verify11 import binary


def reader(program, raw, expected):
    require(program.is_absolute(), "absolute path to local reader")
    p = subprocess.run([program], input=raw, capture_output=True, timeout=10, env={})
    result = (1, b"", b"REJECT\n") if expected is None else (0, expected, b"")
    require((p.returncode, p.stdout, p.stderr) == result, "Go decision")


def history(doc, source, fourth, keys):
    r = source+2
    base = ("local", "enrollment", "updates")
    require(doc.keys() == {*base, "pin", "fourth", "clocks"}, "history fields")
    heads, frames, _, _ = chain({k: doc[k] for k in base}, source, keys)
    local, pin = binary(doc["local"], 312), binary(doc["pin"], 32)
    new = frames[4, r] = binary(doc["fourth"], 939)
    heads[4] = verify_fourth(local, r, pin, frames[3, r], new)
    reader(fourth, local+bytes([r])+pin+frames[3, r]+new, b"\x02"+heads[4].checkpoint.block_hash)
    clocks = binary(doc["clocks"], 128)
    node = heads[4].nodes[r]
    extra = {node.signing_key, node.encryption_key, *(clocks[i:i+32] for i in range(0, 128, 32))}
    require(len(extra) == 6 and all(map(any, extra)) and keys.isdisjoint(extra), "key separation")
    keys.update(extra)
    return heads, frames, clocks
