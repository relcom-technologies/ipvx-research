"""Untrusted public copy. Only the recipient verifies signatures and support."""
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"bootstrap-002"))
from link_record import UPDATE, unwrap, wrap
from bootstrap import BODY, require

FIRST, NEXT = 1003, 939
LENGTHS = {FIRST+(n-1)*NEXT: n for n in (5, 6, 8)}


def _tail(prefix, target):
    require(target in (3, 4) and len(prefix) in LENGTHS, "archive request")
    holder, count = 7-target, LENGTHS[len(prefix)]
    result = []
    pos = 0
    for height in range(1, count+1):
        size = FIRST if height == 1 else NEXT
        data = unwrap(holder, prefix[pos:pos+size])
        pos += size
        tag, slot, policy, length = UPDATE.unpack_from(data)
        require((tag, slot, length) == (b"IXU2", holder, size-14-UPDATE.size-556), "envelope")
        require(policy in ((0,) if height < 6 else (1, 2)), "selector")
        magic, _, h, *_ = BODY.unpack_from(data, UPDATE.size)
        require(magic == b"IXB1" and h == height, "order")
        mask = 15 if height == 1 else 15 ^ (1 << ((height-2) % 4))
        require(data[UPDATE.size+BODY.size] == mask, "vote layout")
        if height > count-3:
            result.append(wrap(target, data[:4]+bytes([target])+data[5:]))
    return b"".join(result)


def recover(prefix: bytes, target: int) -> list[bytes]:
    require(type(prefix) is bytes and len(prefix) in LENGTHS, "prefix")
    require(type(target) is int and target in (3, 4), "target")
    proc = subprocess.run([sys.executable, "-I", "-B", Path(__file__).resolve(), str(target)],
                          input=prefix, capture_output=True, timeout=20, env={})
    require(proc.returncode == 0 and not proc.stderr and len(proc.stdout) == 3*NEXT, "public copy")
    return [proc.stdout[i:i+NEXT] for i in range(0, 3*NEXT, NEXT)]


if __name__ == "__main__":
    try:
        require(sys.argv[1:] in (["3"], ["4"]), "relay")
        output = _tail(sys.stdin.buffer.read(max(LENGTHS)+1), int(sys.argv[1]))
    except (ValueError, OSError):
        sys.exit("REJECT")
    sys.stdout.buffer.write(output)
