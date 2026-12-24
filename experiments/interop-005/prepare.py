"""Prepare the six declared decision paths per port without running either reader."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"interop-001")]
from matrix import _start, _step, request
from kit import encode

# One string per process. A plus sign marks the decision inside a receipt.
# Every other decision is a direct response. An exit produces no reply.
PREFIX = "+INITIAL INITIAL +WAIT_STATE +ACTIVE ACTIVE "
RETRY = "WAIT_SYNC +CONFLICT +CONFLICT REJECT"
EXPECTED = (
    (PREFIX+"73", RETRY, "REJECT"),
    (PREFIX+"74", RETRY, "+REJECT REJECT"),
    ("+INITIAL +WAIT_STATE WAIT_STATE", "+WAIT_STATE NACK NACK WAIT_STATE +ACTIVE ACTIVE",
     "REJECT +ACTIVE REJECT"),
    ("+INITIAL NACK WAIT_CERTIFICATE +WAIT_STATE +REJECT",
     "REJECT WAIT_STATE NACK NACK REJECT +ACTIVE ACTIVE"),
    ("+INITIAL +WAIT_STATE 73", "WAIT_SYNC +EXPIRED +EXPIRED EXPIRED", "EXPIRED"),
    ("+INITIAL +WAIT_STATE 74", "WAIT_SYNC +ACTIVE ACTIVE", "REJECT +ACTIVE REJECT"),
)


def expected(row):
    sessions = []
    first = row["seed"]["policy"][88:152]
    target = next(r["proof"][568:632] for r in row["sessions"][0] if r["proof"])
    for inputs, outcomes in zip(row["sessions"], EXPECTED[(row["id"]-1) % 6], strict=True):
        steps = []
        for r, word in zip(inputs, outcomes.split(), strict=True):
            if word.isdigit():
                if r["stop"] != {"73": "before", "74": "after"}[word]:
                    raise ValueError("exit mismatch")
                entry = {"exit": int(word)}
            elif word.startswith("+"):
                digest = _start(row["seed"]) if not r["seq"] else _step(r)
                entry = dict(code="ACK", head="", seq=r["seq"], tail=digest, decision=word[1:])
            else:
                head = {"INITIAL": first, "ACTIVE": target}.get(word, "")
                entry = dict(code=word, head=head, seq=0, tail="", decision="")
            steps.append(entry)
        sessions.append(steps)
    return dict(id=row["id"], sessions=sessions)


def answers(data):
    return dict(request_sha256=sha256(encode(data)).hexdigest(),
                answers=[expected(row) for row in data["cases"]])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: prepare.py NEW_DIRECTORY")
    directory = Path(sys.argv[1])
    directory.mkdir()
    data = request()
    for name, result in (("cases", data), ("oracle", answers(data))):
        raw = encode(result)
        print(name, len(raw), sha256(raw).hexdigest())
        (directory/(name+".json")).write_bytes(raw)
