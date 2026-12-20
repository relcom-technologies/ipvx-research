"""Run a trusted local C build on the standalone INTEROP-007 input."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from binding import Relay


def perform(relay, op):
    action, now, *args = op
    if action == "current":
        return int(relay.current(now))
    if action == "grant":
        try:
            relay.grant(now, *args)
            return 1
        except ValueError:
            return 0
    if action != "frame":
        raise ValueError("unknown step")
    side, data, capacity = args
    raw = b64decode(data, validate=True)
    try:
        forwarded = relay.frame(side, now, raw, capacity)
    except ValueError:
        return 0
    return sha256(forwarded).hexdigest()


def answer(lib, raw):
    source = json.loads(raw)
    if source["schema"] != "INTEROP-007/cases/1":
        raise ValueError("unexpected input")
    answers = []
    for row in source["cases"]:
        entry = dict(id=row["id"], created=0, results=[])
        answers.append(entry)
        try:
            relay = Relay(lib, row["lane"], row["index"], row["total"], row["nodes"],
                          bytes.fromhex(row["context"]), bytes.fromhex(row["keys"]))
        except ValueError:
            continue
        with relay:
            entry.update(created=1, results=[perform(relay, step) for step in row["ops"]])
    output = dict(schema="INTEROP-007/answers/1", cases_sha256=sha256(raw).hexdigest(),
                  answers=answers)
    return (json.dumps(output, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: answer.py TRUSTED_ABSOLUTE_LIBRARY CASES_JSON")
    sys.stdout.buffer.write(answer(Path(sys.argv[1]), Path(sys.argv[2]).read_bytes()))
