"""Replay the public INTEROP-008 plaintexts through the STREAM-003 file receiver."""

from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stream-003"))
from endpoint import OpaqueReceiver


STOP = dict(code="STOP", p=None, f=None, ack=None, digest=None)


def replay(case, chunks):
    steps = []
    with NamedTemporaryFile() as file:
        rx = OpaqueReceiver(file, case["total"], bytes.fromhex(case["sha256"]))
        for index, record in enumerate(case["records"]):
            duplicates = rx.duplicates
            data = chunks[record["chunk"]]
            try:
                body = rx.accept(record["lane"], index, record["first"], record["offset"], data)
            except ValueError:
                # The worker exits on a rejected record. Never resume this file.
                steps.extend([STOP] * (len(case["records"]) - index))
                break
            steps.append(dict(code="MATCH" if rx.duplicates > duplicates else "STORE",
                              p=rx.position, f=rx.frontier,
                              ack=rx.position if body is not None else None,
                              digest=body.hex() if body else None))
    return dict(id=case["id"], steps=steps)


def answer(raw):
    request = json.loads(raw)
    if request["schema"] != 1:
        raise ValueError("unknown INTEROP-008 schema")
    chunks = [bytes.fromhex(encoded) for encoded in request["chunks"]]
    return dict(cases_sha256=sha256(raw).hexdigest(),
                answers=[replay(case, chunks) for case in request["cases"]])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: receiver.py CASES.json")
    print(json.dumps(answer(Path(sys.argv[1]).read_bytes()), separators=(",", ":")))
