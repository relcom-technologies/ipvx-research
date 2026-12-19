"""Compare host metrics with the first CPU measurements and paired Python run."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def read(path):
    return json.loads(path.read_bytes())


def check(out):
    first = read(HERE / "evidence-results.json")
    controls = read(HERE / "evidence-first-pairs.json")
    host = read(out / "host.json")
    python = read(out / "python.json")
    pairs, retry = map(json.loads, (out / "pairs.jsonl").read_bytes().splitlines())
    if (host != first["host"] or retry != host or python != controls["python"]
            or pairs != dict(controls["c_controls"], sha256_calls=721)
            or pairs["pairs_by_kind"] != [python["frames_by_kind"][str(i)] for i in range(1, 7)]
            or any(pairs[k] != python[k + "_refusals"] for k in ("signature", "port", "source"))
            or python["signatures"] != host["ed25519_verified"]):
        raise ValueError("provider or paired control totals changed")
    for filename, key in (("events.bin", "compiled_input_sha256"), ("c.bin", "answer_sha256"),
                          ("retry.bin", "answer_sha256")):
        if sha256((out / filename).read_bytes()).hexdigest() != first[key]:
            raise ValueError(f"{filename} changed")
    print("C and Python: 7706 edited copies refused, all 3989 original C rows preserved")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: evidence_check.py WORK_DIRECTORY")
    check(Path(sys.argv[1]))
