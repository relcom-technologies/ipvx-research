"""Collect raw replies from the implementer's own trusted IXR2 program."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path, limit):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= limit, "invalid file")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        require(os.path.samestat(before, os.fstat(fd)), "file changed")
        raw = file.read(limit+1)
        require(len(raw) == before.st_size, "length changed")
        return raw


def parse(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(pairs) == len(result), "duplicate key")
        return result
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(doc) is dict, "expected object")
    return doc


def manifest(raw, binding):
    config = parse(binding)
    require(config.keys() == {"cases_sha256", "count"}
            and config["cases_sha256"] == sha256(raw).hexdigest()
            and type(config["count"]) is int and 1 <= config["count"] <= 999, "invalid case binding")
    doc = parse(raw)
    require(doc.keys() == {"schema", "cases"} and doc["schema"] == "BOOTSTRAP-012/1"
            and type(doc["cases"]) is list and len(doc["cases"]) == config["count"], "case list")
    for i, row in enumerate(doc["cases"], 1):
        require(type(row) is dict and row.keys() == {"id", "sha256"}
                and type(row["id"]) is int and row["id"] == i
                and type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"]),
                "case order or digest")
    return doc["cases"]


def collect(directory, program):
    require(program.is_absolute() and stat.S_ISREG(program.lstat().st_mode),
            "use an absolute path to your own trusted program")
    raw = read(directory/"cases.json", 262144)
    cases = manifest(raw, read(directory/"binding.json", 1024))
    answers = []
    for case in cases:
        number = case["id"]
        data = read(directory/f"case-{number:03}.bin", 131072)
        require(sha256(data).hexdigest() == case["sha256"], f"case {number} changed")
        p = subprocess.run([program], input=data, capture_output=True, timeout=15)
        if p.returncode == 0 and not p.stderr and len(p.stdout) <= 380 and len(p.stdout) % 4 == 0:
            verdict = p.stdout.hex()
        elif (p.returncode, p.stdout, p.stderr) == (1, b"", b"REJECT\n"):
            verdict = "REJECT"
        else:
            raise ValueError(f"case {number} violates the binary interface")
        answers.append(dict(id=number, verdict=verdict))
    return dict(cases_sha256=sha256(raw).hexdigest(), answers=answers)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: collect12.py ABS_OWN_PROGRAM NEW_ANSWERS.json")
    try:
        result = collect(Path(__file__).parent, Path(sys.argv[1]))
        with Path(sys.argv[2]).open("xb") as file:
            file.write((json.dumps(result, sort_keys=True, indent=2)+"\n").encode())
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as exc:
        sys.exit("collection failed: "+str(exc))
