"""Run the implementer's own trusted local build, once per test file."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys


REQUESTS = "79374febd9ad49e3b85e9d70b1d4be3a92c854a960bb9d5ebedf43dd67a4d2f2"


def collect(directory, program):
    if not program.is_absolute() or not program.is_file():
        raise ValueError("use an absolute path to your own trusted program")
    manifest = (directory/"cases.json").read_bytes()
    if sha256(manifest).hexdigest() != REQUESTS:
        raise ValueError("case list changed")
    answers = []
    for case in json.loads(manifest)["cases"]:
        number = case["id"]
        raw = (directory/f"case-{number:03}.bin").read_bytes()
        if sha256(raw).hexdigest() != case["sha256"]:
            raise ValueError(f"case {number} changed")
        p = subprocess.run([program], input=raw, capture_output=True, timeout=15)
        if p.returncode == 0 and not p.stderr and len(p.stdout) == 4:
            verdict = p.stdout.hex()
        elif (p.returncode, p.stdout, p.stderr) == (1, b"", b"REJECT\n"):
            verdict = "REJECT"
        else:
            raise ValueError(f"case {number} violates the binary interface")
        answers.append(dict(id=number, verdict=verdict))
    return dict(cases_sha256=REQUESTS, answers=answers)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: collect10.py ABS_OWN_PROGRAM NEW_ANSWERS.json")
    result = collect(Path(__file__).resolve().parent, Path(sys.argv[1]))
    with Path(sys.argv[2]).open("xb") as file:
        file.write((json.dumps(result, sort_keys=True, indent=2)+"\n").encode())
