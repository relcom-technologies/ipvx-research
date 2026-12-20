"""Optional local driver. Use only with your own trusted offline implementation."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CASES = "7168f719717a8bf5e3eb841f5f4a9bf49443272f4363351cb032d21995dd237b"


def collect(program, directory):
    if not program.is_absolute() or not program.is_file():
        raise ValueError("use the absolute path of your own program")
    raw = (directory/"cases.json").read_bytes()
    if sha256(raw).hexdigest() != CASES:
        raise ValueError("case list changed")
    answers = []
    for case in json.loads(raw)["cases"]:
        number = case["id"]
        data = (directory/f"case-{number:03}.bin").read_bytes()
        if sha256(data).hexdigest() != case["sha256"]:
            raise ValueError(f"case {number} changed")
        p = subprocess.run([program, str(case["source"])], input=data, capture_output=True, timeout=30)
        if p.returncode == 0 and not p.stderr and 0 < len(p.stdout) <= 22974:
            code, result = "ACCEPT", sha256(p.stdout).hexdigest()
        elif (p.returncode, p.stdout, p.stderr) == (1, b"", b"REJECT\n"):
            code, result = "REJECT", ""
        else:
            raise ValueError(f"case {number} violates the process interface")
        answers.append(dict(id=number, code=code, capture=result))
    return dict(cases_sha256=CASES, answers=answers)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: collect9.py ABSOLUTE_OWN_PROGRAM NEW_ANSWERS.json")
    data = collect(Path(sys.argv[1]), HERE)
    with Path(sys.argv[2]).open("xb") as file:
        file.write((json.dumps(data, sort_keys=True, indent=2)+"\n").encode())
