"""Capture first answers from the two locally built gates for offline review."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check18


def collect(binary, cases, digest):
    rows = []
    for case in cases:
        # A fresh process and empty working directory for each entire history.
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run([binary], input=bytes.fromhex(case["bytes"]),
                                    cwd=work, env={}, capture_output=True, timeout=5)
        if result.returncode not in (0, 1) or result.stderr:
            raise RuntimeError(f"{binary.name} failed on {case['id']}: exit {result.returncode}")
        rows.append(dict(id=case["id"], exit=result.returncode, bytes=result.stdout.hex()))
    answers = dict(schema=check18.ANSWERS, cases_sha256=digest, answers=rows)
    return (json.dumps(answers, sort_keys=True, indent=2)+"\n").encode()


def run(tools, output):
    if not tools.is_absolute():
        raise ValueError("absolute tools directory required")
    hashes = check18.decode(check18.read(tools/"gates.json"))
    check18.fields(hashes, {"gate-c", "gate-go"})
    cases_raw = check18.read(HERE/"cases.json")
    expected_raw = check18.read(HERE/"expected.json")
    sizes = check18.cases(cases_raw)
    cases = check18.decode(cases_raw)["cases"]
    digest = sha256(cases_raw).hexdigest()
    summary = dict(cases_sha256=digest, expected_sha256=sha256(expected_raw).hexdigest(),
                   histories=len(sizes), requests=sum(n//check18.REQUEST for n in sizes.values()),
                   truncated=sum(n % check18.REQUEST != 0 for n in sizes.values()))
    output.mkdir(mode=0o700)
    for language in ("c", "go"):
        binary = tools/("gate-"+language)
        if sha256(binary.read_bytes()).hexdigest() != hashes[binary.name]:
            raise ValueError(f"{binary.name} differs from the build inventory")
        raw = collect(binary, cases, digest)
        # Save and hash the unmodified first answers even on a later mismatch.
        with (output/(language+".json")).open("xb") as f:
            f.write(raw)
        fingerprint = sha256(raw).hexdigest()
        report = check18.verify(cases_raw, expected_raw, raw)
        if report["failed"]:
            raise ValueError(f"{binary.name} mismatches: {report['first_difference']}")
        summary[language] = dict(report, answers_sha256=fingerprint)
    return summary


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: bench18.py ABSOLUTE_TOOLS_DIR NEW_OUT_DIR")
    print(json.dumps(run(Path(sys.argv[1]), Path(sys.argv[2])), sort_keys=True, indent=2))
