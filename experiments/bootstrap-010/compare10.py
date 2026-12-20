"""Preserve disagreements with either binary contract or prior expectations."""
from collections import Counter
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cases10 import check, corpus, exercise, encode, digest, local_read


def compare(program):
    check(program.is_absolute() and program.is_file(), "absolute Go reader path")
    cases = corpus(local_read)
    files, answers = exercise(cases)
    check(answers == (HERE/"expected.json").read_bytes() and
          digest(files["cases.json"]) == "79374febd9ad49e3b85e9d70b1d4be3a92c854a960bb9d5ebedf43dd67a4d2f2", "inputs")
    trials = []
    for name, command in (("go", [program]), ("python", [sys.executable, "-I", "-B", HERE/"reader10.py"])):
        rows, failures, results = [], [], Counter()
        for number, (label, data, expected) in enumerate(cases, 1):
            p = subprocess.run(command, input=data, capture_output=True, timeout=15)
            if p.returncode == 0 and not p.stderr and len(p.stdout) == 4:
                verdict = p.stdout.hex()
                results[str(p.stdout[2])] += 1
            elif (p.returncode, p.stdout, p.stderr) == (1, b"", b"REJECT\n"):
                verdict = "REJECT"
                results[verdict] += 1
            else:
                verdict = "INTERFACE_ERROR"
            rows.append(dict(id=number, verdict=verdict))
            if verdict != (expected.hex() if expected is not None else "REJECT"):
                failures.append(dict(id=number, group=label, actual=verdict))
        reply = encode(dict(cases_sha256=digest(files["cases.json"]), answers=rows))
        path = HERE/("reader10.go" if name == "go" else "reader10.py")
        trials.append(dict(reader=name, source_sha256=digest(path.read_bytes()),
                           answers_sha256=digest(reply), counts=dict(results), failures=failures))
    return dict(cases=len(cases), cases_sha256=digest(files["cases.json"]),
                expected_sha256=digest(answers), implementations=trials,
                independent_organizations=False, real_clock_bounds_verified=False)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: compare10.py ABS_GO_READER")
    result = compare(Path(sys.argv[1]))
    sys.stdout.buffer.write(encode(result))
    sys.exit(int(any(r["failures"] for r in result["implementations"])))
