"""Compare H4 result files offline. This reviewer does not run submissions."""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
if not (HERE/"judge13.py").is_file():  # In the source tree only.
    sys.path[:0] = [str(HERE.parent/f"bootstrap-0{i}") for i in (13, 15)]
from judge13 import archive, digest, document, read
from judge15 import DOCS, _result

COUNT = 48
NAMES = tuple(f"case-{i:04}.bin" for i in range(1, COUNT+1))


def expected(value):
    if value is None:
        return 1, "", b"REJECT\n".hex()
    if type(value) is not str or not re.fullmatch("02[0-9a-f]{64}", value):
        raise ValueError("invalid H4 answer")
    return 0, value, ""


def judge(root, results, review=HERE):
    if not root.is_absolute() or root.is_symlink() or not results.is_absolute():
        raise ValueError("absolute input directory and results required")
    if {p.name for p in root.iterdir()} != {*DOCS, "manual.md", *NAMES}:
        raise ValueError("input inventory")
    files = {path.name: read(path, 131072) for path in root.iterdir()}
    key = read(review/"expected.json", 4096)
    if read(review/"binding.json", 1024) != document(dict(
            implementer_sha256=digest(archive(files)), expected_sha256=digest(key))):
        raise ValueError("archive or answers changed")
    answers = json.loads(key)
    if type(answers) is not list or len(answers) != COUNT:
        raise ValueError("answer count")

    raw = read(results, 65536)
    report = json.loads(raw)
    docs = {name: digest(files[name]) for name in DOCS}
    if (type(report) is not dict or report.keys() != {"files", "cases"}
            or report["files"] != docs or document(report) != raw
            or type(report["cases"]) is not list or len(report["cases"]) != COUNT):
        raise ValueError("unbound results")
    # Keep the existing collector's status, stream limits and case binding.
    failed = []
    for i, name in enumerate(NAMES, 1):
        result = _result(report["cases"][i-1], i, digest(files[name]))
        if result != expected(answers[i-1]):
            failed.append(i)
    return dict(count=COUNT, matched=COUNT-len(failed), failed=failed)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("usage: judge16.py ABS_IMPLEMENTER_DIRECTORY ABS_RESULTS_FILE")
        report = judge(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError, RecursionError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    sys.stdout.buffer.write(document(report))
    sys.exit(1 if report["failed"] else 0)
