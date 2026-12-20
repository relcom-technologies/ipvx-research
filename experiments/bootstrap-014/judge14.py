"""IXN4 offline comparison. Read the implementer's results as data only."""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
# The reviewer archive supplies this unchanged shared module.
sys.path.insert(0, str(HERE))
from judge13 import archive, digest, document, read

COUNT = 56
DOCS = ("collect13.py", "index.md", "reader.md")


def judge(root, results, review=HERE):
    if not root.is_absolute() or root.is_symlink() or not root.is_dir() or not results.is_absolute():
        raise ValueError("absolute paths to the input directory and results required")
    names = [f"case-{i:04}.bin" for i in range(1, COUNT+1)]
    if {p.name for p in root.iterdir()} != set(names) | set(DOCS) | {"manual.md"}:
        raise ValueError("input inventory")
    files = {p.name: read(p, 131072) for p in root.iterdir()}
    key = read(review/"expected.json", 16384)
    binding = dict(implementer_sha256=digest(archive(files)), expected_sha256=digest(key))
    if read(review/"binding.json", 1024) != document(binding):
        raise ValueError("input archive or answers changed")
    expected = json.loads(key)
    if type(expected) is not list or len(expected) != COUNT:
        raise ValueError("expected answer count")

    raw = read(results, 65536)
    data = json.loads(raw)
    if (type(data) is not dict or data.keys() != {"files", "cases"} or document(data) != raw
            or data["files"] != {name: digest(files[name]) for name in DOCS}
            or type(data["cases"]) is not list or len(data["cases"]) != COUNT):
        raise ValueError("result format or document binding")
    failed = []
    for i, (name, answer, row) in enumerate(zip(names, expected, data["cases"]), 1):
        if answer is None:
            want = (1, "", b"REJECT\n".hex())
        elif type(answer) is str and re.fullmatch("[0-9a-f]{66}", answer):
            want = (0, answer, "")
        else:
            raise ValueError("expected answer length or encoding")
        if (type(row) is not dict or row.keys() != {"id", "status", "sha256", "stdout", "stderr"}
                or type(row["id"]) is not int or row["id"] != i or row["sha256"] != digest(files[name])):
            raise ValueError(f"unbound case {i}")
        status, out, err = row["status"], row["stdout"], row["stderr"]
        if (type(out) is not str or not re.fullmatch("(?:[0-9a-f]{2}){0,37}", out)
                or type(err) is not str or not re.fullmatch("(?:[0-9a-f]{2}){0,7}", err)
                or not (type(status) is int and -127 <= status <= 255
                        or status in ("oversize", "timeout") and not out and not err)):
            raise ValueError(f"malformed case {i}")
        if (status, out, err) != want:
            failed.append(i)
    return dict(count=COUNT, matched=COUNT-len(failed), failed=failed)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("usage: judge14.py ABS_IMPLEMENTER_DIRECTORY ABS_RESULTS_FILE")
        report = judge(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError, RecursionError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    sys.stdout.buffer.write(document(report))
    sys.exit(1 if report["failed"] else 0)
