"""Check IXQ5 submissions as data only, using the reviewer's own archives."""
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from judge13 import archive, digest, document, read

COUNT = 48
DOCS = ("collect13.py", "index.md", "reader.md")
ATTEMPTS = (b"\x01", b"\x02", b"\x03")


def _expected(root, review):
    names = [f"case-{i:04}.bin" for i in range(1, COUNT+1)]
    if {p.name for p in root.iterdir()} != set(names) | set(DOCS) | {"manual.md"}:
        raise ValueError("input inventory")
    files = {path.name: read(path, 131072) for path in root.iterdir()}
    key = read(review/"expected.json", 4096)
    binding = dict(implementer_sha256=digest(archive(files)), expected_sha256=digest(key))
    if read(review/"binding.json", 1024) != document(binding):
        raise ValueError("archive or answers changed")
    values = json.loads(key)
    if type(values) is not list or len(values) != COUNT:
        raise ValueError("answer count")
    wanted = []
    for name, value in zip(names, values, strict=True):
        if value is None:
            result = (1, "", b"REJECT\n".hex())
        elif value in ("01", "02", "03"):
            result = (0, value, "")
        else:
            raise ValueError("invalid expected attempt")
        wanted.append((digest(files[name]), result))
    return {name: digest(files[name]) for name in DOCS}, wanted


def _result(row, number, checksum):
    if (type(row) is not dict or row.keys() != {"id", "sha256", "status", "stdout", "stderr"}
            or type(row["id"]) is not int or row["id"] != number or row["sha256"] != checksum):
        raise ValueError(f"unbound case {number}")
    status, out, err = row["status"], row["stdout"], row["stderr"]
    # Preserve the shared collector's storage bounds, even for wrong answers.
    if (type(out) is not str or not re.fullmatch("(?:[0-9a-f]{2}){0,37}", out)
            or type(err) is not str or not re.fullmatch("(?:[0-9a-f]{2}){0,7}", err)
            or not (type(status) is int and -127 <= status <= 255
                    or status in ("timeout", "oversize") and not out and not err)):
        raise ValueError(f"invalid result {number}")
    return status, out, err


def judge(root, results, review=HERE):
    if not root.is_absolute() or root.is_symlink() or not root.is_dir() or not results.is_absolute():
        raise ValueError("absolute paths to the input directory and results required")
    docs, wanted = _expected(root, review)
    raw = read(results, 65536)
    data = json.loads(raw)
    if (type(data) is not dict or data.keys() != {"files", "cases"} or document(data) != raw
            or data["files"] != docs or type(data["cases"]) is not list or len(data["cases"]) != COUNT):
        raise ValueError("result format or document binding")
    failed = [i for i, (row, (sha, want)) in enumerate(zip(data["cases"], wanted, strict=True), 1)
              if _result(row, i, sha) != want]
    return dict(count=COUNT, matched=COUNT-len(failed), failed=failed)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("usage: judge15.py ABS_IMPLEMENTER_DIRECTORY ABS_RESULTS_FILE")
        report = judge(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError, RecursionError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    sys.stdout.buffer.write(document(report))
    sys.exit(1 if report["failed"] else 0)
