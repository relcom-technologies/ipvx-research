"""Compare IXT3 result data with the reviewer archive. Never execute submissions."""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import stat
import sys
from zipfile import ZipFile, ZipInfo


HERE = Path(__file__).resolve().parent


def digest(raw):
    return sha256(raw).hexdigest()


def document(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def archive(files):
    stream = BytesIO()
    with ZipFile(stream, "w") as out:
        for name in sorted(files):
            # Stored, fixed 1980 timestamp and Unix mode, no host metadata.
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            out.writestr(entry, files[name])
    return stream.getvalue()


def read(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError(f"invalid file {path.name}")
    return path.read_bytes()


def load(root, review):
    if not root.is_absolute() or not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError("absolute implementer directory required")
    binding = json.loads(read(review/"binding.json", 1024))
    raw = read(review/"expected.json", 4_000_000)
    if type(binding) is not dict or binding.get("expected_sha256") != digest(raw):
        raise ValueError("expected answers changed")
    expected = json.loads(raw)
    if type(expected) is not list or not 1 <= len(expected) <= 9999:
        raise ValueError("case count")
    names = [f"case-{i:04}.bin" for i in range(1, len(expected)+1)]
    docs = {"reader.md", "index.md", "collect13.py"}
    if {p.name for p in root.iterdir()} != set(names) | docs:
        raise ValueError("implementer inventory")
    files = {path.name: read(path, 131072) for path in root.iterdir()}
    batch = []
    for name, row in zip(names, expected):
        if type(row) is not dict or row.keys() != {"sha256", "output"}:
            raise ValueError("invalid answer record")
        if digest(files[name]) != row["sha256"]:
            raise ValueError(f"changed input {name}")
        answer = row["output"]
        if answer is None:
            want = (1, b"", b"REJECT\n")
        elif type(answer) is str and re.fullmatch("[0-9a-f]{74}", answer):
            want = (0, bytes.fromhex(answer), b"")
        else:
            raise ValueError("invalid answer")
        batch.append((row["sha256"], want))
    if digest(archive(files)) != binding.get("implementer_sha256"):
        raise ValueError("implementer archive mismatch")
    return {name: digest(files[name]) for name in docs}, batch


def judge(root, results, review=HERE):
    if not results.is_absolute():
        raise ValueError("absolute results filename required")
    docs, batch = load(root, review)
    raw = read(results, 4_000_000)
    data = json.loads(raw)
    if (type(data) is not dict or data.keys() != {"files", "cases"}
            or data["files"] != docs or type(data["cases"]) is not list
            or len(data["cases"]) != len(batch) or document(data) != raw):
        raise ValueError("invalid or unbound results")
    failed = []
    for number, (sha, want) in enumerate(batch, 1):
        row = data["cases"][number-1]
        if (type(row) is not dict or row.keys() != {"id", "sha256", "status", "stdout", "stderr"}
                or type(row["id"]) is not int or row["id"] != number or row["sha256"] != sha):
            raise ValueError(f"unbound case {number}")
        status, out, err = row["status"], row["stdout"], row["stderr"]
        if (type(out) is not str or not re.fullmatch("(?:[0-9a-f]{2}){0,37}", out)
                or type(err) is not str or not re.fullmatch("(?:[0-9a-f]{2}){0,7}", err)
                or not (type(status) is int and -127 <= status <= 255
                        or status in ("timeout", "oversize") and not out and not err)):
            raise ValueError(f"invalid result {number}")
        if (status, bytes.fromhex(out), bytes.fromhex(err)) != want:
            failed.append(number)
    return dict(count=len(batch), matched=len(batch)-len(failed), failed=failed)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: judge13.py ABS_IMPLEMENTER_DIRECTORY ABS_RESULTS_FILE",
              file=sys.stderr)
        sys.exit(2)
    try:
        report = judge(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError, RecursionError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    sys.stdout.buffer.write(document(report))
    sys.exit(1 if report["failed"] else 0)
