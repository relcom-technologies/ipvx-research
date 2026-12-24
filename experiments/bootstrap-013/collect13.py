"""Collect an IXT3 implementer's own trusted local build, one input at a time."""

from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


HERE = Path(__file__).resolve().parent


def read(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 131072:
        raise ValueError(f"invalid file {path.name}")
    return path.read_bytes()


def collect(root, binary):
    if not binary.is_absolute() or not stat.S_ISREG(binary.lstat().st_mode):
        raise ValueError("absolute path to your own trusted build required")
    files = {name: sha256(read(root/name)).hexdigest()
             for name in ("collect13.py", "index.md", "reader.md")}
    paths = sorted(root.glob("case-*.bin"))
    if not 1 <= len(paths) <= 9999 or any(
            path.name != f"case-{i:04}.bin" for i, path in enumerate(paths, 1)):
        raise ValueError("invalid input sequence")
    rows = []
    for i, path in enumerate(paths, 1):
        raw = read(path)
        try:
            run = subprocess.run([binary], input=raw, capture_output=True, timeout=10,
                                 cwd=root, env={"PATH": os.environ.get("PATH", os.defpath)})
            status, out, err = run.returncode, run.stdout, run.stderr
            # Longer streams cannot match. Avoid forwarding unexpected diagnostics.
            if len(out) > 37 or len(err) > 7:
                status, out, err = "oversize", b"", b""
        except subprocess.TimeoutExpired:
            status, out, err = "timeout", b"", b""
        rows.append(dict(id=i, sha256=sha256(raw).hexdigest(),
                         status=status, stdout=out.hex(), stderr=err.hex()))
    return dict(files=files, cases=rows)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: collect13.py ABS_IMPLEMENTATION_BINARY NEW_ABSOLUTE_RESULTS_FILE")
    try:
        target = Path(sys.argv[2])
        if not target.is_absolute() or target.exists() or target.is_symlink():
            raise ValueError("new absolute results filename required")
        results = collect(HERE, Path(sys.argv[1]))
        data = (json.dumps(results, sort_keys=True, indent=2) + "\n").encode()
        with target.open("xb") as file:
            file.write(data)
        print(sha256(data).hexdigest())
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
