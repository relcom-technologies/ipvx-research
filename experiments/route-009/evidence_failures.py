"""Exercise the data-only host boundary. No partially validated answer may escape."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def failure(cmd, blob, reason):
    proc = subprocess.run(cmd, input=blob, capture_output=True, check=False)
    if proc.returncode != 1 or proc.stdout or reason not in proc.stderr:
        raise ValueError(f"expected {reason!r} without output, got {proc.returncode}, "
                         f"{len(proc.stdout)} bytes and {proc.stderr[:200]!r}")


def main(out):
    data = (out / "events.bin").read_bytes()
    host = [out / "observer"]
    failure(host, data[:-1], b"incomplete input")
    failure(host, data[:-1] + bytes([data[-1] ^ 1]), b"row 3989, node 13, check 6")
    failure(host, data + b"x", b"trailing bytes")
    fixture = Path(__file__).resolve().with_name("evidence_fixture.py")
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work) / "task"
        shutil.copytree(out / "task", folder)
        with (folder / "task.bin").open("r+b") as stream:
            stream.seek(80)
            value = stream.read(1)[0]
            stream.seek(80)
            stream.write(bytes([value ^ 1]))
        failure([sys.executable, "-ISB", fixture, folder], b"", b"unexpected exercise identifier")
    print("changed task, incomplete input, changed final signature and trailing data: no answer")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: evidence_failures.py WORK_DIRECTORY")
    main(Path(sys.argv[1]).resolve())
