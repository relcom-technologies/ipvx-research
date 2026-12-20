"""Build the file workers for the local STREAM-014 test, without running a transfer."""
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys

import cryptography

HERE = Path(__file__).resolve().parent
PORTS = HERE.parent/"interop-008"/"ports"
sys.path[:0] = [str(HERE.parent/"stream-011"), str(PORTS)]
import build
from transit import build_library


def fingerprint(path):
    return sha256(path.read_bytes()).hexdigest()


def compile_workers(directory, *, extra_tests=()):
    directory.mkdir(mode=0o700)
    binary = directory/"peer"
    build.build(binary, extra_tests=(HERE.parent/"stream-012"/"sender_test.go",
                                     HERE/"file_test.go", *extra_tests))
    relay = build_library(directory)
    version = subprocess.check_output(["go", "version"], env=build.ENV,
                                      timeout=10, text=True).strip()
    record = dict(go=version, python=platform.python_version(), cryptography=cryptography.__version__,
                  go_sha256=fingerprint(binary), relay_sha256=fingerprint(relay),
                  python_sha256=fingerprint(PORTS/"peer.py"))
    with (directory/"build.json").open("x", encoding="utf-8") as f:
        json.dump(record, f, sort_keys=True, indent=2)
        f.write("\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: build14.py NEW_DIRECTORY")
    compile_workers(Path(sys.argv[1]).absolute())
