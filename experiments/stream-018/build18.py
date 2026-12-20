"""Build the file workers, relay and standalone local gates offline."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-014"))
from build14 import build, compile_workers, fingerprint


def build_gates(directory):
    sources = ["gate18.go", "gate18_test.go"]
    with tempfile.TemporaryDirectory() as work:
        for name in [*sources, "gate18.c"]:
            shutil.copyfile(HERE/name, Path(work)/name)
        opts = dict(env=build.ENV, cwd=work, timeout=100, check=True)
        formatted = subprocess.run(["gofmt", "-l", *sources], stdout=subprocess.PIPE, **opts)
        if formatted.stdout:
            raise ValueError("unformatted Go gate source")
        subprocess.run(["go", "vet", *sources], **opts)
        subprocess.run(["go", "test", "-count=1", "-v", *sources], **opts)
        subprocess.run(["cc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-pedantic", "gate18.c", "-o", "gate-c"], **opts)
        subprocess.run(["go", "build", "-buildvcs=false", "-trimpath", "-o", "gate-go",
                        "gate18.go"], **opts)
        hashes = {}
        for name in ("gate-c", "gate-go"):
            path = directory/name
            with (Path(work)/name).open("rb") as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            path.chmod(0o500)
            hashes[name] = fingerprint(path)
    with (directory/"gates.json").open("x", encoding="utf-8") as f:
        json.dump(hashes, f, sort_keys=True, indent=2)
        f.write("\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: build18.py NEW_TOOLS_DIR")
    output = Path(sys.argv[1]).absolute()
    compile_workers(output, extra_tests=(
        HERE.parent/"stream-015"/"renew_test.go", HERE.parent/"stream-016"/"unconfirmed_test.go",
        HERE.parent/"stream-017"/"bounded_test.go"))
    build_gates(output)
