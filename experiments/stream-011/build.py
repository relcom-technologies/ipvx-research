"""Compile the existing Go port and check its local receiver timers offline."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ENV = dict(os.environ, GOTOOLCHAIN="local", GOWORK="off", GOPROXY="off")
SOURCES = [HERE.parent/"interop-008"/"ports"/"peer.go",
           *(HERE.parent/"stream-002"/name for name in ("grant.go", "object.go", "switch.go", "wire.go"))]


def build(output=None, *, extra_tests=()):
    with tempfile.TemporaryDirectory() as work:
        sources = []
        for path in [*SOURCES, HERE/"receiver_test.go", *extra_tests]:
            shutil.copyfile(path, Path(work)/path.name)
            sources.append(path.name)
        opts = dict(env=ENV, cwd=work, timeout=100, check=True)
        formatted = subprocess.run(["gofmt", "-l", *sources], stdout=subprocess.PIPE, **opts)
        if formatted.stdout:
            raise ValueError("unformatted port source")
        subprocess.run(["go", "vet", *sources], **opts)
        subprocess.run(["go", "test", "-count=1", "-v", *sources], **opts)
        if output is not None:
            subprocess.run(["go", "build", "-buildvcs=false", "-trimpath", "-o", "peer",
                            *sources[:len(SOURCES)]], **opts)
            with (Path(work)/"peer").open("rb") as src, output.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            output.chmod(0o500)


if __name__ == "__main__":
    if len(sys.argv) not in (1, 2):
        sys.exit("usage: build.py [NEW_BINARY]")
    build(Path(sys.argv[1]) if len(sys.argv) == 2 else None)
