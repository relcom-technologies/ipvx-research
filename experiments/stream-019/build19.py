"""Reproduce the local STREAM-019 experiment in a temporary Go module."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
LOCAL = ("path19.go", "permit19.go", "group19.go", "main19.go",
         "path19_test.go", "permit19_test.go", "group19_test.go")
PINNED = {
    "stream-002/wire.go": "af2090de7df6faaf8147a9e67f13e302d21542bae76fb3fbd3fc9c7cdb3cd2d9",
    "stream-002/object.go": "568663819f6c39899895fa392ce5d34e6ed23c6114dfc00744b40c8c935c05fe",
    "stream-002/file_source.go": "ef856fcd55cde21c5412b9d8d6439b4875467cbfe09d95d7df1ca306f8b7bb97",
    "stream-018/gate18.go": "7450762119e047577f99e40be7fb07be221182c908d7595248048030bce8571b",
}
MODULE = b"module github.com/relcom-technologies/ipvx-research/experiments/stream-019\n\ngo 1.26.0\n"
SETTINGS = dict(GOPROXY="off", GOWORK="off", GOTOOLCHAIN="local", GOENV="off", CGO_ENABLED="0")
FLAGS = ["-trimpath", "-buildvcs=false"]


def stage(work):
    sources = {"stream-019/build19.py": sha256((HERE/"build19.py").read_bytes()).hexdigest()}
    package = {"go.mod": MODULE}
    for path in [*PINNED, *("stream-019/"+name for name in LOCAL)]:
        raw = (HERE.parent/path).read_bytes()
        sources[path] = sha256(raw).hexdigest()
        if path in PINNED and sources[path] != PINNED[path]:
            raise ValueError(f"source digest mismatch: {path}")
        if path == "stream-018/gate18.go":
            if raw.count(b"func main()") != 1:
                raise ValueError("gate entry point")
            raw = raw.replace(b"func main()", b"func gate18Main()")
        package[Path(path).name] = raw
    for name, raw in package.items():
        (work/name).write_bytes(raw)
    return sources, {name: sha256(raw).hexdigest() for name, raw in package.items()}


def build(out, linux):
    out.mkdir(mode=0o700)
    # Keep local cache locations but discard inherited targets and Go flags.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "GOCACHE", "XDG_CACHE_HOME")
           if k in os.environ}
    env.update(SETTINGS)
    with tempfile.TemporaryDirectory(dir=out) as folder:
        work = Path(folder)
        sources, package = stage(work)
        opts = dict(cwd=work, env=env)
        version = subprocess.check_output(["go", "version"], text=True, **opts).strip()
        system, arch = subprocess.check_output(
            ["go", "env", "GOHOSTOS", "GOHOSTARCH"], text=True, **opts).split()
        checks = [["gofmt", "-l", *sorted(k for k in package if k.endswith(".go"))],
                  ["go", "vet", "."], ["go", "test", "-count=1", "."]]
        unformatted = subprocess.check_output(checks[0], text=True, **opts)
        if unformatted:
            raise ValueError("unformatted Go files: "+unformatted.strip())
        for cmd in checks[1:]:
            subprocess.run(cmd, check=True, **opts)
        targets = {"group19": dict(GOOS=system, GOARCH=arch)}
        if linux:
            targets["group19-linux"] = dict(GOOS="linux", GOARCH="amd64", GOAMD64="v1")
        binaries = {}
        for name, target in targets.items():
            path = out/name
            subprocess.run(["go", "build", *FLAGS, "-o", path, "."],
                           cwd=work, env={**env, **target}, check=True)
            raw = path.read_bytes()
            binaries[name] = dict(target=target, sha256=sha256(raw).hexdigest(), bytes=len(raw))
    report = dict(sources=sources, package=package, go_version=version, environment=SETTINGS,
                  checks=checks, build_flags=FLAGS, binaries=binaries)
    with (out/"build.json").open("x", encoding="utf-8") as file:
        json.dump(report, file, sort_keys=True, indent=2)
        file.write("\n")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "linux-amd64"):
        sys.exit("usage: build19.py NEW_OUTDIR [linux-amd64]")
    try:
        build(Path(sys.argv[1]).absolute(), len(sys.argv) == 3)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
