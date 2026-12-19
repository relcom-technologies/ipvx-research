"""One observed browser request starts exactly one isolated CONTENT-001 run."""
from pathlib import Path
import os
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check_one import verify
from unpack import unpack

CASES = {"first": "page", "interrupted": "cut", "reopened": "page"}


def dispatch(out, worker, image, step, request, resource):
    if (worker not in ("python", "go") or step not in CASES or resource != "one.lab/"
            or not re.fullmatch(r"[a-f0-9]{32}", request) or not int(request, 16)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", image)):
        raise ValueError("unexpected navigation")
    if os.getenv("DOCKER_HOST") or os.getenv("DOCKER_CONTEXT"):
        raise ValueError("select a local Docker context without environment overrides")
    engine = subprocess.check_output(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        text=True, timeout=10).strip()
    if not engine.startswith("unix:///"):
        raise ValueError("only a local Docker socket is supported")
    case = CASES[step]
    private = out/"runs"/worker/step
    private.mkdir(parents=True, mode=0o700)
    folder = out/"evidence"/worker/step
    command = ["bash", "experiments/stack-013/capture.sh", image, str(private),
               worker, "navigate", case, request, resource]
    with (private/"run.log").open("xb") as log:
        subprocess.run(command, cwd=HERE.parents[1], check=True, stdout=log, stderr=log, timeout=115)
    unpack(private/(worker+".tar"), folder, case)
    return verify(folder, worker, case, request)


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit("expected OUTPUT WORKER IMAGE STEP REQUEST RESOURCE")
    sys.stdout.buffer.write(dispatch(Path(sys.argv[1]).resolve(strict=True), *sys.argv[2:]))
