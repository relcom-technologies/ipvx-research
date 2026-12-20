"""Feed only the pinned public cases to the two local test workers."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-006")]
from check_recovery import DIGEST, grade, load
from recover import Interrupted, channel, encode, equal, seed


def replay(row, root, program):
    directory = root/str(row["id"])
    seed(directory, row["seed"])
    sessions = []
    for group in row["sessions"]:
        observations = []
        with channel(program, directory) as send:
            for index, request in enumerate(group):
                try:
                    observations.append(send(request))
                except Interrupted as stop:
                    equal(index+1, len(group))
                    observations.append({"exit": stop.args[0]})
        sessions.append(observations)
    return dict(id=row["id"], sessions=sessions)


def run(out):
    data = load(HERE/"cases.json")
    equal(sha256(encode(data)).hexdigest(), DIGEST)
    out.mkdir()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        target = root/"portlab"
        subprocess.run(["go", "test", "-c", "-trimpath", "-buildvcs=false", "-tags", "portlab",
                        "-o", target, "."], cwd=HERE.parent/"name-001", timeout=120, check=True,
                       env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", CGO_ENABLED="0"))
        for name, program in (
                ("python", [sys.executable, "-I", "-B", HERE.parent/"bootstrap-006"/"recovery_worker.py"]),
                ("go", [target, "-test.run=^TestRecoveryWorker$"])):
            folder = root/name
            folder.mkdir()
            rows = [replay(row, folder, program) for row in data["cases"]]
            answer = dict(request_sha256=DIGEST, answers=rows)
            (out/(name+".json")).write_bytes(encode(answer))
    # Preserve both original answers before consulting the comparison key.
    for name in ("python", "go"):
        result = grade(load(out/(name+".json")))
        print(name, result, flush=True)
        equal(result["failed"], [])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: replay.py NEW_DIRECTORY")
    run(Path(sys.argv[1]))
