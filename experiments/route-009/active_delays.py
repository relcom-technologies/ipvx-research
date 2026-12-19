"""Additional port-v1 delay schedules for the local active module."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from author_trial import unpack
from late_queue import CASES, PAIR, check, port
from late_review import read, verify_series
from mixed_pair import run


def compare(module, output):
    output.mkdir(mode=0o700)
    image = module.read_bytes()
    check(image.startswith(b"\0asm") and len(image) <= 1 << 20, "local module")
    seen, evidence, totals = set(), {}, Counter()
    with tempfile.TemporaryDirectory() as work:
        task, _ = unpack(Path(work))
        binary = Path(work)/"router.test"
        subprocess.run(["go", "test", "-tags", "stacklab", "-c", "-o", binary, "."],
                       cwd=HERE.parent/"interop-001/goreceiver", check=True, timeout=160)
        for placement in ("pair", *PAIR):
            folder = output/f"wasm-{placement}"
            folder.mkdir(mode=0o700)
            local = {}
            for case in CASES:
                path = folder/(case.label+".json")
                print("starting", folder.name, case.label, flush=True)
                reply, killed = run(case.label, placement, path, task, HERE/"late_queue.py",
                                    binary, wasm=module)
                check(reply["schedule"] == case.label and killed == reply["restored"], "process record")
                data, digest = read(path)
                check(reply["evidence"] == digest, "live digest")
                port.register_once(seen, data["roster"])
                local["pair/"+case.label] = digest
                evidence[f"{placement}/{case.label}"] = digest
                totals.update(replaced=len(killed), clean=len(PAIR),
                              wasm_recipient=int(placement in ("pair", case.receiver)))
            report = verify_series(folder, individual=True)
            check(report["evidence"] == local, "changed evidence")
            totals.update(report["observed"])
            print("reviewed", folder.name, report["observed"], flush=True)
    check(module.read_bytes() == image and len(seen) == totals["keys"] == 4536, "image or key coverage")
    check(totals["replaced"] == 72 and totals["clean"] == 108 and totals["wasm_recipient"] == 36,
          "process or role coverage")
    result = dict(module_sha256=sha256(image).hexdigest(), observed=totals, evidence=evidence)
    with (output/"measured.json").open("x") as stream:
        print(json.dumps(result, indent=2), file=stream)
    print("verified active delays", json.dumps(totals, sort_keys=True))


if __name__ == "__main__":
    check(len(sys.argv) == 3, "usage: active_delays.py LOCAL_ROUTER.wasm NEW_DIRECTORY")
    compare(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve())
