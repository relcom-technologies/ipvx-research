"""Compare only this project's locally built WebAssembly and Go routers."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from author_trial import MODES, exercise, require, unpack


def compare(module, output):
    output.mkdir(mode=0o700)
    image = module.read_bytes()
    require(image.startswith(b"\0asm") and len(image) <= 1 << 20, "local module")
    seen = set()
    observations = {}
    with tempfile.TemporaryDirectory() as work:
        task, queue = unpack(Path(work))
        binary = Path(work)/"router.test"
        subprocess.run(["go", "test", "-tags", "stacklab", "-c", "-o", binary, "."],
                       cwd=HERE.parent/"interop-001/goreceiver", check=True, timeout=160)
        for placement in ("pair", 7, 13):
            folder = output/f"wasm-{placement}"
            print("WebAssembly", placement, flush=True)
            exercise(task, queue, folder, seen, js=placement, binary=binary, wasm=module)
            live = json.loads(folder.with_suffix(".json").read_bytes())
            for mode in MODES:
                row = live["pair/"+mode]
                observations[f"{placement}/{mode}"] = {k: row[k] for k in (
                    "evidence", "readiness", "trace", "frames", "events", "samples", "restored")}
    require(module.read_bytes() == image and len(seen) == 1260, "module changed or wrong key coverage")
    result = dict(module_sha256=sha256(image).hexdigest(), module_bytes=len(image),
                  public_keys=len(seen), trials=observations)
    with (output/"measured.json").open("x") as stream:
        print(json.dumps(result, indent=2), file=stream)
    print("verified active router", result["module_sha256"], len(image), "bytes", len(seen), "keys")


if __name__ == "__main__":
    require(len(sys.argv) == 3, "usage: active_trial.py LOCAL_ROUTER.wasm NEW_DIRECTORY")
    compare(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve())
