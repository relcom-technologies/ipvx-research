"""Cross-connect trusted local Wasm, JS and Go processes on the transit queue."""
from contextlib import ExitStack
from io import BytesIO
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from mixed_pair import check, close_process, receive, send
from router_port import PROFILE, canonical, digest, register_once
from transit_queue import MODES, SCHEMA
from transit_kit import package
from transit_review import baseline, recording
from transit_workers import Workers

KINDS = ("wasm", "js", "go")


def trial(placement, task, binary, wasm, mode, dest, seen, controller):
    """Treat the queue as a separate task with only the public port messages."""
    with Workers(placement, task, binary, wasm) as pair, ExitStack() as stack:
        queue = subprocess.Popen([sys.executable, "-IB", controller, mode, dest],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        stack.callback(close_process, queue)
        check(receive(queue) == dict(schema=SCHEMA, nodes=[7, 13], profile=PROFILE.hex()), "greeting")
        send(queue, pair.public)
        roster = receive(queue)
        register_once(seen, roster)
        pair.boot(roster)
        for i, n in enumerate((7, 13)):
            check(receive(queue) == dict(op="boot", node=n, peer=0, us=0, frame=""), "boot order")
            send(queue, dict(Ready=pair.ready[n], Probes=pair.controls[i][5],
                             Disposition="", Code="", Frames=[]))
        pending = set()
        while True:
            event = receive(queue)
            if event.get("done") is True:
                break
            n, peer, us = event["node"], event["peer"], event["us"]
            raw = bytes.fromhex(event["frame"]) if event["op"] == "rx" else None
            check(raw is not None or event["op"] == "hello", "queue event")
            answer = pair.call(n, us, peer, raw)
            if us >= 2000000:
                if raw[20] == 1:
                    check(n not in pending, "overlapping attempt")
                    pending.add(n)
                elif raw[20] == 3:
                    pending.remove(n)
                check(pair.ready[n] and pair.idle[n] == (n not in pending), "pending status")
            frames = [] if answer is None else [dict(Peer=answer[0], Frame=answer[1].hex())]
            send(queue, dict(Ready=pair.ready[n], Probes=pair.controls[-1][5],
                             Disposition="", Code="", Frames=frames))
        queue.stdin.close()
        check(not pending and queue.stdout.read(1) == b"" and queue.wait(timeout=5) == 0, "queue exit")
        clean = pair.finish()
        check(len(pair.controls) == (490 if mode == "steady" else 586), "worker event count")
        controls = digest(canonical(pair.controls)).hex()

    # With all processes gone, check the exact public recording from scratch.
    summary = recording(dest, mode)
    check(event == dict(done=True, mode=mode, frames=summary["frames"], exchanges=summary["exchanges"],
                        delivery=event["delivery"], evidence=summary["evidence"]), "queue summary")
    return dict(summary, delivery=event["delivery"], controls=controls, clean=clean)


def compare(task, wasm, dest):
    dest.mkdir(mode=0o700)
    image = digest(wasm.read_bytes()).hex()
    expected = baseline()
    check(image == expected["module_sha256"], "unexpected active image")
    seen, modes, evidence = set(), {}, {}
    delivery = None
    with tempfile.TemporaryDirectory() as work:
        # Run the queue from the exact locally generated supplier bundle.
        with ZipFile(BytesIO(package(True))) as z:
            z.extractall(Path(work)/"queue")
        controller = Path(work)/"queue/experiments/route-009/transit_queue.py"
        binary = Path(work)/"router.test"
        subprocess.run(["go", "test", "-tags", "stacklab", "-c", "-o", binary, "."],
                       cwd=HERE.parent/"interop-001/goreceiver", check=True, timeout=160)
        for placement in product(KINDS, repeat=2):
            for mode in MODES:
                label = "-".join((*placement, mode))
                print("starting", label, flush=True)
                row = trial(placement, task, binary, wasm, mode, dest/(label+".json"), seen, controller)
                evidence[label] = row.pop("evidence")
                check(row == modes.setdefault(mode, row), "normalized comparison " + label)
                reference = expected["modes"][mode]
                check(all(row[k] == value for k, value in reference.items()), "first run " + label)
                delivery = delivery or row["delivery"]
                check(row["delivery"] == delivery, "application outcomes differ")
                print("reviewed", label, row["trace"], flush=True)
    check(len(seen) == 1512 and len(set(evidence.values())) == 18, "series coverage")
    check(image == digest(wasm.read_bytes()).hex(), "module changed")
    result = dict(module_sha256=image, public_keys=len(seen), modes=modes, evidence=evidence)
    with (dest/"measured.json").open("x") as stream:
        print(json.dumps(result, indent=2), file=stream)
    print("verified in-flight transit", json.dumps(modes, sort_keys=True), flush=True)


if __name__ == "__main__":
    check(len(sys.argv) == 4, "usage: transit_trial.py COMPONENT_TASK LOCAL_ROUTER.wasm NEW_DIRECTORY")
    compare(*[Path(name).resolve(strict=True) for name in sys.argv[1:3]], Path(sys.argv[3]).resolve())
