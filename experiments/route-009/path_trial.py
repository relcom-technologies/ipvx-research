"""Run four trusted router processes in a local two-path trial."""
from collections import Counter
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
from profile8 import path, payload
from path_kit import package
from path_queue import MODES, SCHEMA, wiring
from path_review import recording
from transit_workers import Workers

KINDS = ("wasm", "js", "go")


def placement(i, j, rotation):
    return [KINDS[(n + rotation) % 3] for n in (j, i+j, i, i+2*j)]


def trial(i, j, mode, rotation, task, binary, wasm, controller, dest, seen):
    ports = wiring(i, j)
    nodes = list(ports)
    origin = 1 + (i+j) % 2
    expected = None
    if mode != "steady":
        expected = nodes[int((origin == 1) == (mode == "data"))]
    with Workers(placement(i, j, rotation), task, binary, wasm, ports=ports) as routers, ExitStack() as stack:
        queue = subprocess.Popen([sys.executable, "-IB", controller, str(i), str(j), mode, dest],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        stack.callback(close_process, queue)
        check(receive(queue) == dict(schema=SCHEMA, nodes=nodes, profile=PROFILE.hex()), "greeting")
        send(queue, routers.public)
        roster = receive(queue)
        register_once(seen, roster)
        routers.boot(roster)
        for k, node in enumerate(nodes):
            check(receive(queue) == dict(op="boot", node=node, peer=0, us=0, frame=""), "boot")
            send(queue, dict(Ready=routers.ready[node], Probes=routers.controls[k][5],
                             Disposition="", Code="", Frames=[]))
        while True:
            event = receive(queue)
            if event.get("done") is True:
                break
            if event["op"] == "stop":
                check(expected is not None and event == dict(op="stop", us=2250000, node=expected),
                      "unexpected child stop")
                routers.stop(expected)
                send(queue, True)
                continue
            node, peer, us = event["node"], event["peer"], event["us"]
            raw = bytes.fromhex(event["frame"]) if event["op"] == "rx" else None
            check(raw is not None or event["op"] == "hello", "queue event")
            answer = routers.call(node, us, peer, raw)
            if us >= 1500000:
                check(routers.ready[node] and routers.idle[node], "router status")
            frames = [] if answer is None else [dict(Peer=answer[0], Frame=answer[1].hex())]
            send(queue, dict(Ready=routers.ready[node], Probes=routers.controls[-1][5],
                             Disposition="", Code="", Frames=frames))
        queue.stdin.close()
        check(queue.stdout.read(1) == b"" and queue.wait(timeout=5) == 0, "queue exit")
        check(routers.stopped == (set() if expected is None else {expected}), "stop count")
        clean = routers.finish()
        controls = digest(canonical(routers.controls)).hex()

    result = recording(dest)
    content = b"".join(payload(origin, index) for index in range(8))
    check((result["primary"], result["backup"], result["mode"]) == (i, j, mode), "path assignment")
    primary, spare = list(path(3, i, origin)), list(path(23, j, origin))
    choices = [primary, primary if mode == "steady" else spare, primary, primary]
    check(event == dict(done=True, mode=mode, frames=result["frames"], exchanges=9, choices=choices,
                        duplicates=int(mode == "receipt"), size=len(content),
                        content=digest(content).hex(), evidence=result["evidence"]), "queue summary")
    return dict(result, clean=clean, stopped=expected or 0, controls=controls,
                choices=[route[3] for route in event["choices"]],
                duplicates=event["duplicates"], content=event["content"])


def compare(task, wasm, dest, rotation):
    check(rotation in range(3), "expected rotation 0, 1 or 2")
    dest.mkdir(mode=0o700)
    image = digest(wasm.read_bytes()).hex()
    check(image == "558f3dd872b75892f32f740766a906190d0ae0113fd44bc3b16ccac5576c9d1a",
          "unexpected placement image")
    baseline = json.loads((HERE/"path-first.json").read_bytes())
    seen, evidence, coverage = set(), {}, Counter()
    pairs = [Counter(), Counter()]
    with tempfile.TemporaryDirectory() as work:
        with ZipFile(BytesIO(package(True))) as z:
            z.extractall(Path(work)/"queue")
        controller = Path(work)/"queue/experiments/route-009/path_queue.py"
        binary = Path(work)/"router.test"
        subprocess.run(["go", "test", "-tags", "stacklab", "-c", "-o", binary, "."],
                       cwd=HERE.parent/"interop-001/goreceiver", check=True, timeout=160)
        for i, j in product(range(6), repeat=2):
            assignment = placement(i, j, rotation)
            coverage.update(zip(wiring(i, j), assignment, strict=True))
            for index in (0, 1):
                pairs[index][tuple(assignment[2*index:2*index+2])] += 1
            for mode in MODES:
                label = f"{i}-{j}-{mode}"
                print("starting", label, *assignment, flush=True)
                row = trial(i, j, mode, rotation, task, binary, wasm, controller, dest/(label+".json"), seen)
                print("observed", label, canonical(row).decode("ascii"), flush=True)
                first = baseline["trials"][label]
                check(first["evidence"] != row["evidence"] and row == dict(
                    first, evidence=row["evidence"], choices=row["choices"]), "trial comparison " + label)
                evidence[label] = row
                print("reviewed", label, row["trace"], flush=True)
    check(all(len(counter) == 9 and set(counter.values()) == {4} for counter in pairs),
          "ordered pair coverage")
    check(len(coverage) == 72 and set(coverage.values()) == {2}, "assignment coverage")
    check(len(seen) == 9072 and len({r["evidence"] for r in evidence.values()}) == 108,
          "series coverage")
    check(image == digest(wasm.read_bytes()).hex(), "module changed")
    totals = {k: sum(row[k] for row in evidence.values())
              for k in ("frames", "exchanges", "lost", "duplicates", "clean")}
    check(totals == dict(frames=21708, exchanges=972, lost=72, duplicates=36, clean=360),
          "unexpected totals")
    totals["killed"] = sum(bool(row["stopped"]) for row in evidence.values())
    check(totals["killed"] == 72, "stopped process count")
    result = dict(module_sha256=image, public_keys=len(seen), rotation=rotation, totals=totals,
                  trials=evidence)
    with (dest/"measured.json").open("x") as stream:
        print(json.dumps(result, indent=2), file=stream)
    print("verified two-path trials", image, rotation, len(seen), totals, flush=True)


if __name__ == "__main__":
    check(len(sys.argv) == 5, "usage: path_trial.py TASK LOCAL_ROUTER.wasm NEW_DIRECTORY ROTATION")
    compare(*[Path(name).resolve(strict=True) for name in sys.argv[1:3]],
            Path(sys.argv[3]).resolve(), int(sys.argv[4]))
