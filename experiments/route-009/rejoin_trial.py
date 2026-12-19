"""Drive four trusted local project routers against the packaged rejoin queue."""
from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from mixed_pair import check, close_process, receive, send
from path_trial import PROFILE, Workers, canonical, digest, path, payload, placement, register_once, wiring
from rejoin_kit import package
from rejoin_review import SCHEMA, recording
from rejoin_series import KINDS, cases, label, series


def trial(i, j, mode, timing, kinds, task, binary, wasm, controller, dest, seen):
    ports = wiring(i, j)
    n = 1+(i+j) % 2
    target = path(3, i, n)[4 if mode == "data" else 3]
    with Workers(kinds, task, binary, wasm, ports=ports) as routers, ExitStack() as stack:
        queue = subprocess.Popen([sys.executable, "-IB", controller, str(i), str(j), mode, timing, dest],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        stack.callback(close_process, queue)
        check(receive(queue) == dict(schema=SCHEMA, nodes=list(ports), profile=PROFILE.hex()), "greeting")
        send(queue, routers.public)
        roster = receive(queue)
        register_once(seen, roster)
        routers.boot(roster)
        for k, node in enumerate(ports):
            check(receive(queue) == dict(op="boot", node=node, peer=0, us=0, frame=""), "initial boot")
            send(queue, dict(Ready=routers.ready[node], Probes=routers.controls[k][5],
                             Disposition="", Code="", Frames=[]))
        while True:
            event = receive(queue)
            if event.get("done") is True:
                break
            if event["op"] == "stop":
                check(event == dict(op="stop", us=2_250_000, node=target), "stop event")
                routers.stop(target)
                send(queue, True)
                continue
            node, peer, us = event["node"], event["peer"], event["us"]
            if event["op"] == "boot":
                check(event == dict(op="boot", node=target, peer=0, us=5_375_000, frame=""), "restart")
                routers.resume(node, us, roster)
                answer = None
            else:
                raw = bytes.fromhex(event["frame"]) if event["op"] == "rx" else None
                check(raw is not None or event["op"] == "hello", "queue event")
                answer = routers.call(node, us, peer, raw)
                if 1_500_000 <= us < 5_375_000 or us >= 5_875_000:
                    check(routers.ready[node] and routers.idle[node], "router status")
            frames = [] if answer is None else [dict(Peer=answer[0], Frame=answer[1].hex())]
            send(queue, dict(Ready=routers.ready[node], Probes=routers.controls[-1][5],
                             Disposition="", Code="", Frames=frames))
        queue.stdin.close()
        check(queue.stdout.read(1) == b"" and queue.wait(timeout=5) == 0, "queue exit")
        check(not routers.stopped and routers.resumed == {target}, "restart count")
        clean = routers.finish()
        controls = digest(canonical(routers.controls)).hex()

    row = recording(dest)
    content = b"".join(payload(n, index) for index in range(12))
    check((row["primary"], row["backup"], row["mode"], row["timing"], row["target"]) ==
          (i, j, mode, timing, target), "wrong case")
    check(event == dict(done=True, mode=mode, timing=timing, frames=row["frames"], exchanges=14,
                        duplicates=int(mode == "receipt"), size=len(content), content=digest(content).hex(),
                        evidence=row["evidence"], available=timing == "early"), "queue summary")
    return dict(row, controls=controls, content=event["content"], duplicates=event["duplicates"],
                available=event["available"], restarted=routers.kinds[target], clean=clean)


def run(task, wasm, out, singles=False):
    image = digest(wasm.read_bytes()).hex()
    check(image == "558f3dd872b75892f32f740766a906190d0ae0113fd44bc3b16ccac5576c9d1a", "image")
    out.mkdir(mode=0o700)
    seen, rows = set(), {}
    with tempfile.TemporaryDirectory() as work:
        with ZipFile(BytesIO(package(True))) as z:
            z.extractall(Path(work)/"queue")
        controller = Path(work)/"queue/experiments/route-009/rejoin_queue.py"
        binary = Path(work)/"router.test"
        subprocess.run(["go", "test", "-tags", "stacklab", "-c", "-o", binary, "."],
                       cwd=HERE.parent/"interop-001/goreceiver", check=True, timeout=160)
        for variant in (KINDS if singles else range(3)):
            rotation = None if singles else variant
            folder = out/variant if singles else out
            if singles:
                folder.mkdir(mode=0o700)
                rows = {}
            for args in cases():
                key = label(rotation, *args)
                kinds = [variant]*4 if singles else placement(*args[:2], rotation)
                print("starting", variant, key, flush=True)
                dest = folder/(key+".json")
                row = trial(*args, kinds, task, binary, wasm, controller, dest, seen)
                print("observed", variant, key, canonical(row).decode("ascii"), flush=True)
                rows[key] = row
            if singles:
                with (out/(variant+".json")).open("xb") as f:
                    f.write(canonical(rows)+b"\n")
                # The public reader receives only 48 recordings, exactly as
                # it would when the controller belongs to a third party.
                print("verified supplier", variant, canonical(series(folder, False)).decode("ascii"), flush=True)
    check(len(seen) == 12096 and digest(wasm.read_bytes()).hex() == image, "series keys or image")
    if not singles:
        with (out/"measured.json").open("xb") as f:
            f.write(canonical(dict(module_sha256=image, trials=rows))+b"\n")
        print("verified rejoin", canonical(series(out)).decode("ascii"), flush=True)


if __name__ == "__main__":
    check(len(sys.argv) == 4 or (len(sys.argv) == 5 and sys.argv[4] == "singles"),
          "usage: rejoin_trial.py TASK LOCAL_ROUTER.wasm NEW_DIRECTORY [singles]")
    run(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve(strict=True),
        Path(sys.argv[3]), len(sys.argv) == 5)
