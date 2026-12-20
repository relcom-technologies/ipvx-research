"""Test the first request after the disjoint hold. Project binaries only."""
from contextlib import ExitStack
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from path_trial import Workers, check, digest, path, placement, register_once, wiring
from path_queue import TwoPaths, canonical, connection, elapsed, message, payload, uint
from fresh_return import FreshReturn
from return_review import FRAMES, SCHEMA, recording
from bcp.wire import Reject


class Continued(TwoPaths):
    def omit(self, node, at):
        check(node in self.channel.public and self.stopped is None and at == 2250000, "stop")
        if not self.transient:
            self.channel.stop(node)
            self.stopped = node

    def run(self, i, case):
        self.transient = case == "refresh"
        n = 1+i
        if case != "timer":
            self.flows[n] = FreshReturn(self.core[n], 3-n, (connection(n, 3-n), 1))
        self.run_pair(i, 0, "data")
        primary, backup = path(3, i, n), path(23, 0, n)
        after = primary if case == "timer" else backup
        check(self.choices == [primary, backup, after, after], "hold observations")
        flow = self.flows[n]
        self.block(n, 8, 5250002, expected=self.primary if case == "timer" else self.backup)
        if flow.pending is not None:
            self.block(n, 8, 6250002, retry=True)
        if self.transient:
            self.announce(self.primary, 5375000)
            self.announce(self.primary[::-1], 5375000)
            self.block(n, 9, 5500000, expected=self.primary)
        # Re-evaluate without transmitting after the old advertisements expire.
        now = elapsed(6500001)["now"]
        try:
            last = flow.initial(6500001, 224, up=self.up(n), now=now, clock_trusted=True)
        except Reject as err:
            check(not self.transient and err.code == "NO_AUTHORIZED_ROUTE", "unexpected rejection")
        else:
            check(self.transient and last.nodes == primary, "unexpected final selection")
        count = 9+int(self.transient)
        check(flow.pending is None and self.completed == count+1 and not self.duplicates,
              "unconfirmed continuation")
        check(self.files[n] == [payload(n, k) for k in range(count)], "continued content")
        receipts = self.core[n].journal.db.execute("SELECT source,message,phase,result,error FROM receipts")
        check(set(receipts) == {(uint(n, 32), message(n, k), 2, digest(digest(payload(n, k))), None)
                                for k in range(count)}, "continued receipts")
        rows = self.core[3-n].journal.db.execute("SELECT source,message,request FROM deliveries")
        check(set(rows) == {(uint(n, 32), message(n, k), digest(payload(n, k)))
                            for k in range(count)}, "continued journal")
        return dict(schema=SCHEMA, primary=i, case=case, roster=self.roster, frames=self.frames)


def run(task, wasm, out):
    out.mkdir(mode=0o700)
    image = digest(wasm.read_bytes()).hex()
    check(image == json.loads((HERE/"path-first.json").read_bytes())["module_sha256"], "image")
    rows, seen, traces = {}, set(), {}
    with tempfile.TemporaryDirectory() as work:
        binary = Path(work)/"router.test"
        subprocess.run(["go", "test", "-tags", "stacklab", "-c", "-o", binary, "."],
                       cwd=HERE.parent/"interop-001/goreceiver", check=True, timeout=160)
        for i, rotation, case in product(range(2), range(3), FRAMES):
            label = f"{i}-{rotation}-{case}"
            print("starting", label, flush=True)
            dest = out/(label+".json")
            with Workers(placement(i, 0, rotation), task, binary, wasm, ports=wiring(i, 0)) as routers:
                with ExitStack() as stack:
                    trial = Continued(stack, routers, i, 0)
                    register_once(seen, trial.roster)
                    capture = trial.run(i, case)
                    with dest.open("xb") as stream:
                        stream.write(canonical(capture)+b"\n")
                    stopped = path(3, i, 1+i)[4] if case != "refresh" else 0
                    check(routers.stopped == ({stopped} if stopped else set()), "stop target")
                    clean = routers.finish()
                    content = digest(b"".join(trial.files[1+i])).hex()
                    choices = [route[3] for route in trial.choices]
            row = dict(recording(dest), content=content, clean=clean, stopped=stopped, choices=choices)
            normalized = {k: v for k, v in row.items() if k != "evidence"}
            check(normalized == traces.setdefault((i, case), normalized), "post-hold comparison")
            rows[label] = row
            print("verified", label, row["trace"], flush=True)
    totals = {k: sum(row[k] for row in rows.values()) for k in ("frames", "exchanges", "lost", "clean")}
    check(totals == dict(frames=4044, exchanges=186, lost=24, clean=60) and len(seen) == 1512
          and len({row["evidence"] for row in rows.values()}) == 18, "series totals")
    check(image == digest(wasm.read_bytes()).hex(), "module changed")
    result = dict(module_sha256=image, public_keys=len(seen), totals=totals, trials=rows)
    with (out/"measured.json").open("x") as f:
        print(json.dumps(result, indent=2), file=f)
    print("verified post-hold", totals, digest(canonical(list(traces.values()))).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 4, "usage: return_trial.py TASK LOCAL_ROUTER.wasm NEW_DIRECTORY")
    run(*[Path(name).resolve(strict=True) for name in sys.argv[1:3]], Path(sys.argv[3]).resolve())
