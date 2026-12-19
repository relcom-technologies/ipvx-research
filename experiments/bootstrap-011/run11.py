"""Interleave new signatures with packet traffic. No network services."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from issuer11 import Issuer
from path11 import PathLab
from relay9 import devices
from bootstrap import require
from archive11 import recover


REPAIRS = {"continuous": (), "two-gaps": (5, 8), "hidden": (6,)}
PROBE = (3001, 4499, 4500, 5999, 6000, 7499, 7500, 9000, 10499, 10500, 11999,
         12011, 14999, 15000, 16499, 16500, 18000, 20999, 21011, 23999, 25499, 25500)


def write(target, data):
    with target.open("x", encoding="ascii") as f:
        json.dump(data, f, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n")


class Experiment:
    def __init__(self, path, mode):
        self.path, self.mode, self.events = path, mode, []
        self.skip = {n-i for n in REPAIRS[mode] for i in (2, 1)}
        self.stages = {3000*(n-1)+j: j for n in REPAIRS[mode] for j in range(8)}
        self.refresh = ((3000, 7499, 10499, 15010, 19500, 24000) if mode == "hidden"
                        else (3000, 7499, 12010, 16499, 21010))

    def apply(self, ms, origin, raw=None):
        reader = self.path.reader
        if raw is None:
            reader.reopen()
            outcome = "REOPENED"
        else:
            try:
                outcome = reader.update(raw)
            except ValueError as exc:
                if str(exc) not in ("gap", "rollback", "support length"):
                    raise
                outcome = str(exc)
        self.events.append(dict(ms=ms, via=origin, outcome=outcome, **reader.state(),
                                frame_sha256=sha256(raw).hexdigest() if raw else None))

    def step(self, ms, chain):
        p = self.path
        p.tick(ms)
        n = len(chain)
        stage = self.stages.get(ms)
        if ms % 3000 == 0 and ms <= 21000 and n not in self.skip:
            self.apply(ms, "live", chain[-1][p.r])
        if ms == 3000:
            p.release()
        if stage in (1, 5):
            self.apply(ms, "reopen")
        elif stage in (2, 3, 4, 6, 7):
            if stage == 2:
                self.saved = recover(b"".join(row[7-p.r] for row in chain), p.r)
            index = {2: 0, 3: 1, 4: 2, 6: 2, 7: 1}[stage]
            frame = self.saved[index]
            self.apply(ms, "copy", frame[:-1] if stage == 4 else frame)
        if ms in self.refresh:
            p.renew()
        if ms in PROBE or stage is not None:
            for src in (p.a, p.b):
                p.probe(src)


def deployment(root, source, home, stack):
    actors, _ = devices()
    issuer = Issuer(home, actors, source)
    chain = [issuer.issue(1)]
    trials = []
    ticks = set(range(3000, 21001, 3000)) | set(PROBE)
    for relay in (3, 4):
        for mode in REPAIRS:
            path = stack.enter_context(PathLab(source, relay, issuer.local, actors, issuer.enrollment,
                                               issuer.first_votes))
            require(bytes.fromhex(path.log["initial_update"]) == chain[0][relay], "initial frame")
            trial = Experiment(path, mode)
            trials.append(trial)
            ticks.update(trial.stages)
            ticks.update(trial.refresh)
    for ms in sorted(ticks):
        if ms == len(chain)*3000 and len(chain) < 8:
            chain.append(issuer.issue(len(chain)+1))
        for trial in trials:
            trial.step(ms, chain)
    require(len(chain) == 8, "missing issuance")
    write(root/f"chain-{source}.json", dict(local=issuer.local.hex(), enrollment=issuer.enrollment.hex(),
                                            updates=[[row[r].hex() for r in (3, 4)] for row in chain]))
    for trial in trials:
        name = f"{source}-{trial.path.r}-{trial.mode}.json"
        write(root/name, dict(events=trial.events, path=trial.path.result()))


def run(root):
    require(root.is_absolute(), "absolute path")
    root.mkdir(mode=0o700)
    for source in (1, 2):
        with tempfile.TemporaryDirectory() as home, ExitStack() as stack:
            deployment(root, source, Path(home), stack)
        require(not Path(home).exists(), "private directory remains")
    print("Both deployments finished. Replay with verify11.py.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: run11.py NEW_ABSOLUTE_PUBLIC_DIRECTORY")
    run(Path(sys.argv[1]))
