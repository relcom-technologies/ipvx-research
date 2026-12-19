"""Vary only when the time suppliers hear the withdrawal on relay 4."""
from contextlib import closing
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run13 import Client, ISSUES, Issuer, Sources, Trial, chain, devices, require, write


def schedule(mode):
    for h, ms in enumerate(ISSUES[:4], 1):
        yield ms, "exact", h, 0
    yield 8100, "exact", 4, 0
    for ms in (9000, 9001, 9002, 9749, 9750, 10499, 10500, 10501):
        if ms == 9001:
            yield ms, "restart", 0, 0
        elif mode == "split" and ms < 9750:
            yield ms, "mixed", 5, 0
        else:
            arrived = ms >= {"prompt": 9000, "split": 9750, "delayed": 9750, "last": 10501}[mode]
            yield ms, "exact", 5 if arrived else 4, 0


def deployment(root, home, source):
    actors, _ = devices()
    issuer = Issuer(home, actors)
    updates = [issuer.issue(ms//1000, source if ms >= 9000 else 0) for ms in ISSUES]
    doc = dict(local=issuer.local.hex(), enrollment=issuer.enrollment.hex(),
               updates=[[u[r].hex() for r in (3, 4)] for u in updates])
    heads, frames, _, _ = chain(doc, source, set())
    with Sources(heads[1].profile) as clocks:
        write(root/f"chain-{source}.json", dict(doc, clock_keys=clocks.keys.hex()))
        for mode in ("prompt", "split", "delayed", "last"):
            p = Trial(source, 4, issuer.local, actors, issuer.enrollment, issuer.first_votes)
            with closing(Client(home/f"{mode}.sqlite", issuer.local, 4, clocks.keys)) as p.client:
                steps = schedule(mode)
                events = [p.event(next(steps), frames, heads, clocks)]
                with p:
                    for step in steps:
                        ms = step[0]
                        if ms == 10501:
                            # Only this follow-up ends with delayed H5 on relay 4.
                            p.tick(ms)
                            p.client.call(ms, "put", frame=frames[5, 4].hex())
                            require(p.reader.update(frames[5, 4]) == "INSTALLED", "late update")
                        row = p.event(step, frames, heads, clocks)
                        if ms == 10501:
                            row["arrival"] = 5
                        events.append(row)
                    write(root/f"{source}-{mode}.json", dict(events=events, path=p.result()))


def run(root):
    require(root.is_absolute(), "absolute path")
    root.mkdir(mode=0o700)
    for source in (1, 2):
        with tempfile.TemporaryDirectory() as home:
            deployment(root, Path(home), source)
        require(not Path(home).exists(), "temporary storage remains")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: delay13.py NEW_ABSOLUTE_PUBLIC_DIRECTORY")
    run(Path(sys.argv[1]))
    print("Both deployments finished. Verify the public directory before use.")
