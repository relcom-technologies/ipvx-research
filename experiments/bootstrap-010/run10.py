"""Queue before signing. Partition only registry delivery, never the data link."""
from contextlib import ExitStack
from pathlib import Path
import json
import secrets
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-009")]
from path10 import Trial
from relay9 import devices, enroll, records, S, unwrap, wrap
from rehearse9 import Witness, SLOTS, messages, verify_initial, digest, invoke, require, selected
from verify9 import encode
import cache10


RELAYS = (3, 4)
RELEASES = {"connected": 4499, "unseen": 4499, "duplicate": 4499, "boundary": 4500,
            "late": 4501, "incomplete": 4499}


def issue(tool, source, home, stack):
    for name in ("local", "journals"):
        (home/name).mkdir(mode=0o700)
    witnesses = {s: Witness(home, s) for s in SLOTS}
    actors, pairs = devices()
    roster = b"".join(w.public for w in witnesses.values())+pairs
    local = invoke(tool, ("roster", secrets.token_hex(32), secrets.token_hex(20)), roster)
    enrollment = enroll(actors, local, invoke(tool, ("questions",), local))
    base = local+enrollment
    initial, _ = messages(local, enrollment, None)
    votes = {s: w.call("initial", base, digest(local)) for s, w in witnesses.items()}
    first = b"".join(votes.values())
    verify_initial(local, initial, first)
    paths = {(r, case): stack.enter_context(Trial(source, r, local, actors, enrollment, first))
             for r in RELAYS for case in RELEASES}
    require(all(not (w.log/"decision.bin").exists() for w in witnesses.values()),
            "early withdrawal")
    mask = 14 if source == 1 else 7
    final = messages(local, enrollment, source)[1]
    paired = b""
    for s in selected(mask):
        vote = witnesses[s].call("withdraw", base+first, source, digest(final))
        paired += votes[s]+vote[1:]
    pcap = invoke(tool, ("assemble", source), base+paired)
    heads = json.loads(invoke(tool, ("check", source, digest(local)), local+pcap))
    require((heads["initial"], heads["final"]) == (digest(initial), digest(final)), "identity")
    return paths, mask, first, {"source.txt": f"{source}\n".encode(), "roster.bin": roster,
                                "local.bin": local, "enroll.bin": enrollment, "votes.bin": paired,
                                "boot.pcap": pcap}


def exercise(tool, destination, source, stack, work):
    with tempfile.TemporaryDirectory() as home:
        paths, mask, first, files = issue(tool, source, Path(home).resolve(), stack)
    require(not Path(home).exists(), "witness homes remain")
    local = files["local.bin"]
    frames, _ = records(files["boot.pcap"], 15)
    payload = unwrap(S, frames[12])
    updates = {r: wrap(r, payload[:4]+bytes([r])+payload[5:]) for r in RELAYS}
    caches = {r: work/f"copy-{r}" for r in RELAYS}
    for r in RELAYS:
        connected = paths[r, "connected"]
        require(connected.update(updates[r], 4000) == "INSTALLED", "connected")
        cache10.seed(caches[r], local, r, bytes.fromhex(connected.log["initial_update"]), updates[r])
        require(paths[r, "incomplete"].update(updates[r][:-1], 4000) == "support length",
                "partial support")
        for case in ("duplicate", "boundary"):
            trial = paths[r, case]
            require(trial.update(bytes.fromhex(trial.log["initial_update"]), 4100) == "INSTALLED",
                    "duplicate")
    for case, ms in sorted(RELEASES.items(), key=lambda pair: pair[1]):
        for r in RELAYS:
            paths[r, case].release(ms)

    logs = {}
    for r in RELAYS:
        restored = cache10.recover(caches[7-r], local, r)
        require(restored == updates[r], "copy differs")
        logs[str(r)] = {}
        for case in RELEASES:
            trial = paths[r, case]
            require(trial.update(restored, 4750) == "INSTALLED", "repair")
            require(trial.update(bytes.fromhex(trial.log["initial_update"]), 4750) == "rollback",
                    "old state accepted")
            trial.after()
            logs[str(r)][case] = trial.result()

    directory = destination/"registry"
    (directory/f"{source}-first.bin").write_bytes(first)
    target = directory/f"{source}-{mask}"
    target.mkdir()
    for name, data in files.items():
        (target/name).write_bytes(data)
    (destination/f"paths-{source}.json").write_bytes(encode(logs))


def run(tool, destination):
    require(tool.is_absolute() and tool.is_file() and destination.is_absolute(), "paths")
    destination.mkdir(mode=0o700)
    (destination/"registry").mkdir(mode=0o700)
    for source in (1, 2):
        with ExitStack() as stack, tempfile.TemporaryDirectory() as work:
            exercise(tool, destination, source, stack, Path(work))
    print("Both deployments completed. Run verify10.py before interpreting results.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: run10.py ABS_FOUNDING NEW_ABS_EVIDENCE")
    run(*map(Path, sys.argv[1:]))
