"""Local ROUTE-009 regression using project routers. Never run supplier submissions here."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
TASK = "cf7b8fab3828b4ce8f0ac8725bce6e3f4c97b0d94e962aff3bd3cafc70124145"
REVIEW = "266ed839587d19d7577d900572bc3db38cc1f4e145f4716729ab24756cd51ddc"
MODES = ("single", "passive", "cross", "answer", "both")
LAYOUTS = {"node7": [7], "node13": [13], "pair": [7, 13]}
STOPS = {"single": [7], "passive": [13], "cross": [7, 13], "answer": [13], "both": [7]}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unpack(work):
    packs = work/"material"
    subprocess.run([sys.executable, "-I", "-B", HERE/"port_kit.py", packs], check=True)
    for name, expected in (("exercise", TASK), ("review", REVIEW)):
        path = packs/(name+".zip")
        require(sha256(path.read_bytes()).hexdigest() == expected, "changed archive")
        with ZipFile(path) as z:
            z.extractall(work/name)
    return work/"exercise", work/"review/experiments/route-009/router_port.py"


def link_observations(data):
    """Count both directions on the tested link after restart. Run after BCP review."""
    frames = {}
    for value in data["frames"]:
        raw = bytes.fromhex(value)
        frames[sha256(raw).hexdigest()] = raw[20]
    transfers, handshake = [], Counter()
    for sender in (7, 13):
        receiver = 20-sender
        counts = Counter()
        for event in data["events"][sender-1]:
            if event[0] < 20_100_500 or event[1:3] != ["tx", receiver]:
                continue
            key = event[3]
            kind = frames[key]
            if kind in (1, 2, 3):
                handshake[kind] += 1
            if kind in (5, 6):
                counterpart = [event[0]+100, "rx", sender, key]
                require(data["events"][receiver-1].count(counterpart) == 1, "missing data receipt")
                counts[kind] += 1
        require(counts == {5: 1, 6: 1}, "post-recovery traffic on link 7–13")
        transfers.append([sender, receiver, counts[5], counts[6]])
    require(set(handshake) == {1, 2, 3}, "incomplete recovery traffic")
    return transfers


def observe(report, mode, layout, path, seen):
    raw = path.read_bytes()
    require(report["done"] is True and report["mode"] == mode and report["nodes"] == LAYOUTS[layout]
            and report["evidence"] == sha256(raw).hexdigest(), "wrong trial or evidence")
    restarts = sorted(set(LAYOUTS[layout]).intersection(STOPS[mode]))
    require(report["restored"] == restarts, "restart set")
    data = json.loads(raw)
    keys = {k for pair in data["roster"] for k in pair}
    require(len(keys) == 84 and seen.isdisjoint(keys), "repeated public key")
    seen.update(keys)
    exchanges = 0
    for end in (1, 2):
        received = Counter((e[2], e[3]) for e in data["events"][end-1] if e[1] == "deliver")
        require(received == Counter((j, k) for j in (1, 2, 3) for k in (5, 6)), "delivery count")
        exchanges += sum(count for (_, kind), count in received.items() if kind == 6)
    return exchanges


def review(queue, directory, live, *, pair_only=False):
    """Re-open files without any running participant, then compare every field."""
    def run(*args):
        return json.loads(subprocess.check_output([sys.executable, "-I", "-B", queue, *args],
                                                  timeout=120))
    if pair_only:
        trials = {"pair/"+m: run("review", m, "pair", directory/f"pair-{m}.json") for m in MODES}
    else:
        replay = run("series", directory)
        require(replay["keys"] == 1260, "series keys")
        trials = replay["trials"]
    require(trials == live, "offline summary mismatch")
    for mode in MODES:
        link_observations(json.loads((directory/f"pair-{mode}.json").read_bytes()))

def participant(task, queue, mode, layout, path):
    controller = HERE/"router-js/run.mjs"
    p = subprocess.run(["node", controller, task, queue, mode, layout, path],
                       capture_output=True, timeout=135)
    counts = json.loads(p.stderr)
    print("controller", counts, flush=True)
    require(p.returncode == 0, "controller failed for "+layout+"/"+mode)
    require(counts["stops"] == counts["restarts"], "missing restart")
    return json.loads(p.stdout), counts["stops"], counts["cleanExits"]



def exercise(task, queue, folder, seen, *, js=None, binary=None):
    if js is not None:
        sys.path.insert(0, str(HERE))
        import mixed_pair

    labels = LAYOUTS if js is None else {"pair": [7, 13]}
    folder.mkdir(mode=0o700)
    live = {}
    counts = Counter()
    for layout, nodes in labels.items():
        for mode in MODES:
            label = layout+"/"+mode
            path = folder/f"{layout}-{mode}.json"
            print("starting", label, flush=True)
            if js is None:
                result, stopped, exits = participant(task, queue, mode, layout, path)
            else:
                result, killed = mixed_pair.run(mode, js, path, task, queue, binary)
                stopped, exits = len(killed), len(nodes)
            require(exits == len(nodes) and stopped == len(result["restored"]), "controller exits")
            counts["exchanges"] += observe(result, mode, layout, path, seen)
            counts.update(trials=1, initial=len(nodes), replaced=stopped, clean=exits,
                          samples=result["samples"], events=result["events"], frames=result["frames"])
            live[label] = result
    expected = (dict(trials=15, initial=20, replaced=12, clean=20, samples=560,
                     frames=16356, events=35163, exchanges=90) if js is None else
                dict(trials=5, initial=10, replaced=6, clean=10, samples=280,
                     frames=5452, events=11721, exchanges=30))
    require(counts == expected, "different full-set counts")
    review(queue, folder, live, pair_only=js is not None)
    with folder.with_suffix(".json").open("x") as out:
        print(json.dumps(live, sort_keys=True, indent=2), file=out)
    print("verified", folder.name, json.dumps(counts, sort_keys=True), flush=True)


def main(action, output):
    require(action in ("javascript", "mixed"), "expected javascript or mixed")
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        task, queue = unpack(Path(work))
        seen = set()
        if action == "javascript":
            subprocess.run(["node", HERE/"router-js/check.mjs", task], check=True, timeout=30)
            exercise(task, queue, output/"javascript", seen)
            require(len(seen) == 1260, "key coverage")
        else:
            binary = Path(work)/"router.test"
            subprocess.run(["go", "test", "-tags", "stacklab", "-c", "-o", binary, "."],
                           cwd=HERE.parent/"interop-001/goreceiver", check=True)
            for js in (7, 13):
                exercise(task, queue, output/f"javascript-{js}", seen, js=js, binary=binary)
            require(len(seen) == 840, "key coverage")
        print("distinct public keys", len(seen))


if __name__ == "__main__":
    require(len(sys.argv) == 3, "usage: author_trial.py javascript|mixed NEW_DIRECTORY")
    main(sys.argv[1], Path(sys.argv[2]).resolve())
