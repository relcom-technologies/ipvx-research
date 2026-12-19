"""Local ROUTE-009 regression using project routers. Never run supplier submissions here."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
TASK = "cf7b8fab3828b4ce8f0ac8725bce6e3f4c97b0d94e962aff3bd3cafc70124145"
REVIEW = "266ed839587d19d7577d900572bc3db38cc1f4e145f4716729ab24756cd51ddc"
FIRST = "5df4e7a10abc602bd4dd55b5a9c22de8e3db0587943ea9ba1266d4f778017c66"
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
    """Match the actual link session to its last delivered handshake, after BCP review."""
    frames = {sha256(raw).hexdigest(): raw for raw in map(bytes.fromhex, data["frames"])}
    # rx is a queue observation. An omitted frame still has an rx record.
    observed = Counter(tuple(row[:4]) for row in data["controls"])
    sent_confirms = lost_confirms = lost_routes = 0
    traffic = []
    for sender, receiver in ((7, 13), (13, 7)):
        for event in data["events"][sender-1]:
            if event[0] < 20_100_500 or event[1:3] != ["tx", receiver]:
                continue
            key = event[3]
            raw = frames[key]
            kind = raw[20]
            at = event[0]+100
            rows = data["events"][receiver-1]
            require(rows.count([at, "rx", sender, key]) == 1, "missing arrival")
            outcomes = [e[1] for e in rows if e[0] == at and e[2:4] == [sender, key] and e[1] != "rx"]
            if kind == 3:
                sent_confirms += 1
            if outcomes in (["loss"], ["drop"]):
                require(kind in (3, 4), "missing handshake input or transit packet")
                lost_confirms += kind == 3
                lost_routes += kind == 4
                continue
            if kind == 4:
                continue
            require(observed[receiver, at, "rx", sender] == 1, "missing participant input")
            if outcomes == ["prefer"] and kind == 1:
                continue
            require(not outcomes, "unaccepted link frame")
            traffic.append((event[0], sender, receiver, kind, raw[58:]))

    greetings, challenges, sessions = {}, {}, []
    counts = Counter()
    for at, sender, receiver, kind, body in sorted(traffic):
        if kind == 1:
            greetings[sender] = (at, body[40:72])
        elif kind == 2:
            sent, nonce = greetings[receiver]
            require(sent+100 <= at and nonce == body[80:112], "challenge did not answer HELLO")
            challenges[receiver] = (at, body[:280])
        elif kind == 3:
            sent, transcript = challenges[sender]
            require(sent+100 <= at and transcript == body[:280], "confirmation mismatch")
            sessions.append((at+100, body[248:280]))
        else:
            require(kind in (5, 6) and sessions, "missing handshake")
            installed, current = sessions[-1]
            # Both packet types end with the 208-byte hop record.
            require(installed <= at and body[-208:-176] == current, "different transit session")
            counts[sender, kind] += 1
    require(counts == {(n, k): 1 for n in (7, 13) for k in (5, 6)}, "post-recovery traffic")
    require(len({sid for _, sid in sessions}) == len(sessions), "session reused")
    require(sent_confirms == lost_confirms + len(sessions), "confirmation accounting")
    return sent_confirms, lost_confirms, len(sessions), lost_routes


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
    if live is not None:
        require(trials == live, "offline summary mismatch")
    counts = {mode: link_observations(json.loads((directory/f"pair-{mode}.json").read_bytes()))
              for mode in MODES}
    expected = {"single": (2, 1, 1, 0), "passive": (2, 1, 1, 0), "cross": (2, 1, 1, 0),
                "answer": (1, 0, 1, 1), "both": (2, 0, 2, 2)}
    require(counts == expected, "different loss or confirmation counts")
    print("7–13 confirmed by participant, sent/lost/accepted CONFIRM and lost ROUTE", counts,
          flush=True)
    return trials


def review_first(queue, source, work):
    """Only accept the exact, operator-produced 25-file archive. No supplier code."""
    expected = json.loads((HERE/"author-results.json").read_bytes())
    require((expected["task_sha256"], expected["review_sha256"]) == (TASK, REVIEW), "input digests")
    require(source.stat().st_size == 7534174, "archive size")
    with source.open("rb") as stream:
        raw = stream.read(7534175)
    require(sha256(raw).hexdigest() == FIRST, "archive digest")
    seen, exchanges = set(), 0
    with ZipFile(BytesIO(raw)) as z:
        names = {team+"/"+label.replace("/", "-")+".json"
                 for team, results in expected["trials"].items() for label in results}
        require(len(names) == len(z.namelist()) == 25 and set(z.namelist()) == names, "inventory")
        for team, results in expected["trials"].items():
            folder = work/team
            folder.mkdir(mode=0o700)
            for label, recorded in results.items():
                path = folder/(label.replace("/", "-")+".json")
                data = z.read(team+"/"+path.name)
                require(sha256(data).hexdigest() == recorded["evidence"], "wrong original recording")
                path.write_bytes(data)
            trials = review(queue, folder, None, pair_only=team != "javascript")
            require(trials.keys() == results.keys(), "missing trial")
            for label, result in trials.items():
                layout, mode = label.split("/")
                path = folder/(layout+"-"+mode+".json")
                exchanges += observe(result, mode, layout, path, seen)
                for key, value in results[label].items():
                    if key not in ("stops", "clean_exits"):
                        require(result[key] == value, "replay differs from first trial")
            print("reviewed", team, len(trials), flush=True)
    require(len(seen) == expected["distinct_public_keys"] == 2100 and exchanges == 150, "coverage")
    print("verified 25 original data files, 150 exchanges and 2100 distinct public keys")



def participant(task, queue, mode, layout, path):
    controller = HERE/"router-js/run.mjs"
    p = subprocess.run(["node", controller, task, queue, mode, layout, path],
                       capture_output=True, timeout=135)
    counts = json.loads(p.stderr)
    print("controller", counts, flush=True)
    require(p.returncode == 0, "controller failed for "+layout+"/"+mode)
    require(counts["stops"] == counts["restarts"], "missing restart")
    return json.loads(p.stdout), counts["stops"], counts["cleanExits"]



def exercise(task, queue, folder, seen, *, js=None, binary=None, wasm=None):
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
                result, killed = mixed_pair.run(mode, js, path, task, queue, binary, wasm=wasm)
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
    require(action in ("javascript", "mixed", "review-first"), "unknown action")
    if action != "review-first":
        output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        task, queue = unpack(Path(work))
        if action == "review-first":
            return review_first(queue, output, Path(work))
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
    require(len(sys.argv) == 3, "usage: author_trial.py javascript|mixed NEW_DIRECTORY or review-first FIRST_TRIALS_ZIP")
    main(sys.argv[1], Path(sys.argv[2]).resolve())
