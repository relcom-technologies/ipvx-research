"""Replay all 72 gap recordings without launching routers or an endpoint."""
from collections import Counter
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from gap_review import CASES, bounded, canonical, check, digest, document, recording
from rejoin_series import KINDS, costs, path, payload


def declarations(row, rotation, local):
    case, src = row["case"], row["origin"]
    events = [[6_500_001, "waiting"],
              [6_625_000, {"withdraw": "POLICY_DENIED", "clock": "TIME_UNTRUSTED"}.get(case, "waiting")]]
    if case == "cancel":
        events.append([6_750_000, "cancelled"])
    outcome = {"before": "started", "equal": "EXPIRED", "after": "EXPIRED"}.get(case, "empty")
    events.extend([[6_750_000, outcome], [6_750_000, "empty"], [7_000_000, "empty"]])
    sent = int(case == "before")
    content = b"".join(payload(src, k) for k in range(11+sent))
    slot = row["backup"] + path(3, 1)[3:5].index(row["target"])
    router = KINDS[(slot+rotation) % 3]
    controls = local["controls"]
    check(type(controls) is str and len(controls) == 64 and bytes.fromhex(controls).hex() == controls,
          "controller digest")
    expected = dict(events=events, content=digest(content).hex(), completed=12+sent,
                    deadline=6_750_001-{"equal": 1, "after": 2}.get(case, 0), router=router,
                    target=row["target"], clean=4, duplicates=int(row["mode"] == "receipt"),
                    controls=controls)
    check(canonical(local) == canonical(expected), "local observations")
    return router


def series(folder, seen):
    check(folder.is_dir() and not folder.is_symlink(), "recording directory")
    trials = {f"{r}-{j}-{mode}-{case}": (r, j, mode, case)
              for r, j, mode, case in product(range(3), (1, 2), ("data", "receipt"), CASES)}
    check({f.name for f in folder.iterdir()} == {k+".json" for k in trials} | {"local.json"},
          "gap inventory")
    raw_local = bounded(folder/"local.json", 65536)
    local = document(raw_local)
    check(set(local) == set(trials) and canonical(local)+b"\n" == raw_local, "local inventory")
    before = len(seen)
    totals, restarts = Counter(), Counter()
    public, manifest, traces = {}, [], {}
    for key in sorted(trials):
        rotation, j, mode, case = trials[key]
        item = folder/(key+".json")
        row = recording(item)
        check((row["backup"], row["mode"], row["case"]) == (j, mode, case), "case identity")
        raw = bounded(item, 1 << 20)
        sha = digest(raw).hex()
        check(sha == row.pop("evidence"), "changed recording")
        manifest.append(f"{sha}  {item.name}\n")
        keys = {k for pair in document(raw)["roster"] for k in pair}
        check(len(keys) == 84 and seen.isdisjoint(keys), "registration reuse")
        seen.update(keys)
        router = declarations(row, rotation, local[key])
        restarts[row["target"], router] += 1
        sent = int(case == "before")
        size, omitted = costs(mode)
        check(row["octets"] == size-(2-sent)*7*(1514+1476) and row["omitted"] == omitted,
              "gap byte counts")
        totals.update({k: row[k] for k in ("frames", "exchanges", "lost", "octets", "omitted")})
        totals.update(starts=sent, discards=1-sent, clean=local[key]["clean"],
                      duplicates=local[key]["duplicates"])
        group = (j, mode, sent)
        pair = row["trace"], local[key]["controls"]
        check(pair == traces.setdefault(group, pair), "wire or controller mismatch")
        public[key] = row
    check(len(traces) == 8 and len(restarts) == 6 and set(restarts.values()) == {12},
          "gap placement coverage")
    return dict(trials=len(trials), public_keys=len(seen)-before, totals=dict(totals),
                public=digest(canonical(public)).hex(), local=digest(raw_local).hex(),
                manifest=digest("".join(manifest).encode("ascii")).hex())


def verify(folder, original, seen):
    result = series(folder, seen)
    expected = document(bounded(HERE/"gap-first.json", 4096))
    first = expected.pop("manifest")
    observed = result.pop("manifest")
    check((observed == first) == original and canonical(result) == canonical(expected),
          "recording identity or normalized result")
    return dict(result, manifest=observed)


if __name__ == "__main__":
    seen = set()
    if len(sys.argv) == 4 and sys.argv[1] == "compare":
        first = verify(Path(sys.argv[2]), True, seen)
        second = verify(Path(sys.argv[3]), False, seen)
        check(len(seen) == 12096, "combined registrations")
        print("verified pair", canonical(dict(first=first, second=second, public_keys=len(seen))).decode("ascii"))
    else:
        check(len(sys.argv) == 3 and sys.argv[1] in ("original", "repeat"),
              "usage: gap_series.py original|repeat DIRECTORY or gap_series.py compare ORIGINAL REPEAT")
        result = verify(Path(sys.argv[2]), sys.argv[1] == "original", seen)
        print("verified gap", canonical(result).decode("ascii"))
