"""Check both endpoint policies on the complete registry update series."""
from collections import Counter
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from grant_review import CASES, bounded, canonical, check, digest, document, recording
from rejoin_series import KINDS, costs, path, payload

POLICIES = ("original", "paired")


def declarations(local, row, rotation):
    """Match the declared local outcomes, separately from signed traffic."""
    case, src = row["case"], row["origin"]
    early = row["policy"] == "original" and case in ("advance", "enroll")
    sent = row["exchanges"] == 13
    end = "started" if sent else "empty" if early else "KEY_REVOKED" if case == "owner" else "POLICY_DENIED"
    events = ["waiting", "POLICY_DENIED" if early else "waiting", end, "empty", "empty"]
    heights = {"same": [1, 1], "advance": [33, 33], "enroll": [2, 3]}.get(case, [1, 2])
    slot = row["backup"] + path(3, 1)[3:5].index(row["target"])
    router = KINDS[(slot+rotation) % 3]
    content = b"".join(payload(src, k) for k in range(11+sent))
    controls = local["controls"]
    check(type(controls) is str and len(controls) == 64 and bytes.fromhex(controls).hex() == controls,
          "controller digest")
    expected = dict(events=events, content=digest(content).hex(), completed=12+sent,
                    points=row["points"], heights=heights, router=router,
                    target=row["target"], clean=4, duplicates=int(row["mode"] == "receipt"),
                    controls=controls)
    check(row["heights"] == heights and canonical(local) == canonical(expected), "sender declarations")
    return router


def series(folder, seen):
    check(folder.is_dir() and not folder.is_symlink(), "recording directory")
    trials = {f"{r}-{j}-{mode}-{case}-{policy}": (r, j, mode, case, policy)
              for r, j, mode, case, policy in product(range(3), (1, 2), ("data", "receipt"), CASES, POLICIES)}
    check({f.name for f in folder.iterdir()} == {k+".json" for k in trials} | {"local.json"},
          "grant inventory")
    raw_local = bounded(folder/"local.json", 256 << 10)
    local = document(raw_local)
    check(set(local) == set(trials) and canonical(local)+b"\n" == raw_local, "local inventory")
    before = len(seen)
    totals, restarts = Counter(), Counter()
    public, manifest, traces = {}, [], {}
    starts = {p: dict.fromkeys(CASES, 0) for p in POLICIES}
    for key in sorted(trials):
        rotation, j, mode, case, policy = trials[key]
        item = folder/(key+".json")
        row = recording(item)
        check((row["backup"], row["mode"], row["case"], row["policy"]) == (j, mode, case, policy),
              "case identity")
        raw = bounded(item, 1 << 20)
        sha = digest(raw).hex()
        check(sha == row.pop("evidence"), "changed recording")
        manifest.append(f"{sha}  {item.name}\n")
        keys = {k for pair in document(raw)["roster"] for k in pair}
        check(len(keys) == 84 and seen.isdisjoint(keys), "registration reuse")
        seen.update(keys)
        router = declarations(local[key], row, rotation)
        restarts[row["target"], router] += 1
        sent = row["exchanges"]-12
        starts[policy][case] += sent
        size, omitted = costs(mode)
        check(row["octets"] == size-(2-sent)*7*(1514+1476) and row["omitted"] == omitted,
              "byte counts")
        totals.update({k: row[k] for k in ("frames", "exchanges", "lost", "octets", "omitted")})
        totals.update(starts=sent, discards=1-sent, clean=local[key]["clean"],
                      duplicates=local[key]["duplicates"])
        group = (j, mode, sent)
        pair = row["trace"], local[key]["controls"]
        check(pair == traces.setdefault(group, pair), "wire or controller mismatch")
        # Each roster produces new roots. Compare the verified heights
        # and observations across runs, retaining raw identities separately.
        del row["points"], local[key]["points"]
        public[key] = row
    check(len(traces) == 8 and len(restarts) == 6 and set(restarts.values()) == {32},
          "grant placement coverage")
    return dict(trials=len(trials), public_keys=len(seen)-before, totals=dict(totals), starts=starts,
                public=digest(canonical(public)).hex(), local=digest(canonical(local)).hex(),
                manifest=digest("".join(manifest).encode("ascii")).hex(),
                declarations=digest(raw_local).hex())


def verify(folder, original, seen):
    result = series(folder, seen)
    expected = document(bounded(HERE/"grant-first.json", 4096))
    for k in ("manifest", "declarations"):
        check((result[k] == expected[k]) == original, "raw identity")
        expected[k] = result[k]
    check(canonical(result) == canonical(expected), "normalized grant result")
    return result


if __name__ == "__main__":
    seen = set()
    if len(sys.argv) == 4 and sys.argv[1] == "compare":
        first = verify(Path(sys.argv[2]), True, seen)
        second = verify(Path(sys.argv[3]), False, seen)
        check(len(seen) == 32256, "combined registrations")
        print("verified grants pair", canonical(dict(first=first, second=second, keys=len(seen))).decode("ascii"))
    else:
        check(len(sys.argv) == 3 and sys.argv[1] in ("original", "repeat"),
              "usage: grant_series.py original|repeat DIRECTORY or grant_series.py compare ORIGINAL REPEAT")
        result = verify(Path(sys.argv[2]), sys.argv[1] == "original", seen)
        print("verified grants", canonical(result).decode("ascii"))
